"""Graph RAG retrieval (proposal 2.2.4 "Retrieval", docs/task3-brief.md).

    fetch_contexts(result, session)   one Cypher query -> one VulnContext per record, most severe first
    contexts_from_records(result)     the same contexts straight from Task 2's records (no Neo4j)

Both paths finish every context with the same code (`_finish`), so the report is the same
whether or not Neo4j is running. The set of IDs returned here is also the allowed list the
guardrails check against, so retrieval and validation always agree.
"""

from src.analysis.schema import VulnContext
from src.graph.loader import UNKNOWN_VERSION, package_key, version_key
from src.retrieval.version_matcher import parse_version
from src.retrieval.vulnerability_models import RetrievalResult, severity_from_score

# One row per (vulnerability, package version). Pattern comprehensions collect the lists
# without multiplying rows. Fixed versions are only taken from the same package (<-HAS_VERSION-(p)).
# No ORDER BY: rows are matched back to records by idx and sorted in Python (sort_most_severe_first).
CONTEXT_QUERY = """
UNWIND $items AS item
MATCH (c:Vulnerability {id: item.id})
OPTIONAL MATCH (p:Package {key: item.package_key})-[:HAS_VERSION]->(v:Version {key: item.version_key})
               -[aff:AFFECTED_BY]->(c)
RETURN item.idx AS idx, c.id AS id,
       p.name AS package, p.ecosystem AS ecosystem, v.number AS version, aff.confirmed AS confirmed,
       c.summary AS summary, c.cvss_score AS cvss, c.severity AS severity, c.in_kev AS in_kev,
       [(c)-[:HAS_WEAKNESS]->(w:Weakness) | w.cwe_id] AS cwes,
       CASE WHEN p IS NULL THEN [] ELSE [(c)-[:FIXED_IN]->(f:Version)<-[:HAS_VERSION]-(p) | f.number] END AS fixed_in,
       [(c)-[:DESCRIBED_BY]->(s:Source) | s.url] AS sources,
       [(adv:Advisory)-[:ALIAS_OF]->(c) | adv.id] AS aliases
"""

_SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "NONE": 1, "PENDING": 0}


def query_items(result: RetrievalResult) -> list[dict]:
    """The $items parameter: which vulnerability, package and version each record is about."""
    items = []
    for index, record in enumerate(result.records):
        pkg_key = package_key(record.ecosystem, record.package_name)
        number = record.installed_version or UNKNOWN_VERSION
        items.append({
            "idx": index,
            "id": record.id,
            "package_key": pkg_key,
            "version_key": version_key(pkg_key, number) if pkg_key else None,
        })
    return items


def fetch_contexts(result: RetrievalResult, session) -> tuple[list[VulnContext], list[str]]:
    """Read one context per record from the graph. Returns (contexts, warnings).

    A record the graph does not return (it should never happen after load_result) is built
    from the record itself, with a warning, so no vulnerability silently disappears.
    """
    items = query_items(result)
    if not items:
        return [], []
    rows = {row["idx"]: row for row in session.run(CONTEXT_QUERY, {"items": items}).data()}
    contexts, warnings = [], []
    for index, record in enumerate(result.records):
        row = rows.get(index)
        if row is None:
            warnings.append(f"{record.id} was not found in the graph; its card uses Task 2's record directly.")
            contexts.append(_from_record(record, result))
            continue
        contexts.append(_finish(VulnContext(
            vuln_id=row["id"],
            aliases=row.get("aliases") or [],
            # The package fields come back empty if the version path is missing; the record still knows them.
            package=row.get("package") or record.package_name,
            ecosystem=row.get("ecosystem") or record.ecosystem,
            installed_version=_real_version(row.get("version")) or record.installed_version,
            version_confirmed=row.get("confirmed"),
            summary=row.get("summary") or "",
            cvss_score=row.get("cvss"),
            severity=row.get("severity") or "PENDING",
            cwes=row.get("cwes") or [],
            fixed_versions=row.get("fixed_in") or [],
            in_kev=bool(row.get("in_kev")),
            sources=row.get("sources") or [],
        ), result))
    return sort_most_severe_first(contexts), warnings


def contexts_from_records(result: RetrievalResult) -> list[VulnContext]:
    """The same contexts without Neo4j (fallback when the graph is not available)."""
    return sort_most_severe_first([_from_record(record, result) for record in result.records])


def sort_most_severe_first(contexts: list[VulnContext]) -> list[VulnContext]:
    """Severity label first (so an OSV "CRITICAL" without a score beats a scored MEDIUM), then KEV, then score."""
    return sorted(contexts, key=lambda c: (-_SEVERITY_RANK[c.severity], not c.in_kev,
                                           -(c.cvss_score if c.cvss_score is not None else -1.0), c.vuln_id))


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _from_record(record, result: RetrievalResult) -> VulnContext:
    return _finish(VulnContext(
        vuln_id=record.id,
        aliases=[alias for alias in record.aliases if alias != record.id],
        package=record.package_name,
        ecosystem=record.ecosystem,
        installed_version=record.installed_version,
        version_confirmed=record.affected is True and record.installed_version is not None
        if record.package_name else None,
        summary=record.summary,
        cvss_score=record.cvss_score,
        severity=record.severity,
        cwes=list(record.cwes),
        fixed_versions=list(record.fixed_versions),
        in_kev=record.in_kev,
        sources=list(record.sources),
    ), result)


def _finish(context: VulnContext, result: RetrievalResult) -> VulnContext:
    """Code-set fields: severity from the CVSS score, sorted lists, real upgrades, the package-wide upgrade."""
    severity = severity_from_score(context.cvss_score) if context.cvss_score is not None else context.severity
    fixed = _sort_versions(set(context.fixed_versions), context.ecosystem)
    return context.model_copy(update={
        "severity": severity,
        "aliases": sorted(set(context.aliases) - {context.vuln_id}),
        "cwes": sorted(set(context.cwes)),
        "sources": _ordered_sources(context.sources),
        "fixed_versions": fixed,
        "fixes_above_installed": _above(fixed, context.installed_version, context.ecosystem),
        "recommended_upgrade": _recommended_upgrade(context, result),
    })


def _recommended_upgrade(context: VulnContext, result: RetrievalResult) -> str | None:
    """Task 2 keys recommended_upgrades by package name only. If that name exists in two ecosystems in
    this result, the upgrade could belong to the other one, so it is not used (the CVE's own fixes are)."""
    if not context.package:
        return None
    ecosystems = {r.ecosystem for r in result.records if r.package_name == context.package}
    if len(ecosystems) > 1:
        return None
    return result.recommended_upgrades.get(context.package)


def _real_version(number: str | None) -> str | None:
    return None if number in (None, UNKNOWN_VERSION) else number


def _version_key(version: str, ecosystem: str | None):
    try:
        return (0, parse_version(version, ecosystem or ""))
    except (ValueError, TypeError):
        return (1, version)   # unparsable versions go last, in text order


def _sort_versions(versions: set[str], ecosystem: str | None) -> list[str]:
    try:
        return sorted(versions, key=lambda v: _version_key(v, ecosystem))
    except TypeError:          # a mix of parsable and unparsable keys of different shapes
        return sorted(versions)


def _above(fixed: list[str], installed: str | None, ecosystem: str | None) -> list[str]:
    """Fixed versions higher than the installed one. Unknown/unparsable installed version -> all of them."""
    if not installed:
        return list(fixed)
    try:
        current = parse_version(installed, ecosystem or "")
    except (ValueError, TypeError):
        return list(fixed)
    above = []
    for version in fixed:
        try:
            if parse_version(version, ecosystem or "") > current:
                above.append(version)
        except (ValueError, TypeError):
            continue
    return above


def _ordered_sources(urls: list[str]) -> list[str]:
    """NVD first, then OSV, then everything else (KEV), each once. Keeps cards consistent between paths."""
    def rank(url: str) -> int:
        if "nvd.nist.gov" in url:
            return 0
        if "osv.dev" in url:
            return 1
        return 2
    return sorted(dict.fromkeys(urls), key=lambda url: (rank(url), url))
