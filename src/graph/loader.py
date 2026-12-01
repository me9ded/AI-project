"""Load Task 2's records into Neo4j (proposal 2.2.4 "Loading", docs/task3-brief.md).

    ensure_schema(session)          creates the uniqueness constraints (safe to repeat)
    load_result(result, session)    writes every record with MERGE, so loading twice never duplicates

Each load REPLACES what the graph knows about the vulnerabilities it writes (summary, score, CWEs,
sources, aliases, and the fixed versions for the same package), so facts from an older Task 2 run never
pile up. graph_contexts() runs the load and the read in one write transaction, so two requests at the
same time cannot see each other's half-written data.

`session` is a neo4j Session (anything with .run(query, parameters)). All records go in
one UNWIND query, so a 60-CVE input is one round trip to AuraDB, not 60.
"""

from pathlib import Path

from src.retrieval.vulnerability_models import RetrievalResult, VulnerabilityRecord

SCHEMA_FILE = Path(__file__).resolve().parent / "schema.cypher"
UNKNOWN_VERSION = "unknown"   # Version node used when Task 2 had no installed version

# Step 1 of a load: forget the old facts about these vulnerabilities, so the new records fully replace them.
CLEAR_QUERY = """
UNWIND $ids AS vid
MATCH (c:Vulnerability {id: vid})
OPTIONAL MATCH (c)-[old_fact:HAS_WEAKNESS|DESCRIBED_BY]->()
DELETE old_fact
WITH DISTINCT c
OPTIONAL MATCH (:Advisory)-[old_alias:ALIAS_OF]->(c)
DELETE old_alias
WITH DISTINCT c
UNWIND [pkg IN $packages WHERE pkg.id = c.id] AS pkg
MATCH (c)-[old_fix:FIXED_IN]->(:Version)<-[:HAS_VERSION]-(:Package {key: pkg.package_key})
DELETE old_fix
"""

# Step 2: write the records.
LOAD_QUERY = """
UNWIND $records AS r
MERGE (c:Vulnerability {id: r.id})
SET c.summary = r.summary, c.cvss_score = r.cvss_score, c.severity = r.severity, c.in_kev = r.in_kev
FOREACH (cwe IN r.cwes |
    MERGE (w:Weakness {cwe_id: cwe})
    MERGE (c)-[:HAS_WEAKNESS]->(w))
FOREACH (url IN r.sources |
    MERGE (s:Source {url: url})
    MERGE (c)-[:DESCRIBED_BY]->(s))
FOREACH (alias IN r.aliases |
    MERGE (adv:Advisory {id: alias})
    MERGE (adv)-[:ALIAS_OF]->(c))
FOREACH (has_package IN CASE WHEN r.package_key IS NULL THEN [] ELSE [true] END |
    MERGE (p:Package {key: r.package_key})
    SET p.name = r.package_name, p.ecosystem = r.ecosystem
    MERGE (v:Version {key: r.version_key})
    SET v.number = r.version_number
    MERGE (p)-[:HAS_VERSION]->(v)
    MERGE (v)-[aff:AFFECTED_BY]->(c)
    SET aff.confirmed = r.confirmed
    FOREACH (fix IN r.fixed |
        MERGE (f:Version {key: fix.key})
        SET f.number = fix.number
        MERGE (p)-[:HAS_VERSION]->(f)
        MERGE (c)-[:FIXED_IN]->(f)))
"""


def package_key(ecosystem: str | None, name: str | None) -> str | None:
    """"Maven:org.apache.logging.log4j:log4j-core". None when the record has no package."""
    if not name or not ecosystem:
        return None
    return f"{ecosystem}:{name}"


def version_key(pkg_key: str, number: str) -> str:
    """Versions belong to one package: log4j-core 2.17.1 and log4j-api 2.17.1 are different nodes."""
    return f"{pkg_key}@{number}"


def record_params(record: VulnerabilityRecord) -> dict:
    """The parameters LOAD_QUERY needs for one record (plain JSON values only)."""
    pkg_key = package_key(record.ecosystem, record.package_name)
    number = record.installed_version or UNKNOWN_VERSION
    return {
        "id": record.id,
        "summary": record.summary,
        "cvss_score": record.cvss_score,
        "severity": record.severity,
        "in_kev": record.in_kev,
        "cwes": list(record.cwes),
        "sources": list(record.sources),
        "aliases": [alias for alias in record.aliases if alias != record.id],
        "package_key": pkg_key,
        "package_name": record.package_name,
        "ecosystem": record.ecosystem,
        "version_key": version_key(pkg_key, number) if pkg_key else None,
        "version_number": number,
        "confirmed": record.affected is True and record.installed_version is not None,
        "fixed": [{"key": version_key(pkg_key, fix), "number": fix} for fix in record.fixed_versions] if pkg_key else [],
    }


def schema_statements() -> list[str]:
    """The CREATE CONSTRAINT statements from schema.cypher, without comments."""
    lines = [line for line in SCHEMA_FILE.read_text(encoding="utf-8").splitlines()
             if line.strip() and not line.strip().startswith("//")]
    return [statement.strip() for statement in "\n".join(lines).split(";") if statement.strip()]


def ensure_schema(session) -> list[str]:
    """Create the constraints. Returns warnings instead of failing: AuraDB users without admin rights
    cannot create constraints, and MERGE still works without them (only slower)."""
    warnings = []
    for statement in schema_statements():
        try:
            session.run(statement)
        except Exception as error:
            warnings.append(f"Could not create a Neo4j constraint ({type(error).__name__}); the graph still works.")
            break
    return warnings


def load_result(result: RetrievalResult, session) -> int:
    """Write every record of `result` to the graph (old facts about them are replaced). Returns the count.

    `session` can also be a transaction (anything with .run), which is how graph_contexts() calls it.
    """
    records = [record_params(record) for record in result.records]
    if records:
        ids = sorted({r["id"] for r in records})
        packages = [{"id": r["id"], "package_key": r["package_key"]} for r in records if r["package_key"]]
        session.run(CLEAR_QUERY, {"ids": ids, "packages": packages})
        session.run(LOAD_QUERY, {"records": records})
    return len(records)
