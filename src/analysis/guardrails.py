"""Checks after generation and the template fallback (proposal 2.2.2 "Guardrails", docs/task3-brief.md).

    check_finding(finding, context) -> (cleaned_finding, problems)   problems == [] means it passed
    template_finding(context)       -> Finding built only from record fields (no model)
    build_card(context, finding, generated_by) -> ReportCard        numbers copied from the context

The five rules:
1. cve_id must be the context's vulnerability.
2. Every CVE/GHSA/PYSEC ID in the text must be the context's ID, an alias, or written in its summary.
3. Citations that are not context sources are removed (none left -> the context's sources);
   a URL in the text that is not a source fails the check.
4. Every version in the mitigation must be a fixed version, the recommended upgrade or the installed version;
   every version in the explanation and impact must be written in the summary (the model must not guess
   which release had the bug or the fix).
5. (report.py) A failed check is retried once, then the template card is used.
"""

import re

from src.analysis.schema import Finding, ReportCard, VulnContext

# Same identifier patterns as Task 1's find_ids() (proposal Table 1). Kept here so Task 3 does not depend on
# Task 1's branch; tests/unit/test_guardrails.py checks both agree once src.parser is merged.
_CVE = r"CVE-\d{4}-\d{4,7}"
_GHSA = r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}"
_PYSEC = r"PYSEC-\d{4}-\d+"
ID_RE = re.compile(rf"\b(?:{_CVE}|{_GHSA}|{_PYSEC})\b", re.IGNORECASE)

URL_RE = re.compile(r"https?://[^\s<>\"'()\[\]]+", re.IGNORECASE)
# A dotted version, optionally with a qualifier: 2.17.1, 3.1.6, 2.0-beta9, 1.0rc1, v2.15.0
VERSION_RE = re.compile(r"(?<![\w.-])v?(\d+(?:\.\d+)+(?:[-.]?[A-Za-z][A-Za-z0-9]*)?)(?![\w])")

NOT_AVAILABLE = "Not available in the sources."


def find_ids(text: str) -> list[str]:
    """Vulnerability IDs in `text`, upper-cased for comparison, in order, without duplicates."""
    return list(dict.fromkeys(match.group(0).upper() for match in ID_RE.finditer(text or "")))


def find_urls(text: str) -> list[str]:
    return list(dict.fromkeys(_clean_url(match.group(0)) for match in URL_RE.finditer(text or "")))


def find_versions(text: str) -> list[str]:
    return list(dict.fromkeys(match.group(1) for match in VERSION_RE.finditer(text or "")))


def allowed_ids(context: VulnContext) -> set[str]:
    return {context.vuln_id.upper(), *(a.upper() for a in context.aliases), *find_ids(context.summary)}


def allowed_versions(context: VulnContext) -> set[str]:
    versions = set(context.fixed_versions)
    if context.recommended_upgrade:
        versions.add(context.recommended_upgrade)
    if context.installed_version:
        versions.add(context.installed_version)
    return {v.lower() for v in versions}


def check_finding(finding: Finding, context: VulnContext) -> tuple[Finding, list[str]]:
    """Run rules 1-4. Returns the finding with bad citations removed, and the list of problems."""
    problems: list[str] = []

    # Rule 1: the answer is about the vulnerability we asked about.
    if finding.cve_id.strip().upper() != context.vuln_id.upper():
        problems.append(f"cve_id is {finding.cve_id!r} but the context is about {context.vuln_id}")

    for field in ("explanation", "impact", "mitigation"):
        if not getattr(finding, field).strip():
            problems.append(f"{field} is empty")

    text = "\n".join((finding.explanation, finding.impact, finding.mitigation))

    # Rule 2: no identifier the retrieval step did not return for this vulnerability.
    allowed = allowed_ids(context)
    for vuln_id in find_ids(text):
        if vuln_id not in allowed:
            problems.append(f"mentions {vuln_id}, which is not in the context")

    # Rule 3: links only to the context's sources.
    sources = set(context.sources)
    quotable = sources | set(find_urls(context.summary))   # a link copied from the summary is a fact too
    for url in find_urls(text):
        if url not in quotable:
            problems.append(f"links to {url}, which is not one of the sources")
    citations = [url for url in dict.fromkeys(_clean_url(c) for c in finding.citations) if url in sources]
    if not citations:
        citations = list(context.sources)

    # Rule 4: versions in the advice come from the record.
    versions = allowed_versions(context)
    for version in find_versions(finding.mitigation):
        if version.lower() not in versions:
            problems.append(f"mitigation mentions version {version}, which is not a fixed version in the context")
    in_summary = {v.lower() for v in find_versions(context.summary)}
    for version in find_versions(f"{finding.explanation}\n{finding.impact}"):
        if version.lower() not in in_summary:
            problems.append(f"explanation or impact mentions version {version}, which the summary does not mention; "
                            "only use versions written in the summary")

    cleaned = finding.model_copy(update={
        "cve_id": context.vuln_id,
        "explanation": finding.explanation.strip(),
        "impact": finding.impact.strip(),
        "mitigation": finding.mitigation.strip(),
        "citations": citations,
    })
    return cleaned, problems


def template_finding(context: VulnContext) -> Finding:
    """The fallback card text, built only from record fields (proposal 2.2.2, rule 5)."""
    explanation = context.summary.strip() or NOT_AVAILABLE

    impact_parts = []
    if context.in_kev:
        impact_parts.append("CISA lists this vulnerability as actively exploited, so fix it first.")
    impact_parts.append("The sources describe the impact in detail." if context.sources else NOT_AVAILABLE)
    impact = " ".join(impact_parts)

    return Finding(
        cve_id=context.vuln_id,
        explanation=explanation,
        impact=impact,
        mitigation=template_mitigation(context),
        citations=list(context.sources),
    )


def template_mitigation(context: VulnContext) -> str:
    name = short_name(context.package)
    if not name:
        if context.fixed_versions:
            return f"Upgrade the affected package to one of the fixed versions: {', '.join(context.fixed_versions)}."
        return "No fixed version is listed in the sources. Check the sources for a workaround."
    if context.recommended_upgrade:
        text = f"Upgrade {name} to {context.recommended_upgrade} or later, which fixes every known vulnerability in it."
        first = context.fixes_above_installed[0] if context.fixes_above_installed else None
        if first and first != context.recommended_upgrade:
            text += f" This vulnerability alone was first fixed in {first}."
        return text
    if context.fixes_above_installed:
        return f"Upgrade {name} to {context.fixes_above_installed[0]} or later."
    return f"No fixed version of {name} is listed in the sources. Check the sources for a workaround."


def build_card(context: VulnContext, finding: Finding, generated_by: str) -> ReportCard:
    """The result card: the finding's text, plus every number copied from the context by code."""
    return ReportCard(
        vuln_id=context.vuln_id,
        aliases=list(context.aliases),
        package=context.package,
        ecosystem=context.ecosystem,
        installed_version=context.installed_version,
        severity=context.severity,
        cvss_score=context.cvss_score,
        in_kev=context.in_kev,
        cwes=list(context.cwes),
        fixed_versions=list(context.fixed_versions),
        recommended_upgrade=context.recommended_upgrade,
        explanation=finding.explanation,
        impact=finding.impact,
        mitigation=finding.mitigation,
        citations=list(finding.citations),
        generated_by=generated_by,
    )


def short_name(package: str | None) -> str | None:
    """"org.apache.logging.log4j:log4j-core" -> "log4j-core"; other names unchanged."""
    if not package:
        return None
    return package.rsplit(":", 1)[-1]


def _clean_url(url: str) -> str:
    """Drop punctuation that ends a sentence, so "see https://x/y." matches "https://x/y"."""
    return url.strip().rstrip(".,;:!?")
