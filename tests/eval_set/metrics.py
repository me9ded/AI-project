"""Task 5 metrics (docs/task5-brief.md, section 5). Pure functions: no network, no model.

A "vulnerability" here is a dict with an `id`, its `aliases` and a `severity`, which is the shape of
Task 2's records, Task 3's report cards and the expected answers. The pipeline and the baseline
are scored the same way:

    precision     correct reported vulnerabilities / reported vulnerabilities
    recall        expected vulnerabilities that were reported / expected vulnerabilities
    missed        expected vulnerabilities that were not reported
    hallucinated  reported vulnerabilities that are not in the expected answer

An answer matches an expected vulnerability if any of its IDs equals any ID or alias of that
vulnerability, so "CVE-2020-28493" matches the expected "PYSEC-2021-66" it is an alias of.
"""

import re
from dataclasses import dataclass, field

# Same patterns as Task 1's find_ids() (src/parser/patterns.py, proposal Table 1). A unit test checks
# that both give the same answer once Task 1 is merged.
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
GHSA_RE = re.compile(r"\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b", re.IGNORECASE)
PYSEC_RE = re.compile(r"\bPYSEC-\d{4}-\d+\b", re.IGNORECASE)
_ANY_ID_RE = re.compile("|".join(f"(?:{p.pattern})" for p in (CVE_RE, GHSA_RE, PYSEC_RE)), re.IGNORECASE)


def normalise_id(vuln_id: str) -> str:
    """CVE and PYSEC IDs upper-case; GHSA as 'GHSA-' + lower-case body (OSV's spelling)."""
    vuln_id = vuln_id.strip()
    if vuln_id.upper().startswith("GHSA-"):
        return "GHSA-" + vuln_id[5:].lower()
    return vuln_id.upper()


def find_ids(text: str) -> list[str]:
    """Every CVE, GHSA and PYSEC ID in the text, normalised, in order of first appearance."""
    found: list[str] = []
    for match in _ANY_ID_RE.finditer(text or ""):
        vuln_id = normalise_id(match.group(0))
        if vuln_id not in found:
            found.append(vuln_id)
    return found


def _key(vuln_id: str) -> str:
    return vuln_id.strip().upper()


def merge_units(vulns: list[dict]) -> list[dict]:
    """One unit per vulnerability: entries that share any ID (e.g. one CVE for two packages) are joined.

    Each unit is {"label": first ID seen, "ids": upper-case IDs, "severity": first severity seen}.
    """
    units: list[dict] = []
    for item in vulns:
        ids = {_key(item["id"]), *(_key(a) for a in item.get("aliases") or [])}
        linked = [u for u in units if u["ids"] & ids]
        if not linked:
            units.append({"label": item["id"], "ids": ids, "severity": item.get("severity")})
            continue
        first = linked[0]
        for other in linked[1:]:
            first["ids"] |= other["ids"]
            units.remove(other)
        first["ids"] |= ids
    return units


def _ratio(part: int, whole: int) -> float | None:
    return part / whole if whole else None


@dataclass
class IdScore:
    expected: int
    reported: int
    true_positives: int
    missed: list[str] = field(default_factory=list)
    hallucinated: list[str] = field(default_factory=list)

    @property
    def precision(self) -> float | None:
        return _ratio(self.true_positives, self.reported)

    @property
    def recall(self) -> float | None:
        return _ratio(self.expected - len(self.missed), self.expected)


def score_ids(expected: list[dict], reported: list[dict]) -> IdScore:
    """Compare the reported vulnerabilities with the expected ones for one input."""
    want = merge_units(expected)
    got = merge_units(reported)
    # Two reported IDs that are aliases of one expected vulnerability (a CVE and its GHSA) count once.
    hit = [w for w in want if any(w["ids"] & u["ids"] for u in got)]
    wrong = [u for u in got if not any(u["ids"] & w["ids"] for w in want)]
    return IdScore(
        expected=len(want),
        reported=len(hit) + len(wrong),
        true_positives=len(hit),
        missed=[w["label"] for w in want if w not in hit],
        hallucinated=[u["label"] for u in wrong],
    )


def score_severity(expected: list[dict], reported: list[dict]) -> tuple[int, int]:
    """(agreeing, compared): severity of every correctly reported vulnerability vs the NVD-based rating.

    Each expected vulnerability is compared at most once, like `score_ids`: if it was reported under
    several aliases (a CVE card and a GHSA card), the first matching reported card's severity counts.
    """
    got = merge_units(reported)
    agree = compared = 0
    for want in merge_units(expected):
        match = next((u for u in got if u["ids"] & want["ids"]), None)
        if match is None:
            continue
        compared += 1
        agree += int((match["severity"] or "").upper() == (want["severity"] or "").upper())
    return agree, compared


def _package_key(package: dict) -> tuple[str, str, str | None]:
    """Same name rules as Task 2's normalise_name(): PEP 503 for PyPI, lower-case otherwise."""
    ecosystem = package.get("ecosystem") or "unknown"
    name = package.get("name") or ""
    name = re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name.lower()
    version = package.get("version")
    if isinstance(version, str):
        version = version.strip()
    return ecosystem, name, version or None   # "" and None both mean "no version"


@dataclass
class ExtractionScore:
    true_positives: int
    false_positives: int
    false_negatives: int

    @property
    def precision(self) -> float | None:
        return _ratio(self.true_positives, self.true_positives + self.false_positives)

    @property
    def recall(self) -> float | None:
        return _ratio(self.true_positives, self.true_positives + self.false_negatives)

    @property
    def exact(self) -> bool:
        return self.false_positives == 0 and self.false_negatives == 0


def score_extraction(truth: list[dict], found: list[dict]) -> ExtractionScore:
    """Task 1 packages vs the hand labels: a package counts only if ecosystem, name and version all match."""
    want = {_package_key(p) for p in truth}
    got = {_package_key(p) for p in found}
    return ExtractionScore(len(want & got), len(got - want), len(want - got))


def summarise(rows: list[dict]) -> dict:
    """Micro-averaged totals for a group of per-input rows (keys tp, reported, expected, hallucinated, missed)."""
    tp = sum(r["tp"] for r in rows)
    reported = sum(r["reported"] for r in rows)
    expected = sum(r["expected"] for r in rows)
    missed = sum(r["missed"] for r in rows)
    return {
        "inputs": len(rows),
        "expected": expected,
        "reported": reported,
        "true_positives": tp,
        "precision": _ratio(tp, reported),
        "recall": _ratio(expected - missed, expected),
        "missed": missed,
        "hallucinated": sum(r["hallucinated"] for r in rows),
        "inputs_with_hallucination": sum(1 for r in rows if r["hallucinated"]),
    }
