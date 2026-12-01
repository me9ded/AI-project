"""Data models for Task 3 (docs/task3-brief.md, proposal section 2.2.2).

VulnContext  one vulnerability for one package version, as read back from the graph
Finding      the ONLY thing the language model is allowed to write
ReportCard   what the user sees: the Finding text plus numbers copied from the record by code
Report       every card for one input, plus the guardrail log for Task 5
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from src.retrieval.vulnerability_models import Severity


class VulnContext(BaseModel):
    """The facts the model gets for one vulnerability (the CONTEXT block)."""

    vuln_id: str                         # "CVE-2021-44228", or a GHSA/PYSEC ID when there is no CVE
    aliases: list[str] = []
    package: str | None = None
    ecosystem: str | None = None
    installed_version: str | None = None
    version_confirmed: bool | None = None  # False/None when Task 2 could not check the version
    summary: str = ""
    cvss_score: float | None = None
    severity: Severity = "PENDING"
    cwes: list[str] = []
    fixed_versions: list[str] = []         # every fixed version the sources list for this package
    fixes_above_installed: list[str] = []  # the ones that are real upgrades from installed_version
    recommended_upgrade: str | None = None  # lowest version fixing all of this package's vulnerabilities
    in_kev: bool = False
    sources: list[str] = []


class Finding(BaseModel):
    """What the model writes (proposal 2.2.2). It has no field for severity, score or KEV by design."""

    model_config = ConfigDict(extra="ignore")

    cve_id: str
    explanation: str = Field(description="What the vulnerability is, in plain English")
    impact: str = Field(description="What an attacker could do")
    mitigation: str = Field(description='What to do, e.g. "Upgrade log4j-core to 2.17.1 or later"')
    citations: list[str] = Field(default=[], description="Source URLs copied from the context")


class ReportCard(BaseModel):
    """One result card. Every number on it comes from the record, never from the model."""

    vuln_id: str
    aliases: list[str]
    package: str | None
    ecosystem: str | None
    installed_version: str | None
    severity: Severity
    cvss_score: float | None
    in_kev: bool
    cwes: list[str]
    fixed_versions: list[str]
    recommended_upgrade: str | None
    explanation: str
    impact: str
    mitigation: str
    citations: list[str]
    generated_by: Literal["llm", "template"]


class GuardrailEvent(BaseModel):
    """One rejected model answer (Task 5 counts these)."""

    vuln_id: str
    attempt: int                          # 1 = first answer, 2 = the retry
    problems: list[str]
    action: Literal["retry", "template"]  # what happened next


class Report(BaseModel):
    """Task 3's output for one input."""

    cards: list[ReportCard]               # most severe first
    guardrail_log: list[GuardrailEvent]
    warnings: list[str]
    incomplete: bool                      # copied from Task 2 (stale or missing data)
    graph_used: bool                      # False when Neo4j was not available
