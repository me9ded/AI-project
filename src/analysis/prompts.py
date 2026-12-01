"""System prompt and messages for report generation (proposal 2.2.2 "Prompt rules", docs/task3-brief.md).

The model is called once per vulnerability with one small CONTEXT block, which keeps every prompt
short enough for an 8-billion-parameter model on a laptop.
"""

import json

from src.analysis.guardrails import short_name
from src.analysis.schema import VulnContext

PROMPT_VERSION = "t3-v2"   # change it when the prompt changes, so cached answers are not reused

SYSTEM_PROMPT = """You explain one software vulnerability to a developer for a security tool.
You get a CONTEXT block in JSON and return JSON that matches the schema. Rules:
1. Use ONLY the facts in the CONTEXT. If a fact is missing, write "Not available in the sources."
2. Never mention a CVE, GHSA or PYSEC identifier, or a version number, that is not written in the CONTEXT.
3. "cve_id" is exactly the CONTEXT's vuln_id.
4. "explanation": what the problem is, in plain English, 2 to 3 short sentences. No marketing language.
   Only mention a version if the summary writes it. installed_version is the version the user runs; it is
   NOT the version that has the bug or the fix, so never say it was "fixed" or "not fully fixed".
5. "impact": what an attacker could do, 1 to 2 short sentences. If in_kev is true, say it is being
   actively exploited and should be fixed first.
6. "mitigation": one sentence. Name the package with package_short, e.g. "Upgrade log4j-core to 2.25.4 or
   later." Use recommended_upgrade if it is set, otherwise the first version in fixes_above_installed.
   Only if both are empty, say no fixed version is listed and point to the sources. No CVSS scores here.
7. "citations": the source URLs from the CONTEXT that support what you wrote, copied exactly.
Write short sentences. Do not repeat the severity or the score; the tool shows them."""

_CONTEXT_FIELDS = (
    "vuln_id", "aliases", "package", "package_short", "ecosystem", "installed_version", "summary", "cvss_score", "severity",
    "cwes", "fixed_versions", "fixes_above_installed", "recommended_upgrade", "in_kev", "sources",
)


def context_block(context: VulnContext) -> str:
    """The CONTEXT block: only the fields the model needs, as JSON."""
    data = context.model_dump(include=set(_CONTEXT_FIELDS))
    data["package_short"] = short_name(context.package)   # "log4j-core" reads better than the Maven coordinate
    ordered = {field: data[field] for field in _CONTEXT_FIELDS}
    return "CONTEXT\n" + json.dumps(ordered, indent=2, ensure_ascii=False)


def first_messages(context: VulnContext) -> list[dict]:
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": f"{context_block(context)}\n\nWrite the JSON finding for {context.vuln_id}."},
    ]


def retry_message(problems: list[str]) -> dict:
    """Sent after a rejected answer (proposal 2.2.2, rule 5: retry once with the error appended)."""
    listed = "\n".join(f"- {problem}" for problem in problems)
    return {
        "role": "user",
        "content": "Your answer broke the rules:\n" + listed + "\nWrite the JSON finding again using only the "
                   "CONTEXT. Remove anything that is not written there, and keep following every rule of the "
                   "system prompt (the mitigation names the package with package_short).",
    }
