"""Task 3 demo (proposal 4.3, step 3): graph, generated report and guardrail log for a demo input.

Run from the project folder:

    python scripts/demo_task3.py                     # Log4Shell, through Neo4j if NEO4J_URI is set
    python scripts/demo_task3.py jinja2              # the pip-audit screenshot input
    python scripts/demo_task3.py --no-graph          # skip Neo4j
    python scripts/demo_task3.py --guardrail-demo    # the first answer is replaced by a SIMULATED hallucination
                                                     # so the audience can see the check remove it

It uses Task 2's saved output (tests/fixtures/t3/), so it needs no network. With Neo4j running, it also
prints a Cypher query to paste into Neo4j Browser to see the subgraph.
"""

import argparse
import json
import logging
import sys
import textwrap
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.analysis import build_report  # noqa: E402
from src.analysis.report import make_ollama_chat  # noqa: E402
from src.retrieval.vulnerability_models import RetrievalResult  # noqa: E402

FIXTURES = PROJECT_ROOT / "tests" / "fixtures" / "t3"

BROWSER_QUERY = """MATCH path = (p:Package {{key: "{key}"}})-[:HAS_VERSION]->(:Version {{number: "{version}"}})
      -[:AFFECTED_BY]->(c:Vulnerability)
OPTIONAL MATCH w = (c)-[:HAS_WEAKNESS]->(:Weakness)
OPTIONAL MATCH f = (c)-[:FIXED_IN]->(:Version)<-[:HAS_VERSION]-(p)
RETURN path, w, f"""


def hallucinate_once(chat):
    """Replace only the first model answer with one that invents a CVE, a version and a link."""
    state = {"used": False}

    def wrapped(messages, schema):
        if not state["used"]:
            state["used"] = True
            context = json.loads(messages[1]["content"].split("\n", 1)[1].rsplit("}", 1)[0] + "}")
            return json.dumps({
                "cve_id": context["vuln_id"],
                "explanation": "This is the same bug as CVE-2017-5638 in Apache Struts.",
                "impact": "Attackers can run code. See https://random-blog.example/log4j.",
                "mitigation": "Upgrade to 2.16.1.",
                "citations": ["https://random-blog.example/log4j"],
            })
        return chat(messages, schema)

    return wrapped


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("input", nargs="?", default="log4shell", choices=["log4shell", "jinja2"])
    parser.add_argument("--no-graph", action="store_true", help="build the report without Neo4j")
    parser.add_argument("--guardrail-demo", action="store_true", help="simulate one hallucinated answer")
    parser.add_argument("--max-llm", type=int, default=None, help="override REPORT_MAX_LLM")
    args = parser.parse_args()
    logging.getLogger("src.analysis").setLevel(logging.ERROR)   # the guardrail log is printed below instead

    data = json.loads((FIXTURES / f"retrieval_{args.input}.json").read_text(encoding="utf-8"))
    result = RetrievalResult.model_validate(data)
    base_chat = make_ollama_chat()
    chat = hallucinate_once(base_chat) if args.guardrail_demo else base_chat
    options = {"cache": None} if args.guardrail_demo else {}   # the demo must really call the model
    report = build_report(result, use_graph=not args.no_graph, chat=chat, max_llm=args.max_llm, **options)

    print(f"Input: {args.input}  |  graph used: {report.graph_used}  |  cards: {len(report.cards)}\n")
    for card in report.cards:
        kev = "  ACTIVELY EXPLOITED" if card.in_kev else ""
        score = f" {card.cvss_score}" if card.cvss_score is not None else ""
        print(f"[{card.severity}{score}]{kev}  {card.vuln_id}  {card.package or ''} {card.installed_version or ''}"
              f"  ({card.generated_by})")
        for label, text in (("What", card.explanation), ("Impact", card.impact), ("Fix", card.mitigation)):
            print(textwrap.fill(text, 100, initial_indent=f"  {label + ':':8}", subsequent_indent=" " * 10))
        for url in card.citations:
            print(f"  Source: {url}")
        print()

    print("Guardrail log:" if report.guardrail_log else "Guardrail log: no answer was rejected.")
    for event in report.guardrail_log:
        print(f"  {event.vuln_id} attempt {event.attempt} -> {event.action}")
        for problem in event.problems:
            print(f"    - {problem}")
    for warning in report.warnings:
        print(f"Warning: {warning}")

    if report.graph_used:
        record = result.records[0]
        key = f"{record.ecosystem}:{record.package_name}"
        print("\nPaste into Neo4j Browser to see the subgraph:\n")
        print(BROWSER_QUERY.format(key=key, version=record.installed_version))


if __name__ == "__main__":
    main()
