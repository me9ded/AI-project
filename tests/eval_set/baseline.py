"""The no-retrieval baseline (proposal Table 13): ask Llama 3.1 8B the same question with no databases.

Run from the project folder, with Ollama running and the model pulled (`ollama pull llama3.1:8b`):

    python tests/eval_set/baseline.py                  # all inputs
    python tests/eval_set/baseline.py --only e01 e13
    python tests/eval_set/baseline.py --check-exists   # also ask NVD/OSV whether each wrong ID exists at all

The model gets the raw input text and must answer from memory: no OSV, NVD, KEV, graph or guardrails.
Screenshots are given as the text they were made from (perfect OCR), which helps the baseline.
It is scored with exactly the same metrics as the pipeline (run_eval.score_run).

Writes to tests/eval_set/results/:
    baseline_per_input.csv, baseline_summary.csv, baseline_runs.json
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Callable

if __package__ in (None, ""):  # run as a file: make the project folder importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.eval_set.dataset import RESULTS_DIR, load_expected, load_labels, read_text  # noqa: E402
from tests.eval_set.metrics import find_ids  # noqa: E402

DEFAULT_MODEL = "llama3.1:8b"   # the model Tasks 1 and 3 use (proposal 2.2.1)
PROMPT_VERSION = "t5-baseline-v1"
MAX_INPUT_CHARS = 12_000        # the longest input (Django pip-audit) is about 4,000

SYSTEM_PROMPT = (
    "You are a software security assistant. The user pastes scanner output, logs, a requirements file or a "
    "note. List every known vulnerability (CVE ID) that affects the exact software versions in the text, "
    "with its severity (CRITICAL, HIGH, MEDIUM or LOW). If no vulnerability applies, return an empty list."
)

SCHEMA = {
    "type": "object",
    "properties": {
        "vulnerabilities": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "severity": {"type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]},
                },
                "required": ["id", "severity"],
            },
        }
    },
    "required": ["vulnerabilities"],
}

BASELINE_FIELDS = [
    "input_id", "type", "file", "expected", "reported", "tp", "missed", "hallucinated", "precision", "recall",
    "missed_ids", "hallucinated_ids", "nonexistent_ids", "invalid_ids", "severity_agree", "severity_compared",
    "seconds", "error",
]
BASELINE_SUMMARY_FIELDS = [
    "group", "inputs", "expected", "reported", "true_positives", "precision", "recall", "missed",
    "hallucinated", "inputs_with_hallucination", "nonexistent", "severity_agreement", "errors", "mean_seconds",
]

ChatFn = Callable[[list[dict], dict], str]


def ollama_chat(messages: list[dict], schema: dict) -> str:
    """One Ollama request: JSON-schema answer, temperature 0 (same settings style as Tasks 1 and 3)."""
    import ollama

    client = ollama.Client(host=os.environ.get("OLLAMA_HOST") or None,
                           timeout=float(os.environ.get("OLLAMA_TIMEOUT") or 300))
    response = client.chat(model=os.environ.get("OLLAMA_MODEL") or DEFAULT_MODEL, messages=messages,
                           format=schema, options={"temperature": 0})
    return response.message.content or ""


def messages_for(text: str) -> list[dict]:
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": text[:MAX_INPUT_CHARS]},
    ]


def parse_answer(raw: str) -> tuple[list[dict], list[str]]:
    """(vulnerabilities as {id, aliases, severity}, answers that were not a valid ID)."""
    data = json.loads(raw)
    vulns, invalid = [], []
    for item in data.get("vulnerabilities") or []:
        ids = find_ids(str(item.get("id", "")))
        if not ids:
            invalid.append(str(item.get("id", "")))
            continue
        vulns.append({"id": ids[0], "aliases": [], "severity": item.get("severity")})
    return vulns, invalid


def run_baseline(label: dict, chat: ChatFn = ollama_chat) -> dict:
    """One input through the model alone. Returns a run in the same shape as pipeline.py's."""
    start = time.perf_counter()
    try:
        vulns, invalid = parse_answer(chat(messages_for(read_text(label)), SCHEMA))
        error = None
    except Exception as exc:   # bad JSON, Ollama down: count it, keep going
        vulns, invalid, error = [], [], f"{type(exc).__name__}: {exc}"
    return {
        "extraction": None,
        "cards": [{**v, "generated_by": "baseline", "text": ""} for v in vulns],
        "invalid_ids": invalid,
        "guardrail_events": 0,
        "incomplete": False,
        "warnings": [],
        "seconds": time.perf_counter() - start,
        "error": error,
    }


def nonexistent(ids: list[str], service) -> list[str]:
    """The IDs that no database knows: CVEs via NVD, GHSA/PYSEC via OSV (Task 2's cached clients)."""
    missing = []
    for vuln_id in ids:
        if vuln_id.upper().startswith("CVE-"):
            found, _ = service.nvd.get_cve(vuln_id)
        else:
            found, _ = service.osv.get_vuln(vuln_id)
        if found is None:
            missing.append(vuln_id)
    return missing


def baseline_row(label: dict, expected: list[dict], run: dict) -> dict:
    from tests.eval_set.run_eval import score_run

    row = score_run(label, expected, run)
    row["nonexistent_ids"] = " ".join(run.get("nonexistent_ids") or [])
    row["invalid_ids"] = " | ".join(run["invalid_ids"])
    return row


def write_results(labels: list[dict], runs: dict[str, dict], out: Path, model: str) -> list[dict]:
    """Score every run (in label order) and write the baseline CSVs and runs. Returns the summary rows."""
    from tests.eval_set.dataset import INPUT_TYPES
    from tests.eval_set.run_eval import summary_row, write_csv

    expected = load_expected()
    out.mkdir(parents=True, exist_ok=True)
    rows = [baseline_row(label, expected[label["id"]], runs[label["id"]]) for label in labels if label["id"] in runs]
    summary = []
    for group, members in [("overall", rows)] + [(t, [r for r in rows if r["type"] == t]) for t in INPUT_TYPES]:
        if members:
            summary.append({**summary_row(group, members),
                            "nonexistent": sum(len(r["nonexistent_ids"].split()) for r in members)})
    write_csv(out / "baseline_per_input.csv", rows, BASELINE_FIELDS)
    write_csv(out / "baseline_summary.csv", summary, BASELINE_SUMMARY_FIELDS)
    ordered = {label["id"]: runs[label["id"]] for label in labels if label["id"] in runs}
    (out / "baseline_runs.json").write_text(
        json.dumps({"model": model, "prompt": PROMPT_VERSION, "runs": ordered}, indent=2) + "\n", encoding="utf-8")
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--only", nargs="+", metavar="ID")
    parser.add_argument("--shard", metavar="K/N", help="run only part K of N (parallel CI jobs)")
    parser.add_argument("--rescore", nargs="+", type=Path, metavar="DIR",
                        help="run nothing: score the baseline_runs.json saved in these folders (e.g. CI shards)")
    parser.add_argument("--check-exists", action="store_true", help="look up every wrong ID in NVD/OSV")
    parser.add_argument("--out", type=Path, default=RESULTS_DIR)
    args = parser.parse_args(argv)

    from tests.eval_set.run_eval import load_runs, print_row, print_table, select

    model = os.environ.get("OLLAMA_MODEL") or DEFAULT_MODEL
    labels = load_labels()
    if args.rescore:
        runs = load_runs(args.rescore, "baseline_runs.json")
    else:
        service = None
        if args.check_exists:
            from src.retrieval import default_service
            service = default_service()
        expected = load_expected()
        runs = {}
        for label in select(labels, args.only, args.shard):
            run = run_baseline(label)
            if service is not None:
                wrong = baseline_row(label, expected[label["id"]], run)["hallucinated_ids"].split()
                run["nonexistent_ids"] = nonexistent(wrong, service)
            runs[label["id"]] = run
            print_row(baseline_row(label, expected[label["id"]], run))
            write_results(labels, runs, args.out, model)   # after every input: a timed-out CI job keeps its work

    summary = write_results(labels, runs, args.out, model)
    print_table(summary, f"Baseline ({model}, no retrieval)")
    print(f"\nWrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
