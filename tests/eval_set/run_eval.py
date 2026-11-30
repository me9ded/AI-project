"""Run the evaluation set through the pipeline and write the results (docs/task5-brief.md, section 5).

Run from the project folder, with Tasks 1-3 available and Ollama running:

    python tests/eval_set/run_eval.py                          # in-process: extract -> retrieve -> report
    python tests/eval_set/run_eval.py --api http://localhost:8000   # through Task 4's POST /analyze
    python tests/eval_set/run_eval.py --only e01 e09           # a few inputs
    python tests/eval_set/run_eval.py --graph                  # use Neo4j (needs NEO4J_URI in .env)

Writes to tests/eval_set/results/:
    pipeline_per_input.csv      one row per input
    pipeline_summary.csv        overall and per input type
    extraction_by_method.csv    Task 1 package accuracy per extraction_method
    pipeline_runs.json          everything each stage returned, for checking a surprising number
"""

import argparse
import csv
import json
import sys
from pathlib import Path

if __package__ in (None, ""):  # run as a file: make the project folder importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.eval_set.dataset import INPUT_TYPES, RESULTS_DIR, load_expected, load_labels  # noqa: E402
from tests.eval_set.metrics import (  # noqa: E402
    find_ids,
    merge_units,
    score_extraction,
    score_ids,
    score_severity,
    summarise,
)

ROW_FIELDS = [
    "input_id", "type", "file", "source_type", "extraction_method",
    "pkg_tp", "pkg_fp", "pkg_fn", "extraction_exact",
    "expected", "reported", "tp", "missed", "hallucinated", "precision", "recall",
    "missed_ids", "hallucinated_ids", "other_ids_in_text",
    "severity_agree", "severity_compared", "cards_llm", "cards_template", "guardrail_events",
    "incomplete", "seconds", "error",
]
SUMMARY_FIELDS = [
    "group", "inputs", "expected", "reported", "true_positives", "precision", "recall", "missed",
    "hallucinated", "inputs_with_hallucination", "other_ids_in_text", "severity_agreement",
    "extraction_precision", "extraction_recall", "extraction_exact_inputs", "guardrail_events",
    "cards_llm", "cards_template", "errors", "mean_seconds",
]


def _join(items) -> str:
    return " ".join(items)


def score_run(label: dict, expected: list[dict], run: dict) -> dict:
    """One CSV row for one input."""
    ids = score_ids(expected, run["cards"])
    agree, compared = score_severity(expected, run["cards"])
    extraction = run["extraction"]
    pkg = score_extraction(label["packages"], extraction["packages"] if extraction else [])

    known = set().union(*(u["ids"] for u in merge_units(expected))) if expected else set()
    in_text = [i for card in run["cards"] for i in find_ids(card["text"]) if i.upper() not in known]

    return {
        "input_id": label["id"],
        "type": label["type"],
        "file": label["file"],
        "source_type": extraction["source_type"] if extraction else "",
        "extraction_method": extraction["extraction_method"] if extraction else "",
        "pkg_tp": pkg.true_positives,
        "pkg_fp": pkg.false_positives,
        "pkg_fn": pkg.false_negatives,
        "extraction_exact": pkg.exact,
        "expected": ids.expected,
        "reported": ids.reported,
        "tp": ids.true_positives,
        "missed": len(ids.missed),
        "hallucinated": len(ids.hallucinated),
        "precision": ids.precision,
        "recall": ids.recall,
        "missed_ids": _join(ids.missed),
        "hallucinated_ids": _join(ids.hallucinated),
        "other_ids_in_text": _join(dict.fromkeys(in_text)),
        "severity_agree": agree,
        "severity_compared": compared,
        "cards_llm": sum(1 for c in run["cards"] if c.get("generated_by") == "llm"),
        "cards_template": sum(1 for c in run["cards"] if c.get("generated_by") == "template"),
        "guardrail_events": run["guardrail_events"],
        "incomplete": run["incomplete"],
        "seconds": round(run["seconds"], 2),
        "error": run["error"] or "",
    }


def _ratio(part: int, whole: int) -> float | None:
    return part / whole if whole else None


def summary_row(group: str, rows: list[dict]) -> dict:
    totals = summarise(rows)
    pkg_tp = sum(r["pkg_tp"] for r in rows)
    return {
        "group": group,
        **totals,
        "other_ids_in_text": sum(len(r["other_ids_in_text"].split()) for r in rows),
        "severity_agreement": _ratio(sum(r["severity_agree"] for r in rows), sum(r["severity_compared"] for r in rows)),
        "extraction_precision": _ratio(pkg_tp, pkg_tp + sum(r["pkg_fp"] for r in rows)),
        "extraction_recall": _ratio(pkg_tp, pkg_tp + sum(r["pkg_fn"] for r in rows)),
        "extraction_exact_inputs": sum(1 for r in rows if r["extraction_exact"]),
        "guardrail_events": sum(r["guardrail_events"] for r in rows),
        "cards_llm": sum(r["cards_llm"] for r in rows),
        "cards_template": sum(r["cards_template"] for r in rows),
        "errors": sum(1 for r in rows if r["error"]),
        "mean_seconds": _ratio(sum(r["seconds"] for r in rows), len(rows)),
    }


def summary_rows(rows: list[dict]) -> list[dict]:
    """Overall first, then one row per input type that has inputs."""
    groups = [summary_row("overall", rows)]
    for kind in INPUT_TYPES:
        members = [r for r in rows if r["type"] == kind]
        if members:
            groups.append(summary_row(kind, members))
    return groups


def method_rows(rows: list[dict]) -> list[dict]:
    """Task 1 package accuracy per extraction_method (proposal 4.2: 'broken down by extraction_method')."""
    out = []
    for method in sorted({r["extraction_method"] for r in rows if r["extraction_method"]}):
        members = [r for r in rows if r["extraction_method"] == method]
        tp = sum(r["pkg_tp"] for r in members)
        out.append({
            "extraction_method": method,
            "inputs": len(members),
            "exact_inputs": sum(1 for r in members if r["extraction_exact"]),
            "packages_correct": tp,
            "packages_wrong": sum(r["pkg_fp"] for r in members),
            "packages_missed": sum(r["pkg_fn"] for r in members),
            "precision": _ratio(tp, tp + sum(r["pkg_fp"] for r in members)),
            "recall": _ratio(tp, tp + sum(r["pkg_fn"] for r in members)),
        })
    return out


def _fmt(value) -> str:
    if value is None:
        return "-"
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value)


def write_csv(path: Path, rows: list[dict], fields: list[str] | None = None) -> None:
    fields = fields or (list(rows[0]) if rows else [])
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: _fmt(row.get(key)) for key in fields})


def print_table(summary: list[dict], title: str) -> None:
    print(f"\n{title}")
    print(f"{'group':<13}{'inputs':>7}{'precision':>11}{'recall':>8}{'missed':>8}{'halluc.':>9}{'sev.agree':>11}")
    for row in summary:
        print(f"{row['group']:<13}{row['inputs']:>7}{_fmt(row['precision']):>11}{_fmt(row['recall']):>8}"
              f"{row['missed']:>8}{row['hallucinated']:>9}{_fmt(row.get('severity_agreement')):>11}")


def select(labels: list[dict], only: list[str] | None = None, shard: str | None = None) -> list[dict]:
    """The inputs to run: `only` keeps the given IDs; `shard` "K/N" keeps every N-th input starting at K
    (1-based), so N parallel jobs (GitHub Actions matrix) together run every input exactly once."""
    chosen = [label for label in labels if not only or label["id"] in only]
    if shard:
        k, n = (int(part) for part in shard.split("/"))
        if not 1 <= k <= n:
            raise ValueError(f"--shard must be K/N with 1 <= K <= N, got {shard!r}")
        chosen = chosen[k - 1::n]
    return chosen


def load_runs(paths: list[Path], name: str) -> dict[str, dict]:
    """Merge the saved runs of several jobs (`name` = pipeline_runs.json or baseline_runs.json in each folder)."""
    runs: dict[str, dict] = {}
    for path in paths:
        if not (path / name).exists():   # a job that failed before its first input
            print(f"warning: no {name} in {path}, skipped")
            continue
        data = json.loads((path / name).read_text(encoding="utf-8"))
        runs.update(data.get("runs", data))
    return runs


def print_row(row: dict) -> None:
    print(f"{row['input_id']} {row['type']:<12} expected {row['expected']:>3}  reported {row['reported']:>3}  "
          f"missed {row['missed']:>3}  hallucinated {row['hallucinated']}  "
          f"{row['seconds']:>6.1f}s {row['error']}", flush=True)


def write_results(labels: list[dict], runs: dict[str, dict], out: Path) -> list[dict]:
    """Score every run (in label order) and write the pipeline CSVs and runs. Returns the summary rows."""
    expected = load_expected()
    out.mkdir(parents=True, exist_ok=True)
    rows = [score_run(label, expected[label["id"]], runs[label["id"]]) for label in labels if label["id"] in runs]
    summary = summary_rows(rows)
    write_csv(out / "pipeline_per_input.csv", rows, ROW_FIELDS)
    write_csv(out / "pipeline_summary.csv", summary, SUMMARY_FIELDS)
    write_csv(out / "extraction_by_method.csv", method_rows(rows))
    ordered = {label["id"]: runs[label["id"]] for label in labels if label["id"] in runs}
    (out / "pipeline_runs.json").write_text(json.dumps(ordered, indent=2) + "\n", encoding="utf-8")
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--api", metavar="URL", help="call Task 4's POST /analyze instead of running in-process")
    parser.add_argument("--only", nargs="+", metavar="ID", help="input IDs to run, e.g. e01 e09")
    parser.add_argument("--shard", metavar="K/N", help="run only part K of N (parallel CI jobs)")
    parser.add_argument("--rescore", nargs="+", type=Path, metavar="DIR",
                        help="run nothing: score the pipeline_runs.json saved in these folders (e.g. CI shards)")
    parser.add_argument("--graph", action="store_true", help="build reports through Neo4j (in-process mode)")
    parser.add_argument("--max-llm", type=int, default=None, help="override REPORT_MAX_LLM")
    parser.add_argument("--out", type=Path, default=RESULTS_DIR)
    args = parser.parse_args(argv)

    labels = load_labels()
    if args.rescore:
        runs = load_runs(args.rescore, "pipeline_runs.json")
    else:
        from tests.eval_set.pipeline import run_api, run_inprocess

        expected = load_expected()
        runs = {}
        for label in select(labels, args.only, args.shard):
            if args.api:
                run = run_api(label, args.api)
            else:
                run = run_inprocess(label, use_graph=args.graph, max_llm=args.max_llm)
            runs[label["id"]] = run
            print_row(score_run(label, expected[label["id"]], run))
            write_results(labels, runs, args.out)   # after every input: a timed-out CI job keeps its work

    summary = write_results(labels, runs, args.out)
    print_table(summary, "Pipeline (with retrieval)")
    print(f"\nWrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
