"""Print the evaluation summary as a Markdown table (GitHub Actions job summary).

    python tests/eval_set/ci_summary.py >> "$GITHUB_STEP_SUMMARY"
"""

import csv
import sys
from pathlib import Path

if __package__ in (None, ""):  # run as a file: make the project folder importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.eval_set.dataset import RESULTS_DIR, load_labels  # noqa: E402

COLUMNS = ["group", "inputs", "precision", "recall", "missed", "hallucinated", "severity_agreement"]


def table(path: Path, title: str, extra: list[str] = ()) -> list[str]:
    if not path.exists():
        return [f"### {title}", "", "_not run_", ""]
    with path.open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    columns = COLUMNS + [c for c in extra if rows and c in rows[0]]
    lines = [f"### {title}", "", "| " + " | ".join(columns) + " |", "|" + "---|" * len(columns)]
    lines += ["| " + " | ".join(row.get(c, "") for c in columns) + " |" for row in rows]
    return lines + [""]


def main(results: Path = RESULTS_DIR) -> int:
    lines = ["## Task 5 evaluation", ""]
    done = 0
    if (results / "pipeline_per_input.csv").exists():
        with (results / "pipeline_per_input.csv").open(encoding="utf-8") as handle:
            done = sum(1 for _ in csv.DictReader(handle))
    total = len(load_labels())
    if done < total:
        lines += [f"**Only {done} of {total} inputs finished** (a job failed or timed out).", ""]
    lines += table(results / "pipeline_summary.csv", "Pipeline (with retrieval)", ["guardrail_events", "errors"])
    lines += table(results / "baseline_summary.csv", "Model alone (no retrieval)", ["nonexistent", "errors"])
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
