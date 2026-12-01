"""Charts for the report and slides: the pipeline vs the no-retrieval baseline (proposal 4.1, step 5).

Run after run_eval.py and baseline.py (needs matplotlib):

    python tests/eval_set/make_charts.py

Reads results/pipeline_summary.csv and results/baseline_summary.csv and writes three PNGs to results/:

    overall_precision_recall.png   precision and recall, overall
    hallucinated_by_type.png       hallucinated IDs per input type
    recall_by_type.png             recall per input type

The CSVs are the table view of every chart. Colours: blue = pipeline, orange = baseline (checked for
colour-blind separation); every bar carries its value, so the colour is never the only cue.
"""

import csv
import sys
from pathlib import Path

if __package__ in (None, ""):  # run as a file: make the project folder importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from tests.eval_set.dataset import RESULTS_DIR  # noqa: E402

PIPELINE = ("Pipeline (with retrieval)", "#257de0")
BASELINE = ("Llama 3.1 8B alone (no retrieval)", "#f47230")
TEXT, MUTED, GRID = "#191919", "#666666", "#e5e5e5"


def read_summary(path: Path) -> dict[str, dict]:
    with path.open(encoding="utf-8") as handle:
        return {row["group"]: row for row in csv.DictReader(handle)}


def number(value: str) -> float | None:
    return None if value in ("", "-", None) else float(value)


def input_counts(pipe: dict, base: dict) -> str:
    """"33 inputs", or both counts and a warning when one run is missing inputs (e.g. a timed-out CI shard)."""
    n_pipe, n_base = pipe["overall"]["inputs"], base["overall"]["inputs"]
    if n_pipe == n_base:
        return f"{n_pipe} inputs"
    return f"pipeline {n_pipe} vs baseline {n_base} inputs, partial comparison"


def _style(ax, title: str) -> None:
    ax.set_title(title, loc="left", fontsize=13, color=TEXT, pad=14)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(MUTED)
    ax.tick_params(colors=MUTED, length=0)
    ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def grouped_bars(ax, labels: list[str], series: list[tuple[str, str, list]], fmt: str) -> None:
    """Thin bars, a small gap between the pair, the value written on every bar ('n/a' when undefined)."""
    width, gap = 0.34, 0.03
    for index, (name, colour, values) in enumerate(series):
        offset = (index - (len(series) - 1) / 2) * (width + gap)
        for x, value in enumerate(values):
            height = value or 0
            ax.bar(x + offset, height, width, color=colour, label=name if x == 0 else None)
            text = "n/a" if value is None else format(value, fmt)
            ax.annotate(text, (x + offset, height), xytext=(0, 3), textcoords="offset points",
                        ha="center", va="bottom", fontsize=9, color=TEXT)
    ax.set_xticks(range(len(labels)), labels, color=TEXT)
    ax.legend(frameon=False, loc="upper left", bbox_to_anchor=(0, -0.12), ncol=2, labelcolor=TEXT)


def save(fig, name: str, out: Path) -> None:
    fig.tight_layout()
    fig.savefig(out / name, dpi=200, facecolor="white")
    plt.close(fig)
    print(f"Wrote {name}")


def main(out: Path = RESULTS_DIR) -> int:
    pipe = read_summary(out / "pipeline_summary.csv")
    base = read_summary(out / "baseline_summary.csv")
    types = [group for group in pipe if group != "overall" and group in base]

    fig, ax = plt.subplots(figsize=(6.4, 4.2))
    metrics = ["precision", "recall"]
    grouped_bars(ax, ["Precision", "Recall"], [
        (PIPELINE[0], PIPELINE[1], [number(pipe["overall"][m]) for m in metrics]),
        (BASELINE[0], BASELINE[1], [number(base["overall"][m]) for m in metrics]),
    ], ".2f")
    ax.set_ylim(0, 1.1)
    _style(ax, f"Overall precision and recall ({input_counts(pipe, base)})")
    save(fig, "overall_precision_recall.png", out)

    fig, ax = plt.subplots(figsize=(9, 4.4))
    grouped_bars(ax, types, [
        (PIPELINE[0], PIPELINE[1], [number(pipe[t]["hallucinated"]) for t in types]),
        (BASELINE[0], BASELINE[1], [number(base[t]["hallucinated"]) for t in types]),
    ], ".0f")
    _style(ax, "Hallucinated vulnerability IDs per input type (lower is better)")
    save(fig, "hallucinated_by_type.png", out)

    fig, ax = plt.subplots(figsize=(9, 4.4))
    with_expected = [t for t in types if (number(pipe[t]["expected"]) or 0) > 0]
    grouped_bars(ax, with_expected, [
        (PIPELINE[0], PIPELINE[1], [number(pipe[t]["recall"]) for t in with_expected]),
        (BASELINE[0], BASELINE[1], [number(base[t]["recall"]) for t in with_expected]),
    ], ".2f")
    ax.set_ylim(0, 1.15)
    _style(ax, "Recall per input type (share of expected vulnerabilities found)")
    save(fig, "recall_by_type.png", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
