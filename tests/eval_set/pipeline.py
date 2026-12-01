"""Task 5: run one evaluation input through the full pipeline and keep what each stage produced.

Two ways to run it (docs/task5-brief.md, section 3):

    run_inprocess(label)      Task 1 extract() -> Task 2 retrieve() -> Task 3 build_report(), in this process.
                              Used until Task 4's API exists, and for per-stage numbers.
    run_api(label, base_url)  POST {base_url}/analyze, the same call the Streamlit UI makes (proposal 2.3.1).

Both return the same plain dict (a "run"), which run_eval.py scores:

    {"extraction": {...} | None, "cards": [{id, aliases, severity, generated_by, text}],
     "guardrail_events": int, "incomplete": bool, "warnings": [...], "seconds": float, "error": str | None}

The teammates' modules are imported inside the functions, so this file (and its tests) work on a branch
that does not contain them yet.
"""

import time
from typing import Callable

from tests.eval_set.dataset import input_path, is_image, read_text

TEXT_FIELDS = ("explanation", "impact", "mitigation")


def card_view(card: dict) -> dict:
    """The parts of a Task 3 ReportCard the evaluation scores."""
    return {
        "id": card["vuln_id"],
        "aliases": list(card.get("aliases") or []),
        "severity": card.get("severity"),
        "generated_by": card.get("generated_by"),
        "text": " ".join(str(card.get(name) or "") for name in TEXT_FIELDS),
    }


def extraction_view(extraction: dict | None) -> dict | None:
    if extraction is None:
        return None
    keys = ("source_type", "packages", "cve_ids", "advisory_ids", "extraction_method", "ocr_confidence")
    return {key: extraction.get(key) for key in keys}


def _empty_run(seconds: float, error: str) -> dict:
    return {"extraction": None, "cards": [], "guardrail_events": 0, "incomplete": True,
            "warnings": [], "seconds": seconds, "error": error}


def run_inprocess(label: dict, *, use_graph: bool = False, max_llm: int | None = None, report_cache=None,
                  extract: Callable | None = None, retrieve: Callable | None = None,
                  build_report: Callable | None = None) -> dict:
    """Tasks 1-3 in this process. The three stage functions can be replaced (tests)."""
    if extract is None:
        from src.parser import extract
    if retrieve is None:
        from src.retrieval import retrieve
    if build_report is None:
        from src.analysis import build_report

    start = time.perf_counter()
    try:
        if is_image(label):
            extraction = extract(image=str(input_path(label)))
        else:
            extraction = extract(text=read_text(label))
        result = retrieve(extraction)
        report = build_report(result, use_graph=use_graph, max_llm=max_llm, cache=report_cache).model_dump()
        run = {
            "extraction": extraction_view(extraction),
            "cards": [card_view(card) for card in report["cards"]],
            "guardrail_events": len(report.get("guardrail_log") or []),
            "incomplete": bool(report.get("incomplete")),
            "warnings": list(extraction.get("warnings") or []) + list(report.get("warnings") or []),
            "error": None,
        }
    except Exception as error:   # one broken input must not stop the whole evaluation
        return _empty_run(time.perf_counter() - start, f"{type(error).__name__}: {error}")
    return {**run, "seconds": time.perf_counter() - start}


def run_api(label: dict, base_url: str, *, session=None, timeout: float = 600) -> dict:
    """POST /analyze with the pasted text (form field `text`) or the screenshot (file `image`).

    Expects Task 4's JSON: the Task 3 report (`cards`, `guardrail_log`, ...) at the top level or under
    `report`, and Task 1's output under `extraction` if the API returns it. Update this function if the
    agreed contract differs (docs/task5-brief.md, section 3).
    """
    import requests

    session = session or requests.Session()
    url = base_url.rstrip("/") + "/analyze"
    start = time.perf_counter()
    try:
        if is_image(label):
            with open(input_path(label), "rb") as handle:
                response = session.post(url, files={"image": (label["file"], handle, "image/png")}, timeout=timeout)
        else:
            response = session.post(url, data={"text": read_text(label)}, timeout=timeout)
        response.raise_for_status()
        body = response.json()
        report = body.get("report", body) if isinstance(body, dict) else body
        if not isinstance(report, dict):
            raise TypeError(f"expected a JSON object with the report, got {type(report).__name__}")
        run = {
            "extraction": extraction_view(body.get("extraction")),
            "cards": [card_view(card) for card in report.get("cards", [])],
            "guardrail_events": len(report.get("guardrail_log") or []),
            "incomplete": bool(report.get("incomplete")),
            "warnings": list(report.get("warnings") or []),
            "error": None,
        }
    except Exception as error:   # one broken response must not stop the whole evaluation
        return _empty_run(time.perf_counter() - start, f"{type(error).__name__}: {error}")
    return {**run, "seconds": time.perf_counter() - start}
