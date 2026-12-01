"""Task 4 - the pipeline behind POST /analyze (proposal 2.2.5, 2.3.1 and Table 12).

    from src.api.pipeline import run_pipeline
    body = run_pipeline(text=pasted_text)          # or run_pipeline(image=png_bytes)

It calls the three components in order and returns one plain dict (the API's JSON):

    Task 1 extract()  ->  Task 2 retrieve()  ->  Task 3 analyze()   (Neo4j load + query + report)

Response shape (agreed with Task 5's run_api(): report under "report", Task 1 output under "extraction"):

    {
      "status":   "ok" | "no_vulnerabilities" | "nothing_found",
      "message":  text the UI shows above the cards,
      "extraction": Task 1's dict (packages, cve_ids, advisory_ids, extraction_method, ocr_confidence, raw_text...),
      "report":     Task 3's dict (cards most severe first, guardrail_log, warnings, incomplete, graph_used),
      "recommended_upgrades": {package: lowest version that fixes all its vulnerabilities},
      "warnings":   Task 1 + Task 2/3 warnings, without duplicates (the UI shows these),
      "nvd_notice": the notice NVD asks every app to show,
      "timings":    seconds per stage
    }

The teammates' modules are imported inside the functions, so this file and its tests work on a branch
that does not contain them yet (same approach as Task 5).
"""

import threading
import time
from typing import Any, Callable

NVD_NOTICE = "This product uses data from the NVD API but is not endorsed or certified by the NVD."

MAX_TEXT_CHARS = 200_000            # the longest evaluation input is about 12,000 characters
MAX_IMAGE_BYTES = 10 * 1024 * 1024  # proposal: PNG/JPG screenshots, 10 MB is far more than a screenshot needs

MESSAGES = {
    "ok": "Vulnerabilities found. The most severe are shown first.",
    "no_vulnerabilities": "Packages were found, but no known vulnerability affects these versions.",
    "nothing_found": ("No packages, versions or vulnerability IDs were found in the input. Paste scanner output, "
                      "a log, a stack trace or a requirements file, or upload a clearer screenshot."),
}

# One analysis at a time: Ollama and EasyOCR on a laptop cannot run two requests faster than one after the other.
_LOCK = threading.Lock()


class InputError(ValueError):
    """The request itself is wrong (no input, both inputs, not an image...). The API answers 400."""


class PipelineError(RuntimeError):
    """A component raised. `stage` is "extract", "retrieve" or "report". The API answers 500."""

    def __init__(self, stage: str, error: Exception):
        super().__init__(f"The analysis failed while running {stage}(): {type(error).__name__}: {error}")
        self.stage = stage


def _as_dict(value: Any) -> dict:
    """Task 2 and Task 3 return Pydantic models; Task 1 returns a dict. The API needs plain dicts."""
    return value.model_dump() if hasattr(value, "model_dump") else dict(value)


def _unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(item for item in items if item))


def nothing_found(extraction: dict) -> bool:
    """True when Task 1 found no package and no ID, so there is nothing to look up (proposal 2.3.1)."""
    return not (extraction.get("packages") or extraction.get("cve_ids") or extraction.get("advisory_ids"))


def empty_report() -> dict:
    """The report when nothing was looked up: same keys as Task 3's Report."""
    return {"cards": [], "guardrail_log": [], "warnings": [], "incomplete": False, "graph_used": False}


def check_input(text: str | None, image: bytes | None) -> None:
    """Raise InputError unless exactly one of text and image was given and it is usable."""
    has_text = bool(text and text.strip())
    if has_text and image:
        raise InputError("Send either pasted text or a screenshot, not both.")
    if not has_text and not image:
        raise InputError("Paste some text or upload a screenshot.")
    if has_text and len(text) > MAX_TEXT_CHARS:
        raise InputError(f"The text is too long ({len(text):,} characters; the limit is {MAX_TEXT_CHARS:,}).")
    if image:
        if len(image) > MAX_IMAGE_BYTES:
            raise InputError("The screenshot is larger than 10 MB.")
        if not (image.startswith(b"\x89PNG\r\n\x1a\n") or image.startswith(b"\xff\xd8\xff")):
            raise InputError("The screenshot must be a PNG or JPG image.")


def run_pipeline(text: str | None = None, image: bytes | None = None, *,
                 extract: Callable | None = None, retrieve: Callable | None = None,
                 analyze: Callable | None = None, report_options: dict | None = None) -> dict:
    """Run one input through Tasks 1-3 and return the API response (see the module docstring).

    extract / retrieve / analyze replace the real components (tests). report_options are passed to
    Task 3's analyze(), e.g. {"driver": neo4j_driver, "use_graph": True}.
    Raises InputError for a bad request and PipelineError when a component fails.
    """
    check_input(text, image)
    if extract is None:
        from src.parser import extract
    if retrieve is None:
        from src.retrieval import retrieve
    if analyze is None:
        from src.analysis import analyze

    timings: dict[str, float] = {}
    with _LOCK:
        start = time.perf_counter()
        try:
            extraction = _as_dict(extract(image=image) if image else extract(text=text))
        except Exception as error:
            raise PipelineError("extract", error) from error
        timings["extract"] = time.perf_counter() - start

        upgrades: dict[str, str] = {}
        if nothing_found(extraction):
            report = empty_report()
        else:
            stage_start = time.perf_counter()
            try:
                result = retrieve(extraction)
            except Exception as error:
                raise PipelineError("retrieve", error) from error
            timings["retrieve"] = time.perf_counter() - stage_start
            upgrades = dict(_as_dict(result).get("recommended_upgrades") or {})

            stage_start = time.perf_counter()
            try:
                report = _as_dict(analyze(result, **(report_options or {})))
            except Exception as error:
                raise PipelineError("report", error) from error
            timings["report"] = time.perf_counter() - stage_start
        timings["total"] = time.perf_counter() - start

    if nothing_found(extraction):
        status = "nothing_found"
    elif report.get("cards"):
        status = "ok"
    else:
        status = "no_vulnerabilities"

    return {
        "status": status,
        "message": MESSAGES[status],
        "extraction": extraction,
        "report": report,
        "recommended_upgrades": upgrades,
        "warnings": _unique(list(extraction.get("warnings") or []) + list(report.get("warnings") or [])),
        "nvd_notice": NVD_NOTICE,
        "timings": {stage: round(seconds, 2) for stage, seconds in timings.items()},
    }


def analyze_request(text: str | None = None, image: bytes | None = None, **pipeline_options) -> tuple[int, dict]:
    """(HTTP status, JSON body) for one POST /analyze. Keeps main.py thin and lets the tests run without FastAPI."""
    try:
        return 200, run_pipeline(text=text, image=image, **pipeline_options)
    except InputError as error:
        return 400, {"detail": str(error)}
    except PipelineError as error:
        return 500, {"detail": str(error), "stage": error.stage}
