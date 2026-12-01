"""Task 4 - the FastAPI app (proposal 2.2.5 and Table 12).

Start it from the project folder:

    uvicorn src.api.main:app --port 8000

    POST /analyze   form field `text` (pasted text) or file `image` (PNG/JPG screenshot) -> report JSON
    GET  /health    Ollama, Neo4j, OSV.dev, NVD and the cache: what is reachable right now
    GET  /docs      FastAPI's page for trying both endpoints by hand

At start-up the app loads the OCR model once (about 20 s, Task 1's get_reader()) and opens one Neo4j
connection (Task 3). Set OCR_WARMUP=0 to skip the OCR step, e.g. when only pasted text is used.
The work is in pipeline.py and health.py, so the tests can run them without a server.
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, File, Form, UploadFile
from fastapi.responses import JSONResponse

from src.api import health as health_checks
from src.api.pipeline import MAX_IMAGE_BYTES, analyze_request

log = logging.getLogger("cve_tracker.api")

# Filled at start-up; read by the endpoints.
STATE: dict = {"driver": None, "startup_warnings": []}


def open_graph():
    """One Neo4j driver for the whole app (Task 3 asks for this). None if Neo4j is off or not configured."""
    try:
        from src.graph import GraphUnavailable, connect
    except ImportError:
        return None, "Task 3 (src/graph) is not on this branch"
    try:
        return connect(), None
    except GraphUnavailable as error:
        return None, f"Neo4j is not used: {error}"


def warm_up_ocr() -> str | None:
    """Load EasyOCR now, so the first screenshot is not 20 s slower (Task 1's advice)."""
    if (health_checks.settings().get("OCR_WARMUP") or "1").strip() == "0":
        return None
    try:
        from src.parser.ocr import get_reader

        get_reader()
    except Exception as error:   # no EasyOCR, no models offline...: pasted text still works
        return f"The OCR model could not be loaded ({type(error).__name__}: {error}); screenshots will not work."
    return None


@asynccontextmanager
async def lifespan(app: FastAPI):
    driver, graph_note = open_graph()
    STATE["driver"] = driver
    STATE["startup_warnings"] = [note for note in (graph_note, warm_up_ocr()) if note]
    for note in STATE["startup_warnings"]:
        log.warning(note)
    yield
    if driver is not None:
        driver.close()


app = FastAPI(
    title="AI-Powered CVE Tracker",
    description="CST8327 Group 5. Paste scanner output, a log or a screenshot; get a grounded vulnerability report.",
    version="1.0.0",
    lifespan=lifespan,
)


@app.post("/analyze")
def analyze(text: str | None = Form(None), image: UploadFile | None = File(None)):
    """Run Tasks 1-3 on pasted text or a screenshot. A plain `def`, so FastAPI runs it in a worker thread."""
    image_bytes = None
    if image is not None:
        image_bytes = image.file.read(MAX_IMAGE_BYTES + 1)   # one byte more, so "too large" can be detected
    driver = STATE["driver"]
    status, body = analyze_request(text=text, image=image_bytes or None,
                                   report_options={"driver": driver, "use_graph": driver is not None})
    return JSONResponse(body, status_code=status)


@app.get("/health")
def health():
    body = health_checks.health(driver=STATE["driver"])
    body["startup_warnings"] = STATE["startup_warnings"]
    return body
