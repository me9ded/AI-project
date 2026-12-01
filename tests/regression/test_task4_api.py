"""Review findings on PR #6 (Task 4, API and Streamlit): https://github.com/me9ded/AI-project/pull/6

CodeRabbit's review (3 comments) and Amine's review comment (items 1-9). The pipeline's three components
are replaced with small fakes (run_pipeline's extract/retrieve/analyze arguments), health checks get a
fake `get`, and the network is disabled.
"""

import importlib.abc
import importlib.machinery
import re
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("src.api", reason="Task 4 (src/api) is not merged yet")

from src.api import health as health_checks  # noqa: E402
from src.api import pipeline  # noqa: E402
from src.api.pipeline import analyze_request, run_pipeline  # noqa: E402
from tests.regression._findings import open_bug  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parents[2]

LOG4SHELL_EXTRACTION = {
    "source_type": "raw-log", "extraction_method": "regex", "raw_text": "log4j-core-2.14.1.jar",
    "packages": [{"name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1", "ecosystem": "Maven"}],
    "cve_ids": [], "advisory_ids": [], "ocr_confidence": None, "warnings": [],
}
ID_ONLY_EXTRACTION = {**LOG4SHELL_EXTRACTION, "packages": [], "cve_ids": ["CVE-2099-0001"],
                      "raw_text": "CVE-2099-0001"}


def fakes(extraction: dict, *, incomplete: bool) -> dict:
    """run_pipeline options: Task 1 returns `extraction`, Task 2 finds nothing, Task 3 gives no cards."""
    return {
        "extract": lambda text=None, image=None: extraction,
        "retrieve": lambda found: {"records": [], "recommended_upgrades": {}, "incomplete": incomplete,
                                   "warnings": ["OSV.dev could not be reached"] if incomplete else []},
        "analyze": lambda result, **options: {"cards": [], "guardrail_log": [], "warnings": [],
                                              "incomplete": incomplete, "graph_used": False},
    }


class FakeResponse:
    def __init__(self, status_code=200, body=None):
        self.status_code = status_code
        self._body = body or {}

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class RecordingGet:
    """A fake requests.get: answers `status` to everyone and remembers each call."""

    def __init__(self, status=200):
        self.status = status
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return FakeResponse(self.status, {"models": []})

    def to_nvd(self):
        return [(url, kwargs) for url, kwargs in self.calls if "nvd.nist.gov" in url]


def health_env(tmp_path, **extra) -> dict:
    return {"NEO4J_URI": "", "CVE_CACHE_PATH": str(tmp_path / "none.sqlite3"), **extra}


# --- same issues CodeRabbit raised ----------------------------------------------------------------

@open_bug(6, "CodeRabbit (Major) / Amine", "#1")
def test_incomplete_lookup_is_not_reported_as_no_vulnerabilities():
    """Offline with an empty cache, log4j-core 2.14.1 was shown as 'no known vulnerability affects these versions'."""
    body = run_pipeline(text="log4j-core-2.14.1.jar", **fakes(LOG4SHELL_EXTRACTION, incomplete=True))
    assert body["status"] != "no_vulnerabilities"
    assert "no known vulnerability" not in body["message"].lower()


@open_bug(6, "CodeRabbit / Amine", "#2")
@pytest.mark.parametrize("status", [403, 429])
def test_rejected_nvd_request_is_a_failed_health_check(status):
    """NVD answers 403 when rate-limited; anything below 500 counted as 'NVD answers'."""
    check = health_checks.check_url("NVD", health_checks.NVD_URL, get=RecordingGet(status))
    assert check["ok"] is False


@open_bug(6, "Amine", "#2 (health check uses up the NVD rate limit)")
def test_repeated_health_checks_do_not_each_call_nvd(tmp_path):
    """The sidebar refreshes /health every 30 s; unkeyed NVD allows 5 requests per 30 s for everything."""
    get = RecordingGet()
    for _ in range(3):
        health_checks.health(driver=None, env=health_env(tmp_path), get=get)
    assert len(get.to_nvd()) <= 1


@open_bug(6, "Amine", "#2 (NVD_API_KEY not sent)")
def test_nvd_health_check_sends_the_api_key(tmp_path):
    get = RecordingGet()
    health_checks.health(driver=None, env=health_env(tmp_path, NVD_API_KEY="test-key"), get=get)
    assert all((kwargs.get("headers") or {}).get("apiKey") == "test-key" for _, kwargs in get.to_nvd())


@open_bug(6, "CodeRabbit", "README (.venv in each terminal)")
def test_readme_activates_the_venv_in_every_terminal():
    """`uvicorn` and `streamlit` live in .venv; activating it in the first terminal does not help the others."""
    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    if "uvicorn src.api.main:app" not in readme:
        pytest.skip("the README has no run instructions for the API yet")
    code = next(block for block in readme.split("```") if "uvicorn src.api.main:app" in block)
    terminals = re.split(r"^# terminal \d+.*$", code, flags=re.MULTILINE)[1:]   # [0] is the one-time set-up
    for terminal in terminals:
        if "uvicorn " in terminal or "streamlit run" in terminal:
            assert "activate" in terminal or ".venv/" in terminal or ".venv\\" in terminal, terminal


# --- not covered by CodeRabbit --------------------------------------------------------------------

@open_bug(6, "Amine", "#4")
def test_pasted_text_wins_over_an_old_uploaded_file(monkeypatch):
    """st.file_uploader keeps the last file across reruns, so new pasted text was silently ignored."""
    pytest.importorskip("streamlit")
    import requests
    import streamlit
    from streamlit.testing.v1 import AppTest

    sent = []

    def fake_post(url, data=None, files=None, **kwargs):
        sent.append(data or files)
        raise requests.ConnectionError("no API in the test")

    def no_api(*args, **kwargs):
        raise requests.ConnectionError("no API in the test")

    old_file = SimpleNamespace(name="requirements.txt", getvalue=lambda: b"jinja2==2.10\n")
    real_uploader = streamlit.file_uploader

    def uploader(label, *args, **kwargs):
        if "text file" in label:
            return old_file              # the requirements.txt opened for the previous analysis
        return real_uploader(label, *args, **kwargs)

    monkeypatch.setattr(requests, "post", fake_post)
    monkeypatch.setattr(requests, "get", no_api)
    monkeypatch.setattr(streamlit, "file_uploader", uploader)

    app = AppTest.from_file(str(PROJECT_ROOT / "src" / "frontend" / "app.py"), default_timeout=30).run()
    pasted = "Classpath: /opt/app/lib/log4j-core-2.14.1.jar"
    app.text_area[0].input(pasted)
    next(b for b in app.button if b.label == "Analyze").click()
    app.run()
    assert sent, "the form did not call the API"
    assert sent[-1] == {"text": pasted}


@open_bug(6, "Amine", "#5")
def test_a_busy_pipeline_answers_instead_of_queueing_forever(monkeypatch):
    """_LOCK had no timeout: requests the client gave up on still ran later and blocked everything after."""
    monkeypatch.setattr(pipeline, "LOCK_TIMEOUT", 0.2, raising=False)   # whatever the fix names it
    answers = []
    worker = threading.Thread(daemon=True, target=lambda: answers.append(
        analyze_request(text="log4j-core-2.14.1.jar", **fakes(LOG4SHELL_EXTRACTION, incomplete=False))))
    pipeline._LOCK.acquire()            # another analysis is running
    try:
        worker.start()
        worker.join(timeout=3)
        finished_while_busy = not worker.is_alive()
    finally:
        pipeline._LOCK.release()
        worker.join(timeout=3)
    assert finished_while_busy
    assert answers[0][0] != 200


# --- minor ----------------------------------------------------------------------------------------

@open_bug(6, "Amine", "#6")
def test_neo4j_health_check_respects_the_timeout(monkeypatch, tmp_path):
    """verify_connectivity() used the driver's own timeout (30 s), longer than the UI's 20 s for /health."""
    monkeypatch.setattr(health_checks, "TIMEOUT", 0.2)

    class HangingDriver:
        def verify_connectivity(self):
            time.sleep(1.5)

    start = time.perf_counter()
    body = health_checks.health(driver=HangingDriver(), env=health_env(tmp_path, NEO4J_URI="bolt://db:7687"),
                                get=RecordingGet())
    assert time.perf_counter() - start < 1.0
    assert body["checks"]["neo4j"]["ok"] is False


@open_bug(6, "Amine", "#7")
def test_id_only_input_does_not_say_packages_were_found():
    body = run_pipeline(text="CVE-2099-0001", **fakes(ID_ONLY_EXTRACTION, incomplete=False))
    assert "packages were found" not in body["message"].lower()


@open_bug(6, "Amine", "#8")
def test_empty_screenshot_says_so():
    """`image_bytes or None` turned a 0-byte upload into 'Paste some text or upload a screenshot.'"""
    pytest.importorskip("fastapi")
    pytest.importorskip("multipart")
    from fastapi.testclient import TestClient

    from src.api.main import app

    client = TestClient(app)   # no `with`: the start-up (OCR, Neo4j) is not run
    response = client.post("/analyze", files={"image": ("shot.png", b"", "image/png")})
    assert response.status_code == 400
    assert "empty" in response.json()["detail"].lower()


class _BrokenGraphFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """src.graph is on the branch, but one of its own imports fails (e.g. neo4j is not installed)."""

    def find_spec(self, name, path=None, target=None):
        if name == "src.graph":
            return importlib.machinery.ModuleSpec(name, self, is_package=True)
        return None

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        raise ModuleNotFoundError("No module named 'neo4j'", name="neo4j")


@open_bug(6, "Amine", "#9")
def test_graph_import_error_is_not_blamed_on_a_missing_branch(monkeypatch):
    pytest.importorskip("fastapi")
    from src.api import main

    for name in [n for n in sys.modules if n == "src.graph" or n.startswith("src.graph.")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setattr(sys, "meta_path", [_BrokenGraphFinder(), *sys.meta_path])
    driver, note = main.open_graph()
    assert driver is None
    assert "not on this branch" not in (note or "")
