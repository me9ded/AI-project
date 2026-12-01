"""Task 4: the pipeline glue, POST /analyze, GET /health and the result-card helpers.

No network, Ollama, Neo4j or OCR: the three components are replaced by small fakes. Two groups of tests
skip themselves when something is missing:
  - the FastAPI endpoint tests need `fastapi` and `httpx` (in requirements.txt);
  - the integration test needs Tasks 1 and 3 on the branch (src/parser, src/analysis).
"""

import json
from pathlib import Path

import pytest

from src.api import health as health_checks
from src.api.pipeline import (
    MAX_IMAGE_BYTES,
    NVD_NOTICE,
    InputError,
    PipelineError,
    analyze_request,
    run_pipeline,
)
from src.frontend import components as ui

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
JPG = b"\xff\xd8\xff\xe0" + b"\x00" * 16

LOG4SHELL_EXTRACTION = {
    "source_type": "raw-log",
    "packages": [{"name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1", "ecosystem": "Maven"}],
    "cve_ids": [], "advisory_ids": [], "extraction_method": "regex", "raw_text": "...",
    "ocr_confidence": None, "warnings": ["w-extract"],
}


def card(vuln_id="CVE-2021-44228", severity="CRITICAL", **extra):
    base = {"vuln_id": vuln_id, "aliases": [], "package": "org.apache.logging.log4j:log4j-core",
            "ecosystem": "Maven", "installed_version": "2.14.1", "severity": severity, "cvss_score": 10.0,
            "in_kev": True, "cwes": ["CWE-502"], "fixed_versions": ["2.15.0"], "recommended_upgrade": "2.25.4",
            "explanation": "e", "impact": "i", "mitigation": "m",
            "citations": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"], "generated_by": "llm"}
    return {**base, **extra}


class Fakes:
    """Records every call, so the tests can check the order and the arguments."""

    def __init__(self, extraction=None, cards=None, fail=None):
        self.calls = []
        self.extraction = LOG4SHELL_EXTRACTION if extraction is None else extraction
        self.cards = [card()] if cards is None else cards
        self.fail = fail

    def extract(self, text=None, image=None):
        self.calls.append(("extract", text, image))
        if self.fail == "extract":
            raise RuntimeError("boom")
        return self.extraction

    def retrieve(self, extraction):
        self.calls.append(("retrieve", extraction))
        if self.fail == "retrieve":
            raise ConnectionError("OSV down")
        return {"records": [], "recommended_upgrades": {"org.apache.logging.log4j:log4j-core": "2.25.4"},
                "incomplete": False, "warnings": []}

    def analyze(self, result, **options):
        self.calls.append(("analyze", result, options))
        if self.fail == "report":
            raise ValueError("bad record")
        return {"cards": self.cards, "guardrail_log": [], "warnings": ["w-report", "w-extract"],
                "incomplete": False, "graph_used": False}

    def options(self, **report_options):
        return {"extract": self.extract, "retrieve": self.retrieve, "analyze": self.analyze,
                "report_options": report_options}


# --- run_pipeline ----------------------------------------------------------------------------------

def test_text_goes_through_the_three_tasks_in_order():
    fakes = Fakes()
    body = run_pipeline(text="log4j-core-2.14.1.jar", **fakes.options(use_graph=False))
    assert [c[0] for c in fakes.calls] == ["extract", "retrieve", "analyze"]
    assert fakes.calls[0][1:] == ("log4j-core-2.14.1.jar", None)
    assert fakes.calls[1][1] == LOG4SHELL_EXTRACTION
    assert fakes.calls[2][2] == {"use_graph": False}
    assert body["status"] == "ok" and body["report"]["cards"][0]["vuln_id"] == "CVE-2021-44228"
    assert body["recommended_upgrades"] == {"org.apache.logging.log4j:log4j-core": "2.25.4"}
    assert body["nvd_notice"] == NVD_NOTICE
    assert set(body["timings"]) == {"extract", "retrieve", "report", "total"}


def test_screenshot_bytes_are_passed_as_image():
    fakes = Fakes()
    run_pipeline(image=PNG, **fakes.options())
    assert fakes.calls[0][1:] == (None, PNG)


def test_warnings_from_every_task_are_shown_once():
    body = run_pipeline(text="x", **Fakes().options())
    assert body["warnings"] == ["w-extract", "w-report"]


def test_response_matches_what_task5_run_api_reads():
    """Task 5 (tests/eval_set/pipeline.py run_api) reads body["report"] and body["extraction"]."""
    body = run_pipeline(text="x", **Fakes().options())
    assert {"cards", "guardrail_log", "warnings", "incomplete"} <= set(body["report"])
    assert {"source_type", "packages", "cve_ids", "advisory_ids", "extraction_method", "ocr_confidence"} \
        <= set(body["extraction"])
    json.dumps(body)   # the whole response must be JSON


def test_nothing_found_skips_retrieval_and_says_so():
    fakes = Fakes(extraction={**LOG4SHELL_EXTRACTION, "packages": []})
    body = run_pipeline(text="hello world", **fakes.options())
    assert [c[0] for c in fakes.calls] == ["extract"]
    assert body["status"] == "nothing_found" and "No packages" in body["message"]
    assert body["report"]["cards"] == []


def test_packages_without_vulnerabilities():
    body = run_pipeline(text="six==1.17.0", **Fakes(cards=[]).options())
    assert body["status"] == "no_vulnerabilities"


def test_pydantic_results_are_turned_into_dicts():
    class Model:
        def __init__(self, data):
            self.data = data

        def model_dump(self):
            return self.data

    fakes = Fakes()
    body = run_pipeline(text="x", extract=fakes.extract, retrieve=lambda e: Model(fakes.retrieve(e)),
                        analyze=lambda r, **o: Model(fakes.analyze(r, **o)))
    assert body["recommended_upgrades"] and isinstance(body["report"], dict)


@pytest.mark.parametrize("kwargs, message", [
    ({}, "Paste some text"),
    ({"text": "   \n"}, "Paste some text"),
    ({"text": "x", "image": PNG}, "not both"),
    ({"image": b"GIF89a....."}, "PNG or JPG"),
    ({"image": PNG + b"\x00" * MAX_IMAGE_BYTES}, "larger than 10 MB"),
    ({"text": "x" * 200_001}, "too long"),
])
def test_bad_requests_are_input_errors(kwargs, message):
    fakes = Fakes()
    with pytest.raises(InputError, match=message):
        run_pipeline(**kwargs, **fakes.options())
    assert fakes.calls == []


def test_jpg_screenshots_are_accepted():
    assert run_pipeline(image=JPG, **Fakes().options())["status"] == "ok"


@pytest.mark.parametrize("stage", ["extract", "retrieve", "report"])
def test_a_failing_component_names_its_stage(stage):
    with pytest.raises(PipelineError) as error:
        run_pipeline(text="x", **Fakes(fail=stage).options())
    assert error.value.stage == stage and stage in str(error.value)


# --- analyze_request: HTTP status codes ------------------------------------------------------------

def test_analyze_request_status_codes():
    assert analyze_request(text="x", **Fakes().options())[0] == 200
    status, body = analyze_request(**Fakes().options())
    assert status == 400 and "Paste some text" in body["detail"]
    status, body = analyze_request(text="x", **Fakes(fail="retrieve").options())
    assert status == 500 and body["stage"] == "retrieve" and "OSV down" in body["detail"]


# --- GET /health checks ----------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, status=200, data=None):
        self.status_code, self.data = status, data or {}

    def json(self):
        return self.data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


def test_ollama_check_needs_the_model_pulled():
    tags = FakeResponse(data={"models": [{"name": "llama3.2:3b"}]})
    assert health_checks.check_ollama({}, get=lambda *a, **k: tags)["ok"] is False
    assert health_checks.check_ollama({"OLLAMA_MODEL": "llama3.2:3b"}, get=lambda *a, **k: tags)["ok"] is True


def test_ollama_check_when_ollama_is_off():
    def refuse(*args, **kwargs):
        raise ConnectionError("refused")

    result = health_checks.check_ollama({"OLLAMA_HOST": "localhost:11434"}, get=refuse)
    assert result["ok"] is False and "ollama serve" in result["detail"]
    assert health_checks.ollama_url({"OLLAMA_HOST": "localhost:11434"}) == "http://localhost:11434"


def test_neo4j_not_configured_is_fine_but_unreachable_is_not():
    assert health_checks.check_neo4j(None, {})["ok"] is True
    assert health_checks.check_neo4j(None, {"NEO4J_URI": "bolt://localhost:7687"})["ok"] is False


def test_health_is_degraded_when_one_check_fails(tmp_path):
    env = {"OLLAMA_MODEL": "llama3.1:8b", "CVE_CACHE_PATH": str(tmp_path / "missing.sqlite3")}
    ok = FakeResponse(data={"models": [{"name": "llama3.1:8b"}]})
    body = health_checks.health(driver=None, env=env, get=lambda *a, **k: ok)
    assert body["status"] == "degraded"
    assert body["checks"]["cache"]["ok"] is False and body["checks"]["ollama"]["ok"] is True
    (tmp_path / "missing.sqlite3").write_bytes(b"x")
    assert health_checks.health(driver=None, env=env, get=lambda *a, **k: ok)["status"] == "ok"


# --- result-card helpers ---------------------------------------------------------------------------

def test_cards_are_sorted_by_severity_then_kev_then_score():
    cards = [card("C-LOW", "LOW", cvss_score=3.0, in_kev=False),
             card("C-HIGH", "HIGH", cvss_score=7.5, in_kev=False),
             card("C-CRIT-9", "CRITICAL", cvss_score=9.0, in_kev=False),
             card("C-CRIT-KEV", "CRITICAL", cvss_score=9.0, in_kev=True),
             card("C-PENDING", "PENDING", cvss_score=None, in_kev=False)]
    assert [c["vuln_id"] for c in ui.sort_cards(cards)] == ["C-CRIT-KEV", "C-CRIT-9", "C-HIGH", "C-LOW", "C-PENDING"]


def test_model_text_cannot_become_html_or_maths():
    text = "Payload ${jndi:ldap://x} <script>alert(1)</script> [click](http://evil)"
    escaped = ui.md_escape(text)
    assert "\\$" in escaped and "\\<script\\>" in escaped and "\\[click\\]" in escaped


def test_badges_escape_their_label():
    assert "&lt;b&gt;" in ui.badge("<b>", "#000")
    assert "SCORE PENDING" in ui.severity_badge("PENDING") and "CRITICAL" in ui.severity_badge("critical")


def test_source_links_are_named_and_unsafe_links_dropped():
    links = ui.source_links(card(citations=["https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                                            "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q",
                                            "javascript:alert(1)",
                                            "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]))
    assert [label for label, _ in links] == ["NVD", "OSV.dev"]


def test_card_title_shortens_maven_names():
    assert ui.card_title(card()) == "CVE-2021-44228 · log4j-core 2.14.1"
    assert ui.card_title(card(package=None, installed_version=None)) == "CVE-2021-44228"


def test_summary_and_upgrade_rows():
    cards = [card(), card("CVE-2021-45105", "MEDIUM", in_kev=False)]
    counts = ui.summary_counts(cards)
    assert counts["CRITICAL"] == 1 and counts["MEDIUM"] == 1 and counts["KEV"] == 1
    body = {"report": {"cards": cards}, "recommended_upgrades": {"org.apache.logging.log4j:log4j-core": "2.25.4"}}
    assert ui.upgrade_rows(body) == [{"Package": "log4j-core", "Installed": "2.14.1", "Upgrade to": "2.25.4"}]


def test_confidence_text():
    assert ui.confidence_text(None) == "n/a"
    assert ui.confidence_text(0.86) == "86%"
    assert "low" in ui.confidence_text(0.4)


# --- the FastAPI endpoints (need fastapi + httpx) ----------------------------------------------------

@pytest.fixture
def client(monkeypatch):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    from src.api import main

    fakes = Fakes()
    real = main.analyze_request
    monkeypatch.setattr(main, "analyze_request", lambda **kw: real(
        text=kw["text"], image=kw["image"], extract=fakes.extract, retrieve=fakes.retrieve,
        analyze=fakes.analyze, report_options=kw["report_options"]))
    monkeypatch.setattr(main, "open_graph", lambda: (None, None))
    monkeypatch.setattr(main, "warm_up_ocr", lambda: None)
    monkeypatch.setattr(main.health_checks, "health",
                        lambda driver=None: {"status": "ok", "checks": {"ollama": {"ok": True, "detail": "x"}}})
    with TestClient(main.app) as test_client:
        test_client.fakes = fakes
        yield test_client


def test_post_analyze_with_text(client):
    response = client.post("/analyze", data={"text": "log4j-core-2.14.1.jar"})
    assert response.status_code == 200
    assert response.json()["report"]["cards"][0]["vuln_id"] == "CVE-2021-44228"
    assert client.fakes.calls[2][2] == {"driver": None, "use_graph": False}


def test_post_analyze_with_a_screenshot(client):
    response = client.post("/analyze", files={"image": ("shot.png", PNG, "image/png")})
    assert response.status_code == 200 and client.fakes.calls[0][2] == PNG


def test_post_analyze_without_input_is_400(client):
    response = client.post("/analyze", data={})
    assert response.status_code == 400 and "Paste some text" in response.json()["detail"]


def test_get_health(client):
    body = client.get("/health").json()
    assert body["status"] == "ok" and body["startup_warnings"] == []


# --- integration with the real Task 1 and Task 3 code (Task 2's saved answer for Log4Shell) ----------

def test_log4shell_demo_input_end_to_end_with_real_tasks_1_and_3():
    pytest.importorskip("src.parser", reason="Task 1 (src/parser) is not on this branch")
    pytest.importorskip("src.analysis", reason="Task 3 (src/analysis) is not on this branch")
    log = PROJECT_ROOT / "tests/fixtures/t1/log4shell.log"
    saved = PROJECT_ROOT / "tests/fixtures/t3/retrieval_log4shell.json"
    if not (log.is_file() and saved.is_file()):
        pytest.skip("the Task 1 and Task 3 fixtures are not on this branch")

    def no_model(messages, schema):
        raise ConnectionError("no Ollama in unit tests")

    body = run_pipeline(text=log.read_text(encoding="utf-8"),
                        retrieve=lambda extraction: json.loads(saved.read_text(encoding="utf-8")),
                        report_options={"use_graph": False, "cache": None, "chat": no_model})
    assert body["status"] == "ok" and body["extraction"]["extraction_method"] == "regex"
    first = body["report"]["cards"][0]
    assert first["vuln_id"] == "CVE-2021-44228" and first["severity"] == "CRITICAL" and first["in_kev"] is True
    assert all(c["generated_by"] == "template" for c in body["report"]["cards"])
    assert any("Ollama" in warning for warning in body["warnings"])
    json.dumps(body)
