"""Review findings on PR #4 (Task 3, analysis and Graph RAG): https://github.com/me9ded/AI-project/pull/4

Zynnia's review of 4aca7d6 ("Should fix before merge" #1-4 and the nits). Amine's four findings were fixed
in 4aca7d6 with their own tests on the branch (see the index in conftest.py), so they are not repeated here.
No Neo4j and no Ollama: drivers are fakes, the chat function is replaced, and the network is disabled.
"""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("src.analysis", reason="Task 3 (src/analysis) is not merged yet")
pytest.importorskip("src.graph", reason="Task 3 (src/graph) is not merged yet")

import src.graph as graph  # noqa: E402
from src.analysis import build_report  # noqa: E402
from src.analysis.guardrails import check_finding, template_mitigation  # noqa: E402
from src.analysis.report import make_ollama_chat  # noqa: E402
from src.analysis.schema import Finding, VulnContext  # noqa: E402
from src.graph import GraphUnavailable, connect, contexts_from_records, graph_contexts  # noqa: E402
from src.retrieval.vulnerability_models import RetrievalResult, VulnerabilityRecord  # noqa: E402
from tests.regression._findings import open_bug  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parents[2]
LOG4J = "org.apache.logging.log4j:log4j-core"


def record(**overrides) -> VulnerabilityRecord:
    base = dict(id="CVE-2021-44228", aliases=["GHSA-jfh8-c2jp-5v3q"], package_name=LOG4J, ecosystem="Maven",
                installed_version="2.14.1", affected=True, summary="Remote code execution in Log4j 2 via JNDI.",
                cvss_score=10.0, severity="CRITICAL", cwes=["CWE-502"], fixed_versions=["2.15.0", "2.17.1"],
                in_kev=True, sources=["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"])
    return VulnerabilityRecord(**{**base, **overrides})


def result(*records: VulnerabilityRecord, upgrades: dict | None = None) -> RetrievalResult:
    return RetrievalResult(records=list(records) or [record()], recommended_upgrades=upgrades or {},
                           incomplete=False, warnings=[])


def log4j_context(**overrides) -> VulnContext:
    base = dict(vuln_id="CVE-2021-44228", package=LOG4J, ecosystem="Maven", installed_version="2.14.1",
                summary="Remote code execution in Log4j 2 via JNDI.", severity="CRITICAL",
                fixed_versions=["2.15.0", "2.17.1"], fixes_above_installed=["2.15.0", "2.17.1"],
                recommended_upgrade="2.17.1", sources=["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"])
    return VulnContext(**{**base, **overrides})


def finding(mitigation: str) -> Finding:
    return Finding(cve_id="CVE-2021-44228", explanation="Log4j 2 evaluates JNDI lookups in logged text.",
                   impact="An attacker can run code on the server.", mitigation=mitigation)


def no_chat(messages, schema):
    raise AssertionError("the model must not be called in this test")


# --- Zynnia: should fix before merge -----------------------------------------------------------

@open_bug(4, "Zynnia", "#1")
def test_malformed_neo4j_uri_is_graph_unavailable():
    """GraphDatabase.driver() raised ConfigurationError outside the try, so it was not a GraphUnavailable."""
    pytest.importorskip("neo4j")
    with pytest.raises(GraphUnavailable):
        connect({"NEO4J_URI": "localhost:7687", "NEO4J_USER": "neo4j", "NEO4J_PASSWORD": "x"})


@open_bug(4, "Zynnia", "#1")
def test_malformed_neo4j_uri_falls_back_to_the_records():
    """build_report promises Neo4j problems never make it raise."""
    pytest.importorskip("neo4j")
    report = build_report(result(), use_graph=True, graph_env={"NEO4J_URI": "localhost:7687"},
                          chat=no_chat, max_llm=0, cache=None)
    assert report.graph_used is False
    assert [card.vuln_id for card in report.cards] == ["CVE-2021-44228"]


@open_bug(4, "Zynnia", "#2")
@pytest.mark.parametrize("mitigation", [
    "Upgrade Couchbase 9.9.9 to remove the issue.",       # "...base" hid the next number
    "Upgrade openssl 1.1.1z on the host.",                # "...ssl" hid the next number
    "Upgrade to Python 3.12.99 and redeploy.",            # runtime names were skipped in the mitigation too
])
def test_rule_4_catches_invented_versions_after_keyword_like_words(mitigation):
    _, problems = check_finding(finding(mitigation), log4j_context())
    assert any("version" in problem for problem in problems)


@open_bug(4, "Zynnia", "#3")
@pytest.mark.parametrize(("ecosystem", "installed"), [
    ("Go", "2.5.0"),            # parse_version raises for an ecosystem other than PyPI/npm/Maven
    ("PyPI", "2.5.0+weird!!"),  # an installed version that cannot be parsed
])
def test_no_downgrade_advice_when_versions_cannot_be_compared(ecosystem, installed):
    """Every fix counted as "above installed", so the template advised the lowest one (an older branch)."""
    rec = record(id="CVE-2099-0002", aliases=[], package_name="example", ecosystem=ecosystem,
                 installed_version=installed, fixed_versions=["1.9.3", "2.6.1"])
    [context] = contexts_from_records(result(rec))
    assert "1.9.3" not in context.fixes_above_installed
    assert "1.9.3" not in template_mitigation(context)


@open_bug(4, "Zynnia", "#4")
def test_bad_ollama_timeout_does_not_crash_the_report(monkeypatch):
    """float("2m") ran outside any try, so the ValueError escaped instead of falling back to templates."""
    pytest.importorskip("ollama")
    monkeypatch.setenv("OLLAMA_TIMEOUT", "2m")
    chat = make_ollama_chat({"OLLAMA_TIMEOUT": "2m", "OLLAMA_HOST": "http://127.0.0.1:9"})
    assert callable(chat)
    report = build_report(result(), use_graph=False, max_llm=1, cache=None)
    assert [card.generated_by for card in report.cards] == ["template"]


# --- Zynnia: nits ---------------------------------------------------------------------------------

@open_bug(4, "Zynnia", "nit (installed version in the mitigation)")
def test_mitigation_may_name_the_installed_version():
    """'Upgrade X from 2.14.1 to 2.17.1' is good advice but was rejected, wasting a retry."""
    _, problems = check_finding(finding("Upgrade log4j-core from 2.14.1 to 2.17.1 or later."), log4j_context())
    assert problems == []


class _FakeSession:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute_write(self, work):
        return [], []


class _FakeDriver:
    def session(self, database=None):
        return _FakeSession()

    def close(self):
        pass


@open_bug(4, "Zynnia", "nit (schema cache ignores the driver)")
def test_schema_is_created_on_every_new_driver(monkeypatch):
    """The cache key came from .env's NEO4J_URI, so a driver for another server skipped ensure_schema."""
    created = []
    monkeypatch.setattr(graph, "_schema_ready", set())
    monkeypatch.setattr(graph, "ensure_schema", lambda session: created.append(session) or [])
    env = {"NEO4J_URI": "bolt://localhost:7687"}
    graph_contexts(result(), driver=_FakeDriver(), env=env)   # e.g. local Neo4j
    graph_contexts(result(), driver=_FakeDriver(), env=env)   # e.g. AuraDB, while .env still says localhost
    assert len(created) == 2


@open_bug(4, "Zynnia", "nit (demo Browser query can be empty)")
def test_demo_browser_query_never_contains_none(monkeypatch, tmp_path, capsys):
    """scripts/demo_task3.py used records[0], which can have no package or installed version."""
    script = PROJECT_ROOT / "scripts" / "demo_task3.py"
    if not script.is_file():
        pytest.skip("scripts/demo_task3.py is not on this branch")
    spec = importlib.util.spec_from_file_location("demo_task3_under_test", script)
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)

    from_input_only = record(id="CVE-2017-5638", aliases=[], package_name=None, ecosystem=None,
                             installed_version=None, affected=None, fixed_versions=[])
    saved = result(from_input_only, record())
    (tmp_path / "retrieval_log4shell.json").write_text(saved.model_dump_json(), encoding="utf-8")

    class GraphReport:
        graph_used, cards, guardrail_log, warnings = True, [], [], []

    monkeypatch.setattr(demo, "FIXTURES", tmp_path)
    monkeypatch.setattr(demo, "make_ollama_chat", lambda: no_chat)
    monkeypatch.setattr(demo, "build_report", lambda *args, **kwargs: GraphReport())
    monkeypatch.setattr(sys, "argv", ["demo_task3.py", "log4shell"])
    demo.main()
    printed = capsys.readouterr().out
    query = printed.split("subgraph:", 1)[-1]
    assert "None" not in query
