"""Live checks for Task 3 against a real Neo4j (Desktop or the shared AuraDB) and Ollama.

Skipped by default. Run them with:

    python -m pytest -m live tests/integration/test_graph_live.py

They need NEO4J_URI / NEO4J_USER / NEO4J_PASSWORD in .env (graph tests) and a running Ollama
with the model pulled (report test). A test skips itself when its service is not reachable.
Test data uses the real Task 2 fixtures; loading uses MERGE, so running twice adds nothing.
"""

import pytest

from src.analysis import analyze
from src.graph import GraphUnavailable, connect, contexts_from_records, graph_contexts, settings
from tests.unit.t3_helpers import load_retrieval

pytestmark = pytest.mark.live


@pytest.fixture(scope="module")
def driver():
    try:
        driver = connect(settings())
    except GraphUnavailable as error:
        pytest.skip(f"Neo4j not available: {error}")
    yield driver
    driver.close()


@pytest.mark.parametrize("name", ["log4shell", "jinja2"])
def test_real_neo4j_round_trip_matches_the_records(driver, name):
    result = load_retrieval(name)
    contexts, warnings = graph_contexts(result, driver=driver)
    assert warnings == []
    assert contexts == contexts_from_records(result)


def test_loading_twice_on_real_neo4j_gives_the_same_answer(driver):
    result = load_retrieval("log4shell")
    first, _ = graph_contexts(result, driver=driver)
    second, _ = graph_contexts(result, driver=driver)
    assert first == second


def test_real_neo4j_replaces_old_facts(driver):
    """Old sources/CWEs from an earlier load must not stay on the vulnerability (review of PR #4)."""
    result = load_retrieval("jinja2")
    first = result.records[0]
    stale = result.model_copy(update={"records": [first.model_copy(update={
        "sources": ["https://old.example/stale"], "cwes": ["CWE-1"]})]})
    graph_contexts(stale, driver=driver)
    contexts, _ = graph_contexts(result, driver=driver)
    assert contexts == contexts_from_records(result)


def test_real_report_for_log4shell_passes_the_guardrails(driver):
    pytest.importorskip("ollama")
    report = analyze(load_retrieval("log4shell"), driver=driver, max_llm=1)
    if any("Ollama" in warning for warning in report["warnings"]):
        pytest.skip("Ollama not running")
    first = report["cards"][0]
    assert first["vuln_id"] == "CVE-2021-44228"
    assert first["severity"] == "CRITICAL" and first["in_kev"] is True
    assert report["graph_used"] is True
    assert set(first["citations"]) <= set(load_retrieval("log4shell").records[0].sources)
