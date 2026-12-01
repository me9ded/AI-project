"""Task 3 report generation and analyze(): retries, template fallback, Ollama down, limits and the cache.

The model is replaced by FakeModel, which reads the CONTEXT block like the real model would.
"""

import json

import pytest

from src.analysis import analyze, build_report
from src.analysis.prompts import SYSTEM_PROMPT, context_block, first_messages, retry_message
from src.analysis.report import (
    LlmUnavailable, cache_key, explain, generate_report, max_llm_cards, model_name, ollama_chat,
)
from src.analysis.schema import Finding, Report
from src.graph.queries import contexts_from_records
from src.retrieval.cache import SqliteCache
from tests.unit.t3_helpers import load_retrieval
from tests.unit.test_graph import FakeDriver, FakeGraph


def context_from(messages) -> dict:
    """The CONTEXT JSON from the first user message."""
    text = messages[1]["content"]
    return json.loads(text[len("CONTEXT\n"):text.rindex("}") + 1])


def grounded_answer(context: dict) -> str:
    upgrade = context["recommended_upgrade"] or (context["fixes_above_installed"] or [None])[0]
    mitigation = f"Upgrade {context['package']} to {upgrade} or later." if upgrade else "No fix is listed."
    return json.dumps({
        "cve_id": context["vuln_id"],
        "explanation": f"{context['package']} has a flaw: {context['summary'][:60]}",
        "impact": "An attacker could take control of the application.",
        "mitigation": mitigation,
        "citations": context["sources"][:1],
        "severity": "LOW",   # the model may try; the card must ignore it
    })


class FakeModel:
    """Answers from the CONTEXT. `script` can replace the first replies (e.g. a hallucination)."""

    def __init__(self, script=None):
        self.script = list(script or [])
        self.calls = []

    def __call__(self, messages, schema):
        self.calls.append(messages)
        if self.script:
            reply = self.script.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply
        return grounded_answer(context_from(messages))


@pytest.fixture
def contexts():
    return contexts_from_records(load_retrieval("log4shell"))


def bad_answer(cve_id="CVE-2021-44228") -> str:
    return json.dumps({"cve_id": cve_id, "explanation": "Just like CVE-2017-5638.", "impact": "Bad.",
                       "mitigation": "Upgrade to 2.16.1.", "citations": ["https://example.com"]})


# --- one vulnerability ---------------------------------------------------------

def test_grounded_answer_becomes_an_llm_card(contexts):
    card, events = explain(contexts[0], FakeModel())
    assert card.generated_by == "llm" and events == []
    assert card.mitigation == "Upgrade org.apache.logging.log4j:log4j-core to 2.25.4 or later."
    assert card.citations == ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]


def test_card_severity_ignores_what_the_model_says(contexts):
    card, _ = explain(contexts[0], FakeModel())
    assert (card.severity, card.cvss_score, card.in_kev) == ("CRITICAL", 10.0, True)


def test_hallucination_is_retried_once_with_the_problems(contexts):
    model = FakeModel(script=[bad_answer()])
    card, events = explain(contexts[0], model)
    assert card.generated_by == "llm"
    assert len(model.calls) == 2
    assert [(e.attempt, e.action) for e in events] == [(1, "retry")]
    assert "CVE-2017-5638" in model.calls[1][-1]["content"]          # the retry tells the model what was wrong
    assert model.calls[1][-2] == {"role": "assistant", "content": bad_answer()}


def test_two_bad_answers_give_the_template_card(contexts):
    card, events = explain(contexts[0], FakeModel(script=[bad_answer(), bad_answer("CVE-2021-45046")]))
    assert card.generated_by == "template"
    assert [(e.attempt, e.action) for e in events] == [(1, "retry"), (2, "template")]
    assert "2.16.1" not in card.mitigation and "CVE-2017-5638" not in card.explanation


def test_invalid_json_counts_as_a_failed_check(contexts):
    card, events = explain(contexts[0], FakeModel(script=["not json", '{"cve_id": "CVE-2021-44228"}']))
    assert card.generated_by == "template"
    assert all("not valid JSON" in e.problems[0] for e in events)


def test_the_schema_sent_to_ollama_is_the_finding_schema(contexts):
    seen = {}

    def chat(messages, schema):
        seen["schema"] = schema
        return grounded_answer(context_from(messages))

    explain(contexts[0], chat)
    assert seen["schema"] == Finding.model_json_schema()


# --- whole report -----------------------------------------------------------------

def test_report_has_one_card_per_context_in_order(contexts):
    report = generate_report(contexts, chat=FakeModel(), max_llm=20)
    assert [c.vuln_id for c in report.cards] == [c.vuln_id for c in contexts]
    assert all(c.generated_by == "llm" for c in report.cards)
    assert report.guardrail_log == [] and report.warnings == []


def test_ollama_down_gives_template_cards_and_one_warning(contexts):
    model = FakeModel(script=[LlmUnavailable("ConnectError: connection refused")])
    report = generate_report(contexts, chat=model, max_llm=20)
    assert len(model.calls) == 1                                   # it stops asking after the first failure
    assert all(c.generated_by == "template" for c in report.cards)
    assert len(report.warnings) == 1 and "Ollama is not available" in report.warnings[0]


def test_any_error_from_the_chat_function_is_handled(contexts):
    report = generate_report(contexts[:2], chat=FakeModel(script=[TimeoutError("slow")]), max_llm=20)
    assert [c.generated_by for c in report.cards] == ["template", "template"]
    assert "TimeoutError" in report.warnings[0]


def test_only_the_most_severe_go_to_the_model(contexts):
    model = FakeModel()
    report = generate_report(contexts, chat=model, max_llm=3)
    assert len(model.calls) == 3
    assert [c.generated_by for c in report.cards] == ["llm"] * 3 + ["template"] * 5
    assert report.warnings == ["The AI explained 3 of 8 vulnerabilities; the other 5 use the template text built "
                               "from the sources."]


def test_warning_counts_cards_that_fell_back_to_the_template(contexts):
    """Review by Amine (PR #4): the count must be what really happened, not the limit."""
    report = generate_report(contexts[:3], chat=FakeModel(script=[bad_answer(), bad_answer()]), max_llm=3)
    assert report.warnings == ["The AI explained 2 of 3 vulnerabilities; the other one uses the template text "
                               "built from the sources."]


def test_negative_max_llm_is_treated_as_zero(contexts):
    model = FakeModel()
    report = generate_report(contexts, chat=model, max_llm=-1)
    assert model.calls == [] and "turned off" in report.warnings[0]


def test_a_bug_in_our_code_does_not_turn_the_ai_off(contexts, monkeypatch):
    """Review by Amine (PR #4): only a failed model call means Ollama is down."""
    import src.analysis.report as report_module

    real = report_module.check_finding
    calls = {"n": 0}

    def flaky(finding, context):
        calls["n"] += 1
        if calls["n"] == 1:
            raise KeyError("boom")
        return real(finding, context)

    monkeypatch.setattr(report_module, "check_finding", flaky)
    report = generate_report(contexts[:3], chat=FakeModel(), max_llm=3)
    assert [c.generated_by for c in report.cards] == ["template", "llm", "llm"]
    assert report.warnings[0].startswith("Internal error while explaining CVE-2021-44228 (KeyError")
    assert not any("Ollama" in w for w in report.warnings)


def test_rejection_before_ollama_fails_is_still_logged(contexts):
    """Review by Amine (PR #4): attempt 1 was rejected, then the retry could not reach the model."""
    model = FakeModel(script=[bad_answer(), LlmUnavailable("ConnectError")])
    report = generate_report(contexts[:2], chat=model, max_llm=5)
    assert [(e.vuln_id, e.attempt, e.action) for e in report.guardrail_log] == [("CVE-2021-44228", 1, "retry")]
    assert "Ollama is not available" in report.warnings[0]


def test_warning_wording_for_one():
    contexts = contexts_from_records(load_retrieval("log4shell"))[:2]
    report = generate_report(contexts, chat=FakeModel(), max_llm=1)
    assert report.warnings == ["The AI explained 1 of 2 vulnerabilities; the other one uses the template text "
                               "built from the sources."]


def test_max_llm_zero_never_calls_the_model(contexts):
    model = FakeModel()
    report = generate_report(contexts, chat=model, max_llm=0)
    assert model.calls == []
    assert report.warnings == ["AI explanations are turned off (REPORT_MAX_LLM=0); every card uses the template "
                               "text built from the sources."]


def test_empty_report():
    report = generate_report([], chat=FakeModel(), max_llm=5)
    assert report.cards == [] and report.warnings == []


def test_guardrail_log_collects_every_rejection(contexts):
    report = generate_report(contexts[:2], chat=FakeModel(script=[bad_answer()]), max_llm=5)
    assert len(report.guardrail_log) == 1 and report.guardrail_log[0].vuln_id == "CVE-2021-44228"


# --- cache ----------------------------------------------------------------------

def test_second_run_uses_the_cache(contexts, tmp_path):
    cache = SqliteCache(tmp_path / "reports.sqlite3")
    first = generate_report(contexts, chat=FakeModel(), max_llm=20, cache=cache, model="m")
    model = FakeModel()
    second = generate_report(contexts, chat=model, max_llm=20, cache=cache, model="m")
    assert model.calls == []
    assert second.cards == first.cards


def test_template_cards_are_not_cached(contexts, tmp_path):
    cache = SqliteCache(tmp_path / "reports.sqlite3")
    generate_report(contexts[:1], chat=FakeModel(script=[bad_answer(), bad_answer()]), max_llm=5, cache=cache,
                    model="m")
    assert cache.get(cache_key(contexts[0], "m")) is None


def test_cache_key_changes_with_the_context_and_the_model(contexts):
    assert cache_key(contexts[0], "a") != cache_key(contexts[0], "b")
    changed = contexts[0].model_copy(update={"recommended_upgrade": "2.99.0"})
    assert cache_key(contexts[0], "a") != cache_key(changed, "a")


def test_a_cached_answer_that_now_fails_the_guardrails_is_asked_again(contexts, tmp_path):
    cache = SqliteCache(tmp_path / "reports.sqlite3")
    cache.set(cache_key(contexts[0], "m"), json.loads(bad_answer()))
    model = FakeModel()
    report = generate_report(contexts[:1], chat=model, max_llm=5, cache=cache, model="m")
    assert len(model.calls) == 1 and report.cards[0].generated_by == "llm"


def test_a_broken_cache_does_not_break_the_report(contexts):
    class Broken:
        def get(self, key):
            raise OSError("disk")

        def set(self, key, value):
            raise OSError("disk")

    report = generate_report(contexts[:1], chat=FakeModel(), max_llm=5, cache=Broken(), model="m")
    assert report.cards[0].generated_by == "llm"


# --- prompts ----------------------------------------------------------------------

def test_context_block_has_the_facts_and_nothing_internal(contexts):
    block = context_block(contexts[0])
    data = json.loads(block[len("CONTEXT\n"):])
    assert data["vuln_id"] == "CVE-2021-44228" and data["recommended_upgrade"] == "2.25.4"
    assert data["fixes_above_installed"] == ["2.15.0"]
    assert "version_confirmed" not in data
    assert data["package_short"] == "log4j-core"


def test_system_prompt_warns_about_the_installed_version():
    assert "installed_version is the version the user runs" in SYSTEM_PROMPT
    assert "package_short" in SYSTEM_PROMPT


def test_system_prompt_has_the_proposal_rules():
    for rule in ("Use ONLY the facts in the CONTEXT", "Not available in the sources",
                 "Never mention a CVE, GHSA or PYSEC identifier", "citations"):
        assert rule in SYSTEM_PROMPT


def test_messages_and_retry():
    messages = first_messages(contexts_from_records(load_retrieval("jinja2"))[0])
    assert [m["role"] for m in messages] == ["system", "user"]
    assert "- a\n- b" in retry_message(["a", "b"])["content"]


# --- settings and Ollama ------------------------------------------------------------

def test_settings_defaults():
    assert model_name({}) == "llama3.1:8b" and model_name({"OLLAMA_MODEL": "llama3.2:3b"}) == "llama3.2:3b"
    assert max_llm_cards({}) == 10 and max_llm_cards({"REPORT_MAX_LLM": "3"}) == 3
    assert max_llm_cards({"REPORT_MAX_LLM": "lots"}) == 10 and max_llm_cards({"REPORT_MAX_LLM": "-1"}) == 0


def test_ollama_not_running_is_llm_unavailable(monkeypatch):
    pytest.importorskip("ollama")
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:1")
    monkeypatch.setenv("OLLAMA_TIMEOUT", "2")
    with pytest.raises(LlmUnavailable):
        ollama_chat([{"role": "user", "content": "hi"}], Finding.model_json_schema())


# --- analyze() for Task 4 ------------------------------------------------------------

def test_analyze_without_graph_returns_a_plain_dict():
    report = analyze(load_retrieval("jinja2"), use_graph=False, chat=FakeModel(), max_llm=10, cache=None)
    assert isinstance(report, dict) and len(report["cards"]) == 6
    Report.model_validate(report)
    json.dumps(report)                                   # ready for the API
    assert report["graph_used"] is False and report["warnings"] == []


def test_analyze_accepts_task2_output_as_a_dict():
    data = load_retrieval("jinja2").model_dump()
    report = analyze(data, use_graph=False, chat=FakeModel(), max_llm=0, cache=None)
    assert len(report["cards"]) == 6


def test_analyze_through_the_graph():
    graph = FakeGraph()
    report = build_report(load_retrieval("log4shell"), driver=FakeDriver(graph), chat=FakeModel(), max_llm=10,
                          cache=None, graph_env={})
    assert report.graph_used is True and report.cards[0].vuln_id == "CVE-2021-44228"


def test_analyze_falls_back_when_neo4j_is_not_configured():
    report = build_report(load_retrieval("log4shell"), chat=FakeModel(), max_llm=10, cache=None,
                          graph_env={"NEO4J_URI": ""})
    assert report.graph_used is False
    assert report.warnings[0].startswith("Neo4j was not used (NEO4J_URI is not set)")
    assert len(report.cards) == 8


def test_analyze_keeps_task2_warnings_and_incomplete_flag():
    result = load_retrieval("jinja2").model_copy(update={"incomplete": True, "warnings": ["NVD unavailable"]})
    report = build_report(result, use_graph=False, chat=FakeModel(), max_llm=10, cache=None)
    assert report.incomplete is True and report.warnings == ["NVD unavailable"]


def test_analyze_with_no_records_does_not_touch_neo4j_or_ollama():
    result = load_retrieval("jinja2").model_copy(update={"records": [], "recommended_upgrades": {}})
    model = FakeModel()
    report = build_report(result, chat=model, cache=None, graph_env={"NEO4J_URI": "bolt://127.0.0.1:1"})
    assert report.cards == [] and model.calls == [] and report.warnings == []
