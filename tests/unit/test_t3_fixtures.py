"""The Task 3 fixtures are valid Task 2 output and still match what Task 2 returns."""

import pytest
from pydantic import ValidationError

from scripts.make_t3_fixtures import INPUTS, FixtureSession
from src.analysis.schema import Finding, VulnContext
from src.retrieval import build_service
from tests.unit.fakes import FakeClock, FakeSleep
from tests.unit.t3_helpers import load_retrieval


@pytest.mark.parametrize("name", ["log4shell", "jinja2"])
def test_fixture_matches_what_task2_returns_today(name, tmp_path):
    clock = FakeClock()
    service = build_service(FixtureSession(), {"CVE_CACHE_PATH": str(tmp_path / "c.sqlite3")},
                            clock=clock, sleep=FakeSleep(clock))
    assert service.retrieve(INPUTS[name]) == load_retrieval(name)


def test_log4shell_fixture_has_the_demo_facts():
    result = load_retrieval("log4shell")
    first = result.records[0]
    assert first.id == "CVE-2021-44228"
    assert (first.cvss_score, first.severity, first.in_kev) == (10.0, "CRITICAL", True)
    assert {r.id for r in result.records} >= {"CVE-2021-44228", "CVE-2021-45046", "CVE-2021-45105", "CVE-2021-44832"}
    assert result.recommended_upgrades == {"org.apache.logging.log4j:log4j-core": "2.25.4"}


def test_jinja2_fixture_has_six_records():
    result = load_retrieval("jinja2")
    assert len(result.records) == 6
    assert result.recommended_upgrades == {"jinja2": "3.1.6"}


def test_finding_has_no_field_for_numbers_the_card_shows():
    fields = set(Finding.model_fields)
    assert fields == {"cve_id", "explanation", "impact", "mitigation", "citations"}
    assert not fields & {"severity", "cvss_score", "in_kev", "fixed_versions"}


def test_finding_ignores_extra_fields_the_model_adds():
    finding = Finding.model_validate({"cve_id": "CVE-1", "explanation": "e", "impact": "i",
                                      "mitigation": "m", "severity": "LOW"})
    assert not hasattr(finding, "severity")


def test_finding_needs_the_text_fields():
    with pytest.raises(ValidationError):
        Finding.model_validate({"cve_id": "CVE-1"})


def test_context_defaults_are_safe():
    context = VulnContext(vuln_id="CVE-2021-44228")
    assert context.severity == "PENDING"
    assert context.sources == [] and context.in_kev is False
