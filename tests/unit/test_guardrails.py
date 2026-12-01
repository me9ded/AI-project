"""Task 3 guardrails (proposal 2.2.2): every check, the template card and the code-set card fields."""

import pytest

from src.analysis.guardrails import (
    NOT_AVAILABLE, build_card, check_finding, find_ids, find_urls, find_versions, short_name, template_finding,
)
from src.analysis.schema import Finding, VulnContext
from src.graph.queries import contexts_from_records
from tests.unit.t3_helpers import load_retrieval

NVD = "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
OSV = "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q"
KEV = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


@pytest.fixture
def log4shell() -> VulnContext:
    return contexts_from_records(load_retrieval("log4shell"))[0]


def good(**overrides) -> Finding:
    base = dict(
        cve_id="CVE-2021-44228",
        explanation="Log4j looks up JNDI names inside log messages, so text an attacker controls can load remote code.",
        impact="An attacker who gets a string into a log line can run code on the server.",
        mitigation="Upgrade log4j-core to 2.25.4 or later. The first release that fixes this issue is 2.15.0.",
        citations=[NVD, OSV],
    )
    return Finding(**{**base, **overrides})


def test_a_grounded_finding_passes(log4shell):
    cleaned, problems = check_finding(good(), log4shell)
    assert problems == []
    assert cleaned.citations == [NVD, OSV]


# Rule 1 ------------------------------------------------------------------------

def test_wrong_cve_id_is_rejected(log4shell):
    _, problems = check_finding(good(cve_id="CVE-2021-45046"), log4shell)
    assert any("cve_id" in p for p in problems)


def test_cve_id_case_and_spaces_do_not_matter(log4shell):
    cleaned, problems = check_finding(good(cve_id=" cve-2021-44228 "), log4shell)
    assert problems == [] and cleaned.cve_id == "CVE-2021-44228"


# Rule 2 ------------------------------------------------------------------------

def test_invented_cve_in_the_text_is_rejected(log4shell):
    _, problems = check_finding(good(impact="Similar to CVE-2017-5638, attackers can run code."), log4shell)
    assert problems == ["mentions CVE-2017-5638, which is not in the context"]


def test_invented_advisory_ids_are_rejected(log4shell):
    _, problems = check_finding(good(explanation="See GHSA-aaaa-bbbb-cccc and PYSEC-2020-1."), log4shell)
    assert len(problems) == 1 and "PYSEC-2020-1" in problems[0]   # "aaaa" is not a valid GHSA body: no match
    _, problems = check_finding(good(explanation="Also GHSA-2222-3333-4444."), log4shell)
    assert problems == ["mentions GHSA-2222-3333-4444, which is not in the context"]


def test_own_id_and_alias_are_allowed(log4shell):
    _, problems = check_finding(good(explanation="CVE-2021-44228 (GHSA-JFH8-C2JP-5V3Q) is Log4Shell."), log4shell)
    assert problems == []


def test_id_written_in_the_summary_is_allowed():
    context = VulnContext(vuln_id="CVE-2021-45046", summary="The fix for CVE-2021-44228 was incomplete.",
                          sources=["https://nvd.nist.gov/vuln/detail/CVE-2021-45046"])
    finding = Finding(cve_id="CVE-2021-45046", explanation="The fix for CVE-2021-44228 was incomplete.",
                      impact="Remote code execution.", mitigation="Upgrade.", citations=[])
    assert check_finding(finding, context)[1] == []


def test_incomplete_id_is_not_an_id(log4shell):
    _, problems = check_finding(good(impact="Like CVE-2017-something, it is serious."), log4shell)
    assert problems == []


# Rule 3 ------------------------------------------------------------------------

def test_citations_not_in_the_sources_are_removed(log4shell):
    cleaned, problems = check_finding(good(citations=[NVD, "https://example.com/blog"]), log4shell)
    assert problems == [] and cleaned.citations == [NVD]


def test_no_valid_citation_left_uses_the_context_sources(log4shell):
    cleaned, _ = check_finding(good(citations=["https://example.com"]), log4shell)
    assert cleaned.citations == log4shell.sources == [NVD, OSV, KEV]


@pytest.mark.parametrize("variant", [NVD + "/", NVD.replace("https://", "http://"), NVD.replace("nvd.nist.gov", "NVD.nist.gov")])
def test_small_url_differences_still_match_the_source(log4shell, variant):
    """Review by Amine (PR #4): a trailing slash or http vs https is the same link."""
    cleaned, problems = check_finding(good(citations=[variant], impact=f"See {variant} for details."), log4shell)
    assert problems == [] and cleaned.citations == [NVD]   # shown exactly as the source has it


def test_citation_with_a_trailing_full_stop_still_matches(log4shell):
    cleaned, _ = check_finding(good(citations=[NVD + "."]), log4shell)
    assert cleaned.citations == [NVD]


def test_unknown_url_in_the_text_is_rejected(log4shell):
    _, problems = check_finding(good(mitigation="Upgrade log4j-core to 2.25.4, see https://evil.example/fix."),
                                log4shell)
    assert problems == ["links to https://evil.example/fix, which is not one of the sources"]


def test_source_url_in_the_text_is_allowed(log4shell):
    _, problems = check_finding(good(impact=f"Details: {NVD}."), log4shell)
    assert problems == []


# Rule 4 ------------------------------------------------------------------------

def test_invented_version_in_the_mitigation_is_rejected(log4shell):
    _, problems = check_finding(good(mitigation="Upgrade log4j-core to 2.16.1."), log4shell)
    assert problems == ["mitigation mentions version 2.16.1, which is not an upgrade from the installed version "
                        "listed in the context"]


@pytest.mark.parametrize("version", ["2.25.4", "2.15.0", "v2.15.0"])
def test_real_upgrades_are_allowed(log4shell, version):
    _, problems = check_finding(good(mitigation=f"Upgrade log4j-core to {version} or later."), log4shell)
    assert problems == []


@pytest.mark.parametrize("version", ["2.14.1", "2.3.1", "2.12.2"])
def test_installed_version_and_older_branch_fixes_are_not_upgrades(log4shell, version):
    """Review by Amine (PR #4): 2.14.1 is what the user runs; 2.3.1 and 2.12.2 fix older branches."""
    _, problems = check_finding(good(mitigation=f"Upgrade log4j-core to {version}."), log4shell)
    assert len(problems) == 1 and version in problems[0]


@pytest.mark.parametrize("text", ["It has a CVSS 3.1 base score of 10.0.", "Use TLS 1.2 or HTTP/1.1.",
                                  "It affects apps on Java 1.8.", "The score is 9.8 out of 10."])
def test_standards_and_scores_are_not_versions(log4shell, text):
    """Review by Amine (PR #4): these are not package versions and must not count as hallucinations."""
    _, problems = check_finding(good(impact=text), log4shell)
    assert problems == []


def test_three_part_version_not_in_summary_is_still_rejected(log4shell):
    _, problems = check_finding(good(impact="It was introduced in 2.13.0."), log4shell)
    assert problems and "2.13.0" in problems[0]


def test_standard_after_a_keyword_is_ignored_in_the_mitigation_too(log4shell):
    _, problems = check_finding(good(mitigation="Upgrade log4j-core to 2.25.4 or later (needs Java 1.8)."), log4shell)
    assert problems == []


def test_versions_in_the_explanation_must_be_written_in_the_summary(log4shell):
    _, problems = check_finding(good(explanation="Versions 2.0-beta9 through 2.15.0 are affected."), log4shell)
    assert problems == []


def test_installed_version_called_the_fix_is_rejected():
    """Real Llama 3.1 8B answer (2026-11-29): it called the user's version the incomplete fix."""
    context = contexts_from_records(load_retrieval("log4shell"))[1]
    assert context.vuln_id == "CVE-2021-45046"
    finding = Finding(cve_id="CVE-2021-45046",
                      explanation="The Apache Log4j vulnerability was not fully fixed in version 2.14.1.",
                      impact="An attacker could execute arbitrary code.",
                      mitigation="Upgrade log4j-core to 2.25.4 or later.", citations=[])
    _, problems = check_finding(finding, context)
    assert problems == ["explanation or impact mentions version 2.14.1, which the summary does not mention; "
                        "only use versions written in the summary"]


def test_cve_numbers_and_dates_are_not_versions():
    assert find_versions("CVE-2021-44228 was published on 2021-12-10") == []
    assert find_versions("Upgrade to 2.17.1, 2.0-beta9 or 1.0rc1.") == ["2.17.1", "2.0-beta9", "1.0rc1"]


# Empty fields -------------------------------------------------------------------

def test_empty_text_is_rejected(log4shell):
    _, problems = check_finding(good(impact="  "), log4shell)
    assert problems == ["impact is empty"]


def test_several_problems_are_all_reported(log4shell):
    _, problems = check_finding(good(cve_id="CVE-1999-0001", mitigation="Upgrade to 9.9.9 (CVE-2099-12345)."),
                                log4shell)
    assert len(problems) == 3


# Template -----------------------------------------------------------------------

def test_template_uses_only_record_fields(log4shell):
    finding = template_finding(log4shell)
    assert finding.cve_id == "CVE-2021-44228"
    assert finding.explanation == log4shell.summary
    assert "actively exploited" in finding.impact
    assert finding.mitigation == ("Upgrade log4j-core to 2.25.4 or later, which fixes every known vulnerability "
                                  "in it. This vulnerability alone was first fixed in 2.15.0.")
    assert finding.citations == log4shell.sources


@pytest.mark.parametrize("name", ["log4shell", "jinja2"])
def test_every_template_card_passes_the_guardrails(name):
    for context in contexts_from_records(load_retrieval(name)):
        assert check_finding(template_finding(context), context)[1] == [], context.vuln_id


def test_template_without_summary_or_sources_says_not_available():
    finding = template_finding(VulnContext(vuln_id="CVE-2099-0001"))
    assert finding.explanation == NOT_AVAILABLE
    assert finding.impact == NOT_AVAILABLE
    assert "No fixed version" in finding.mitigation


def test_template_without_package_lists_fixed_versions():
    finding = template_finding(VulnContext(vuln_id="CVE-1", fixed_versions=["1.2.3"]))
    assert finding.mitigation == "Upgrade the affected package to one of the fixed versions: 1.2.3."


def test_template_with_fix_but_no_package_wide_upgrade():
    context = VulnContext(vuln_id="CVE-1", package="jinja2", fixed_versions=["2.10.1"],
                          fixes_above_installed=["2.10.1"])
    assert template_finding(context).mitigation == "Upgrade jinja2 to 2.10.1 or later."


def test_template_with_no_fix_above_the_installed_version():
    context = VulnContext(vuln_id="CVE-1", package="jinja2", fixed_versions=["2.0"])
    assert "No fixed version of jinja2" in template_finding(context).mitigation


# Card -----------------------------------------------------------------------------

def test_card_numbers_come_from_the_context_not_the_model(log4shell):
    card = build_card(log4shell, good(), "llm")
    assert (card.severity, card.cvss_score, card.in_kev) == ("CRITICAL", 10.0, True)
    assert card.fixed_versions == log4shell.fixed_versions
    assert card.recommended_upgrade == "2.25.4"
    assert card.generated_by == "llm"


# Helpers ---------------------------------------------------------------------------

def test_find_ids_normalises_case_and_removes_duplicates():
    assert find_ids("cve-2021-44228, CVE-2021-44228 and ghsa-jfh8-c2jp-5v3q") == [
        "CVE-2021-44228", "GHSA-JFH8-C2JP-5V3Q"]


def test_find_urls_drops_sentence_punctuation():
    assert find_urls(f"See {NVD}. Or ({OSV}).") == [NVD, OSV]


def test_short_name():
    assert short_name("org.apache.logging.log4j:log4j-core") == "log4j-core"
    assert short_name("jinja2") == "jinja2" and short_name(None) is None


def test_id_patterns_match_task1_find_ids():
    """Once Task 1 (src.parser) is merged, both must find the same IDs."""
    patterns = pytest.importorskip("src.parser.patterns")
    text = ("CVE-2021-44228 cve-2019-10906 GHSA-jfh8-c2jp-5v3q PYSEC-2019-217 CVE-2017-something "
            "GHSA-aaaa-bbbb-cccc CVE-2021-1234567")
    cve_ids, advisory_ids = patterns.find_ids(text)
    assert sorted(i.upper() for i in cve_ids + advisory_ids) == sorted(find_ids(text))
