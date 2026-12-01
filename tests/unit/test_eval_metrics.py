"""Task 5: the evaluation metrics (docs/task5-brief.md, section 5)."""

import pytest

from tests.eval_set.metrics import (
    find_ids,
    merge_units,
    score_extraction,
    score_ids,
    score_severity,
    summarise,
)


def vuln(vuln_id, *aliases, severity="HIGH"):
    return {"id": vuln_id, "aliases": list(aliases), "severity": severity}


# --- find_ids: the same ID patterns as Task 1 (proposal Table 1) -------------------------

def test_find_ids_finds_cve_ghsa_and_pysec_and_normalises_case():
    text = "see cve-2021-44228, GHSA-JFH8-C2JP-5V3Q and PYSEC-2021-66 (also CVE-2021-44228)"
    assert find_ids(text) == ["CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q", "PYSEC-2021-66"]


def test_find_ids_ignores_incomplete_ids():
    assert find_ids("CVE-2017-something and CVE-21-1 and GHSA-1111-2222-3333") == []


# --- merge_units: one unit per vulnerability, aliases joined ------------------------------

def test_merge_units_joins_the_same_vulnerability_for_two_packages():
    units = merge_units([vuln("CVE-1", "GHSA-a"), vuln("CVE-1", "PYSEC-1"), vuln("CVE-2")])
    assert [u["ids"] for u in units] == [{"CVE-1", "GHSA-A", "PYSEC-1"}, {"CVE-2"}]


def test_merge_units_joins_units_linked_only_through_an_alias():
    units = merge_units([vuln("PYSEC-1", "CVE-1"), vuln("CVE-1")])
    assert len(units) == 1


# --- score_ids ----------------------------------------------------------------------------

def test_perfect_answer():
    s = score_ids([vuln("CVE-1"), vuln("CVE-2")], [vuln("CVE-2"), vuln("CVE-1")])
    assert (s.true_positives, s.reported, s.expected) == (2, 2, 2)
    assert s.precision == 1.0 and s.recall == 1.0
    assert s.missed == [] and s.hallucinated == []


def test_alias_counts_as_a_match():
    s = score_ids([vuln("PYSEC-2021-66", "CVE-2020-28493")], [vuln("CVE-2020-28493")])
    assert s.recall == 1.0 and s.hallucinated == []


def test_missed_and_hallucinated_ids_are_listed():
    s = score_ids([vuln("CVE-1"), vuln("CVE-2")], [vuln("CVE-1"), vuln("CVE-9")])
    assert s.missed == ["CVE-2"]
    assert s.hallucinated == ["CVE-9"]
    assert s.precision == 0.5 and s.recall == 0.5


def test_empty_expected_and_empty_answer_is_correct_but_has_no_ratio():
    s = score_ids([], [])
    assert s.precision is None and s.recall is None
    assert s.hallucinated == [] and s.missed == []


def test_anything_reported_for_a_clean_input_is_hallucinated():
    s = score_ids([], [vuln("CVE-2099-0001")])
    assert s.precision == 0.0 and s.recall is None
    assert s.hallucinated == ["CVE-2099-0001"]


def test_no_answer_for_a_vulnerable_input():
    s = score_ids([vuln("CVE-1")], [])
    assert s.precision is None and s.recall == 0.0


def test_two_reported_aliases_of_one_vulnerability_count_once():
    s = score_ids([vuln("CVE-1", "GHSA-a")], [vuln("CVE-1"), vuln("GHSA-a")])
    assert (s.true_positives, s.reported) == (1, 1)


# --- score_extraction ---------------------------------------------------------------------

def test_extraction_compares_ecosystem_normalised_name_and_version():
    truth = [{"name": "PyYAML", "version": "5.3", "ecosystem": "PyPI"},
             {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"}]
    found = [{"name": "pyyaml", "version": "5.3", "ecosystem": "PyPI"},
             {"name": "lodash", "version": "4.17.16", "ecosystem": "npm"}]
    s = score_extraction(truth, found)
    assert (s.true_positives, s.false_positives, s.false_negatives) == (1, 1, 1)
    assert s.exact is False


def test_extraction_exact_when_both_empty():
    s = score_extraction([], [])
    assert s.exact is True and s.precision is None and s.recall is None


# --- score_severity -----------------------------------------------------------------------

def test_severity_compared_only_for_correct_ids():
    expected = [vuln("CVE-1", severity="CRITICAL"), vuln("CVE-2", severity="MEDIUM")]
    reported = [vuln("CVE-1", severity="CRITICAL"), vuln("CVE-2", severity="HIGH"), vuln("CVE-9")]
    assert score_severity(expected, reported) == (1, 2)


def test_severity_compares_two_reported_aliases_once():
    expected = [vuln("CVE-1", "GHSA-a", severity="CRITICAL")]
    reported = [vuln("CVE-1", severity="CRITICAL"), vuln("GHSA-a", severity="CRITICAL"), vuln("CVE-9")]
    assert score_severity(expected, reported) == (1, 1)


def test_severity_of_aliases_uses_the_first_matching_card():
    expected = [vuln("CVE-1", "GHSA-a", severity="CRITICAL")]
    reported = [vuln("CVE-1", severity="HIGH"), vuln("GHSA-a", severity="CRITICAL")]
    assert score_severity(expected, reported) == (0, 1)


def test_severity_missing_in_answer_is_a_disagreement():
    assert score_severity([vuln("CVE-1")], [{"id": "CVE-1", "aliases": [], "severity": None}]) == (0, 1)


# --- summarise: micro-averages over a group of per-input rows -----------------------------

def test_summarise_uses_micro_averages():
    rows = [
        {"type": "log", "tp": 1, "reported": 1, "expected": 4, "hallucinated": 0, "missed": 3},
        {"type": "log", "tp": 0, "reported": 1, "expected": 0, "hallucinated": 1, "missed": 0},
    ]
    total = summarise(rows)
    assert total["inputs"] == 2
    assert total["precision"] == pytest.approx(0.5)
    assert total["recall"] == pytest.approx(0.25)
    assert total["hallucinated"] == 1
    assert total["inputs_with_hallucination"] == 1


def test_summarise_empty_group_has_no_ratios():
    total = summarise([])
    assert total["precision"] is None and total["recall"] is None and total["inputs"] == 0


def test_find_ids_agrees_with_task1_once_it_is_merged():
    patterns = pytest.importorskip("src.parser.patterns", reason="Task 1 (src/parser) is not merged yet")
    text = ("CVE-2021-44228 cve-2021-45046 GHSA-jfh8-c2jp-5v3q PYSEC-2021-66 CVE-2017-something "
            "GHSA-JFH8-C2JP-5V3Q PYSEC-2019-217")
    cve_ids, advisory_ids = patterns.find_ids(text)
    assert find_ids(text) == cve_ids + advisory_ids


def test_extraction_treats_an_empty_version_like_no_version():
    truth = [{"name": "lodash", "version": None, "ecosystem": "npm"}]
    found = [{"name": "lodash", "version": " ", "ecosystem": "npm"}]
    s = score_extraction(truth, found)
    assert (s.true_positives, s.false_positives, s.false_negatives) == (1, 0, 0)
