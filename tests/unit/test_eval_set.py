"""Task 5: the evaluation set files, the pipeline adapter, the scoring rows and the baseline.

No network, no Ollama: the pipeline stages and the model are replaced by small fakes.
"""

import csv
import json

import pytest

from tests.eval_set import baseline, dataset, pipeline, run_eval
from tests.eval_set.metrics import find_ids

LABELS = dataset.load_labels()
BY_ID = {label["id"]: label for label in LABELS}


# --- labels.json and the input files -------------------------------------------------------

def test_the_set_has_at_least_30_inputs_with_unique_ids():
    ids = [label["id"] for label in LABELS]
    assert len(ids) >= 30
    assert len(ids) == len(set(ids))


def test_every_input_file_exists_and_every_type_is_known():
    for label in LABELS:
        assert dataset.input_path(label).is_file(), label["file"]
        assert label["type"] in dataset.INPUT_TYPES, label["id"]


def test_every_type_from_the_proposal_is_covered():
    """Proposal Table 13: scanner output, logs, stack traces, screenshots, clean inputs and fake IDs."""
    counts = {kind: sum(1 for label in LABELS if label["type"] == kind) for kind in dataset.INPUT_TYPES}
    assert counts["screenshot"] >= 3 and counts["clean"] >= 3 and counts["fake-id"] >= 3
    assert all(count >= 1 for count in counts.values())


def test_labelled_ids_are_written_in_the_input():
    for label in LABELS:
        in_text = {i.upper() for i in find_ids(dataset.read_text(label))}
        for vuln_id in label["cve_ids"] + label["advisory_ids"] + label["fake_ids"]:
            assert vuln_id.upper() in in_text, (label["id"], vuln_id)


def test_labelled_packages_use_the_task1_contract():
    for label in LABELS:
        for package in label["packages"]:
            assert set(package) == {"name", "version", "ecosystem"}
            assert package["ecosystem"] in {"PyPI", "npm", "Maven", "unknown"}


def test_screenshots_name_the_text_they_were_made_from():
    for label in LABELS:
        if dataset.is_image(label):
            assert (dataset.INPUTS_DIR / label["text_of"]).is_file(), label["id"]


def test_oracle_extraction_drops_versionless_packages_and_adds_fake_ids():
    oracle = dataset.oracle_extraction(BY_ID["e16"])
    assert oracle["packages"] == []
    oracle = dataset.oracle_extraction(BY_ID["e29"])
    assert oracle["cve_ids"] == ["CVE-2021-44228"]
    assert oracle["advisory_ids"] == ["GHSA-2222-3333-4444", "PYSEC-2099-1"]


def test_expected_json_covers_every_label_and_clean_inputs_expect_nothing():
    if not dataset.EXPECTED_PATH.exists():
        pytest.skip("expected.json not generated yet (python tests/eval_set/build_expected.py)")
    expected = dataset.load_expected()
    assert set(expected) == set(BY_ID)
    for label in LABELS:
        if label["type"] == "clean":
            assert expected[label["id"]] == [], label["id"]
        found = {i.upper() for v in expected[label["id"]] for i in [v["id"], *v["aliases"]]}
        assert not found & {i.upper() for i in label["fake_ids"]}, label["id"]


# --- pipeline.run_inprocess with fake stages -----------------------------------------------

class FakeReport:
    def __init__(self, data):
        self.data = data

    def model_dump(self):
        return self.data


def fake_card(vuln_id, severity="CRITICAL", text="Upgrade log4j-core.", generated_by="llm"):
    return {"vuln_id": vuln_id, "aliases": [], "severity": severity, "generated_by": generated_by,
            "explanation": text, "impact": "", "mitigation": ""}


def test_run_inprocess_passes_text_and_keeps_each_stage():
    calls = {}

    def extract(text=None, image=None):
        calls["extract"] = (text, image)
        return {"source_type": "raw-log", "packages": [], "cve_ids": [], "advisory_ids": [],
                "extraction_method": "regex", "warnings": ["w1"]}

    def retrieve(extraction):
        calls["retrieve"] = extraction
        return "RESULT"

    def build_report(result, **options):
        calls["report"] = (result, options)
        return FakeReport({"cards": [fake_card("CVE-2021-44228")],
                           "guardrail_log": [{"vuln_id": "CVE-2021-44228"}], "warnings": ["w2"], "incomplete": False})

    run = pipeline.run_inprocess(BY_ID["e01"], extract=extract, retrieve=retrieve, build_report=build_report)
    assert "log4j-core-2.14.1.jar" in calls["extract"][0] and calls["extract"][1] is None
    assert calls["report"][1]["use_graph"] is False
    assert run["cards"][0]["id"] == "CVE-2021-44228"
    assert run["guardrail_events"] == 1 and run["warnings"] == ["w1", "w2"] and run["error"] is None


def test_run_inprocess_sends_screenshots_as_images():
    seen = {}

    def extract(text=None, image=None):
        seen["image"] = image
        raise RuntimeError("OCR exploded")

    run = pipeline.run_inprocess(BY_ID["e09"], extract=extract, retrieve=None, build_report=lambda *a, **k: None)
    assert seen["image"].endswith("e09_pip_audit_jinja2_dark.png")
    assert run["error"] == "RuntimeError: OCR exploded" and run["cards"] == []


def test_run_inprocess_records_a_malformed_report_as_an_error():
    def extract(text=None, image=None):
        return {"source_type": "raw-log", "packages": [], "cve_ids": [], "advisory_ids": []}

    bad = FakeReport({"cards": [{"severity": "HIGH"}]})   # a card without vuln_id
    run = pipeline.run_inprocess(BY_ID["e01"], extract=extract, retrieve=lambda e: "R",
                                 build_report=lambda *a, **k: bad)
    assert run["error"].startswith("KeyError") and run["cards"] == []


class FakeSession:
    def __init__(self, body):
        self.body = body

    def post(self, url, **kwargs):
        body = self.body

        class Response:
            def raise_for_status(self):
                pass

            def json(self):
                return body

        return Response()


@pytest.mark.parametrize("body", [["not", "a", "dict"], {"cards": [{"severity": "HIGH"}]}, {"report": "oops"}])
def test_run_api_records_a_malformed_response_as_an_error(body):
    run = pipeline.run_api(BY_ID["e02"], "http://api.test", session=FakeSession(body))
    assert run["error"] is not None and run["cards"] == []


def test_build_expected_refuses_to_write_when_a_real_id_is_not_found(tmp_path, monkeypatch):
    import src.retrieval
    from tests.eval_set import build_expected

    class EmptyResult:
        def model_dump(self):
            return {"incomplete": False, "warnings": [], "records": []}

    monkeypatch.setattr(src.retrieval, "retrieve", lambda extraction: EmptyResult())
    monkeypatch.setattr(build_expected, "load_labels", lambda: [BY_ID["e07"]])
    out = tmp_path / "expected.json"
    assert BY_ID["e07"]["cve_ids"], "e07 must label at least one real ID"
    assert build_expected.main(["--out", str(out)]) == 1
    assert not out.exists()


def test_chart_title_flags_a_partial_comparison():
    pytest.importorskip("matplotlib")
    from tests.eval_set.make_charts import input_counts

    assert input_counts({"overall": {"inputs": "33"}}, {"overall": {"inputs": "33"}}) == "33 inputs"
    assert "partial comparison" in input_counts({"overall": {"inputs": "33"}}, {"overall": {"inputs": "1"}})


# --- run_eval.score_run ---------------------------------------------------------------------

def run_with(cards, extraction=None):
    return {"extraction": extraction, "cards": cards, "guardrail_events": 2, "incomplete": False,
            "seconds": 1.234, "error": None}


def test_score_run_counts_ids_extraction_severity_and_text_hallucinations():
    label = BY_ID["e01"]
    expected = [{"id": "CVE-2021-44228", "aliases": [], "severity": "CRITICAL"},
                {"id": "CVE-2021-45046", "aliases": [], "severity": "CRITICAL"}]
    cards = [pipeline.card_view(fake_card("CVE-2021-44228", text="Like CVE-2017-5638 in Struts."))]
    extraction = {"source_type": "raw-log", "extraction_method": "regex", "packages": label["packages"]}
    row = run_eval.score_run(label, expected, run_with(cards, extraction))
    assert (row["expected"], row["reported"], row["tp"], row["missed"], row["hallucinated"]) == (2, 1, 1, 1, 0)
    assert row["missed_ids"] == "CVE-2021-45046"
    assert row["other_ids_in_text"] == "CVE-2017-5638"
    assert row["extraction_exact"] is True and row["pkg_tp"] == 2
    assert (row["severity_agree"], row["severity_compared"]) == (1, 1)
    assert row["cards_llm"] == 1 and row["guardrail_events"] == 2


def test_score_run_without_extraction_counts_every_package_as_missed():
    row = run_eval.score_run(BY_ID["e01"], [], run_with([]))
    assert row["pkg_fn"] == 2 and row["extraction_method"] == ""


def test_summary_has_overall_first_then_types(tmp_path):
    rows = [run_eval.score_run(BY_ID[i], [], run_with([])) for i in ("e01", "e26")]
    summary = run_eval.summary_rows(rows)
    assert [r["group"] for r in summary] == ["overall", "log", "clean"]
    run_eval.write_csv(tmp_path / "s.csv", summary, run_eval.SUMMARY_FIELDS)
    with (tmp_path / "s.csv").open() as handle:
        first = next(csv.DictReader(handle))
    assert first["group"] == "overall" and first["precision"] == "-"


# --- baseline -------------------------------------------------------------------------------

def test_baseline_parses_ids_and_keeps_invalid_answers_apart():
    raw = json.dumps({"vulnerabilities": [{"id": "cve-2021-44228", "severity": "CRITICAL"},
                                          {"id": "Log4Shell", "severity": "HIGH"}]})
    vulns, invalid = baseline.parse_answer(raw)
    assert vulns == [{"id": "CVE-2021-44228", "aliases": [], "severity": "CRITICAL"}]
    assert invalid == ["Log4Shell"]


def test_baseline_sends_the_raw_text_and_no_retrieved_facts():
    seen = {}

    def chat(messages, schema):
        seen["messages"] = messages
        return json.dumps({"vulnerabilities": [{"id": "CVE-2099-0001", "severity": "HIGH"}]})

    run = baseline.run_baseline(BY_ID["e28"], chat=chat)
    assert seen["messages"][1]["content"] == dataset.read_text(BY_ID["e28"])
    assert run["cards"][0]["id"] == "CVE-2099-0001" and run["error"] is None
    row = run_eval.score_run(BY_ID["e28"], [], run)
    assert row["hallucinated_ids"] == "CVE-2099-0001"


def test_baseline_gives_screenshots_their_source_text():
    seen = {}

    def chat(messages, schema):
        seen["text"] = messages[1]["content"]
        return '{"vulnerabilities": []}'

    baseline.run_baseline(BY_ID["e09"], chat=chat)
    assert seen["text"].startswith("Name   Version ID")


def test_baseline_bad_json_is_an_error_not_a_crash():
    run = baseline.run_baseline(BY_ID["e01"], chat=lambda m, s: "not json")
    assert run["cards"] == [] and run["error"].startswith("JSONDecodeError")


# --- shards and rescoring (GitHub Actions runs the set as parallel jobs) --------------------

def test_shards_cover_every_input_exactly_once():
    parts = [run_eval.select(LABELS, shard=f"{k}/6") for k in range(1, 7)]
    ids = [label["id"] for part in parts for label in part]
    assert sorted(ids) == sorted(BY_ID) and len(ids) == len(set(ids))
    assert all(parts)


def test_shard_must_be_k_of_n():
    with pytest.raises(ValueError):
        run_eval.select(LABELS, shard="0/6")


def test_rescoring_two_shards_gives_the_same_results_as_one_run(tmp_path):
    runs = {label["id"]: run_with([]) for label in LABELS}
    run_eval.write_results(LABELS, runs, tmp_path / "all")
    for k in (1, 2):
        part = {label["id"]: runs[label["id"]] for label in run_eval.select(LABELS, shard=f"{k}/2")}
        run_eval.write_results(LABELS, part, tmp_path / f"shard-{k}")
    merged = run_eval.load_runs([tmp_path / "shard-1", tmp_path / "shard-2"], "pipeline_runs.json")
    run_eval.write_results(LABELS, merged, tmp_path / "merged")
    for name in ("pipeline_per_input.csv", "pipeline_summary.csv"):
        assert (tmp_path / "merged" / name).read_text() == (tmp_path / "all" / name).read_text()


def test_baseline_rescore_keeps_the_existence_check(tmp_path):
    run = baseline.run_baseline(
        BY_ID["e28"], chat=lambda m, s: '{"vulnerabilities": [{"id": "CVE-2099-0001", "severity": "HIGH"}]}')
    run["nonexistent_ids"] = ["CVE-2099-0001"]
    baseline.write_results(LABELS, {"e28": run}, tmp_path / "s1", "test-model")
    runs = run_eval.load_runs([tmp_path / "s1"], "baseline_runs.json")
    baseline.write_results(LABELS, runs, tmp_path / "merged", "test-model")
    with (tmp_path / "merged" / "baseline_per_input.csv").open() as handle:
        row = next(csv.DictReader(handle))
    assert row["nonexistent_ids"] == "CVE-2099-0001" and row["hallucinated"] == "1"
