"""Regression tests for the findings raised in the pull-request reviews.

Each test is named after one review finding and points at the PR comment it comes from. A test file is
skipped until its task's module is merged (pytest.importorskip). Open findings are strict xfails
(tests/regression/_findings.py): when a finding gets fixed, its test starts failing as XPASS, which is the
signal to delete the marker.

Index of findings that already have tests elsewhere (not repeated here):

PR #3 (Task 5, CodeRabbit review + CodeRabbit Verify), fixed in ee13d0e and 3542a72:
  - result building outside the try (in-process / API)  tests/unit/test_eval_set.py::test_run_inprocess_records_a_malformed_report_as_an_error
                                                         tests/unit/test_eval_set.py::test_run_api_records_a_malformed_response_as_an_error
  - a labelled real ID missing from the database         tests/unit/test_eval_set.py::test_build_expected_refuses_to_write_when_a_real_id_is_not_found
  - chart title hides unequal sample counts              tests/unit/test_eval_set.py::test_chart_title_flags_a_partial_comparison
  - "" and None versions compared as different           tests/unit/test_eval_metrics.py::test_extraction_treats_an_empty_version_like_no_version
  - CVE + alias compared twice for severity              tests/unit/test_eval_metrics.py::test_severity_compares_two_reported_aliases_once
  - e03 package labels vs the scorer, eval.yml branches  data/workflow fixes, no unit test needed

PR #4 (Task 3, Amine's review), fixed in 4aca7d6 with tests on the `fouzi` branch:
  - #1 rule 4 accepted downgrades / the installed version  tests/unit/test_guardrails.py
  - #2 VERSION_RE rejected "CVSS 3.1", "TLS 1.2", scores   tests/unit/test_guardrails.py
  - #3 any exception switched the LLM off                  tests/unit/test_report.py
  - #4 graph mixed data between packages and runs          tests/unit/test_graph.py, tests/integration/test_graph_live.py
"""

import socket

import pytest

_LOOPBACK = {"127.0.0.1", "::1", "localhost"}


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """These tests must never reach OSV, NVD, Ollama or Neo4j: any non-loopback connection fails."""
    real_connect = socket.socket.connect

    def guarded_connect(sock, address):
        host = address[0] if isinstance(address, tuple) else address
        if sock.family in (socket.AF_INET, socket.AF_INET6) and host not in _LOOPBACK:
            raise ConnectionRefusedError(f"network disabled in regression tests (tried {address!r})")
        return real_connect(sock, address)

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
