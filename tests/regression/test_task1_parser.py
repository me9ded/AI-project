"""Review findings on PR #2 (Task 1, input parsing): https://github.com/me9ded/AI-project/pull/2

Zynnia's review ("Review of Task 1 parser") and Amine's review ("Task 5 evaluation + code review").
No EasyOCR or Ollama: OCR output is replaced with monkeypatch and the LLM fallback is made unavailable.
"""

import io
import json
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest

pytest.importorskip("src.parser", reason="Task 1 (src/parser) is not merged yet")

from src.parser import extract, ocr  # noqa: E402
from src.parser import llm_fallback  # noqa: E402
from src.parser.detect import detect  # noqa: E402
from src.parser.patterns import find_packages, name_appears_in  # noqa: E402
from src.parser.scanners import parse_pip_audit  # noqa: E402
from tests.regression._findings import open_bug, stretch  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def no_llm(monkeypatch):
    """The LLM fallback always looks unavailable, so extract() stays offline and deterministic."""
    def unavailable(messages, schema):
        raise ConnectionError("Ollama is disabled in the regression tests")
    monkeypatch.setattr(llm_fallback, "ollama_chat", unavailable)


@pytest.fixture
def png() -> bytes:
    Image = pytest.importorskip("PIL.Image")
    buffer = io.BytesIO()
    Image.new("RGB", (40, 20), "white").save(buffer, format="PNG")
    return buffer.getvalue()


@pytest.fixture
def ocr_reads(monkeypatch):
    """ocr_reads("text", 0.9): the screenshot reads as this text with this confidence."""
    def set_text(text: str, confidence: float = 0.9):
        monkeypatch.setattr(ocr, "image_to_text", lambda image: (text, confidence))
    return set_text


def versions(extraction: dict, name: str) -> list[str]:
    return [p["version"] for p in extraction["packages"] if p["name"].endswith(name)]


# --- Zynnia: should fix before merging -----------------------------------------------------

CYCLONEDX_SBOM = {
    "bomFormat": "CycloneDX", "specVersion": "1.5",
    "components": [{"bom-ref": "pkg:pypi/requests@2.19.0", "name": "requests", "version": "2.19.0"}],
    "dependencies": [{"ref": "pkg:pypi/requests@2.19.0", "dependsOn": []}],
}


@open_bug(2, "Zynnia", "#1")
def test_cyclonedx_sbom_is_not_detected_as_pip_audit():
    """Any JSON with a `dependencies` list was treated as pip-audit, so an SBOM gave no packages."""
    assert detect(json.dumps(CYCLONEDX_SBOM)).kind != "pip-audit-json"


@open_bug(2, "Zynnia", "#1")
def test_cyclonedx_sbom_goes_on_to_the_regex_and_llm_layers():
    extraction = extract(text=json.dumps(CYCLONEDX_SBOM, indent=2))
    assert extraction["extraction_method"] != "parser"


@open_bug(2, "Zynnia", "#2")
def test_decompression_bomb_screenshot_becomes_a_warning(monkeypatch, png):
    """Pillow's DecompressionBombError is not an OSError, so it escaped extract() (a 500 in Task 4)."""
    from PIL import Image

    monkeypatch.setattr(Image, "MAX_IMAGE_PIXELS", 10)   # the 40x20 test image now counts as a bomb
    extraction = extract(image=png)
    assert extraction["warnings"]


@open_bug(2, "Zynnia", "#2")
def test_ocr_runtime_error_becomes_a_warning(monkeypatch, png):
    """A runtime error from reader.readtext (e.g. torch out of memory) escaped extract()."""
    pytest.importorskip("numpy")

    class BrokenReader:
        def readtext(self, *args, **kwargs):
            raise RuntimeError("CUDA out of memory")

    monkeypatch.setattr(ocr, "get_reader", lambda: BrokenReader())
    extraction = extract(image=png)
    assert extraction["warnings"]


@open_bug(2, "Zynnia", "#3")
def test_two_pasted_versions_survive_the_ocr_vote(ocr_reads, png):
    """With an image, the vote ran on pasted text too and dropped one of two real django versions."""
    ocr_reads("Screenshot of a terminal")
    extraction = extract(text="django==2.2.0\ndjango==3.1.0", image=png)
    assert sorted(versions(extraction, "django")) == ["2.2.0", "3.1.0"]


@open_bug(2, "Zynnia", "#3")
def test_ocr_vote_counts_pins_with_extras(ocr_reads, png):
    """`requests[security]==2.19` always counted 0x, because `\\W+` can't get past the extras."""
    ocr_reads("requests[security]==2.18.0\nrequests[security]==2.19.0\nrequests[security]==2.19.0")
    extraction = extract(image=png)
    assert "2.19.0" in versions(extraction, "requests")
    assert not any("(0x)" in warning for warning in extraction["warnings"])


@open_bug(2, "Zynnia", "#4")
@pytest.mark.parametrize(("name", "text"), [
    ("jinja", "we pin jinja2==3.0 here"),
    ("six", "sixteen workers started"),
    ("re", "the request was retried"),
])
def test_llm_name_guardrail_matches_whole_names_only(name, text):
    assert not name_appears_in(name, text)


@open_bug(2, "Zynnia", "#4")
@pytest.mark.parametrize(("answer_version", "text"), [
    ("4.17.2", "the app bundles lodash 4.17.21 from the lockfile"),
    ("0.12", "it runs lodash 10.12 in production"),
])
def test_llm_version_guardrail_matches_whole_versions_only(answer_version, text):
    """A version that is only a substring of the real one (4.17.2 in 4.17.21) must not reach retrieve()."""
    answer = {"packages": [{"name": "lodash", "version": answer_version, "ecosystem": "npm"}]}
    packages, _ = llm_fallback.find_packages_with_llm(text, chat=lambda messages, schema: json.dumps(answer))
    assert [p.version for p in packages] != [answer_version]


@open_bug(2, "Zynnia", "#5")
def test_notice_line_before_pip_audit_json_is_still_detected():
    """`[notice] A new release of pip…` starts with `[`, and detection gave up after that line."""
    report = {"dependencies": [{"name": "jinja2", "version": "2.10",
                                "vulns": [{"id": "PYSEC-2019-217", "fix_versions": ["2.10.1"], "aliases": []}]}]}
    text = "[notice] A new release of pip is available: 24.0 -> 24.1\n" + json.dumps(report)
    assert detect(text).kind == "pip-audit-json"


# --- Zynnia: minor ---------------------------------------------------------------------------

@open_bug(2, "Zynnia", "minor (npm-audit screenshot)")
def test_npm_audit_screenshot_keeps_ocr_confidence_and_source_type(ocr_reads, png):
    ocr_reads(json.dumps({"auditReportVersion": 2, "vulnerabilities": {"lodash": {"via": []}}}), 0.8)
    extraction = extract(image=png)
    assert extraction["ocr_confidence"] == 0.8
    assert extraction["source_type"] == "screenshot"


@open_bug(2, "Zynnia", "minor (string aliases)")
def test_string_aliases_in_pip_audit_keep_their_cve():
    """A string `aliases` value was split into characters, so its CVE was lost."""
    data = {"dependencies": [{"name": "jinja2", "version": "2.10",
                              "vulns": [{"id": "PYSEC-2019-217", "aliases": "CVE-2019-10906"}]}]}
    assert "CVE-2019-10906" in parse_pip_audit(data).cve_ids


@open_bug(2, "Zynnia", "minor (_VERSION_TOKEN lookahead)")
def test_ocr_lookalike_fix_does_not_look_past_the_token():
    assert ocr.fix_lookalikes("lo.ol,2") == "lo.ol,2"


# --- Amine: should fix before merging ---------------------------------------------------------

NPM_AUDIT_TEXT = """\
# npm audit report

lodash  <=4.17.20
Severity: critical
Prototype Pollution in lodash - https://github.com/advisories/GHSA-p6mc-m468-83gw
fix available via `npm audit fix --force`
Will install lodash@4.18.1, which is outside the stated dependency range
node_modules/lodash

minimist  <1.2.6
Prototype Pollution in minimist - https://github.com/advisories/GHSA-xvch-5gv4-984h
fix available via `npm audit fix --force`
Will install minimist@1.2.8, which is outside the stated dependency range
node_modules/minimist
"""


@open_bug(2, "Amine", "#1")
def test_npm_audit_fix_version_is_not_read_as_installed():
    """`Will install lodash@4.18.1` is the version *after* the fix; Task 2 then looked up a safe version."""
    packages, _ = find_packages(NPM_AUDIT_TEXT)
    found = {(p.name, p.version) for p in packages}
    assert ("lodash", "4.18.1") not in found
    assert ("minimist", "1.2.8") not in found


@open_bug(2, "Amine", "#2")
def test_user_at_ip_is_not_an_npm_package():
    packages, _ = find_packages("sshd[812]: Accepted publickey for admin@10.0.0.12 port 22 ssh2")
    assert packages == []


@open_bug(2, "Amine", "#3")
def test_code_comparisons_are_not_python_pins():
    traceback = ('  File "app/retry.py", line 12, in run\n'
                 "    if retries==3:\n"
                 '  File "app/check.py", line 40, in check\n'
                 "    assert status==200\n")
    packages, _ = find_packages(traceback)
    assert packages == []


@open_bug(2, "Amine", "#4")
def test_ocr_vote_counts_versions_inside_jar_names(ocr_reads, png):
    """`{artifact}\\W+{version}(?![\\w.])` fails on `log4j-core-2.14.1.jar`, so every count was 0x."""
    ocr_reads("lib/log4j-core-2.14.1.jar\nlib/log4j-core-2.17.1.jar\nbackup/log4j-core-2.17.1.jar")
    extraction = extract(image=png)
    assert "2.17.1" in versions(extraction, "log4j-core")
    assert not any("(0x)" in warning for warning in extraction["warnings"])


# --- Amine: minor --------------------------------------------------------------------------------

@open_bug(2, "Amine", "minor (blank screenshot method)")
def test_blank_screenshot_reports_the_ocr_method(ocr_reads, png):
    ocr_reads("", 0.0)
    assert extract(image=png)["extraction_method"] == "ocr+regex"


@open_bug(2, "Amine", "minor (get_reader failure not cached)")
def test_failed_easyocr_load_is_not_retried_on_every_screenshot(monkeypatch):
    """lru_cache does not cache exceptions, so offline every screenshot retried the model download."""
    import types

    attempts = []

    def reader(*args, **kwargs):
        attempts.append(1)
        raise RuntimeError("model download failed: no internet")

    fake_torch = types.SimpleNamespace(cuda=types.SimpleNamespace(is_available=lambda: False))
    monkeypatch.setitem(sys.modules, "easyocr", types.SimpleNamespace(Reader=reader))
    monkeypatch.setitem(sys.modules, "torch", fake_torch)
    ocr.get_reader.cache_clear()
    try:
        for _ in range(2):
            with pytest.raises(ocr.OcrUnavailable):
                ocr.get_reader()
    finally:
        ocr.get_reader.cache_clear()
    assert len(attempts) == 1


@open_bug(2, "Amine", "minor (Ollama contacted at collection)")
def test_collecting_the_parser_tests_does_not_contact_ollama():
    """test_parser.py's skipif called OLLAMA_HOST while pytest collected tests (up to 5 s per run)."""
    pytest.importorskip("ollama")
    test_file = PROJECT_ROOT / "tests" / "unit" / "test_parser.py"
    if not test_file.is_file():
        pytest.skip("tests/unit/test_parser.py is not on this branch")

    server = socket.create_server(("127.0.0.1", 0))
    server.settimeout(10)
    connections = []

    def accept():
        try:
            conn, _ = server.accept()
            connections.append(conn)
        except OSError:
            pass

    watcher = threading.Thread(target=accept, daemon=True)
    watcher.start()
    port = server.getsockname()[1]
    try:
        subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider",
                        str(test_file)], cwd=PROJECT_ROOT, capture_output=True, timeout=60,
                       env={**__import__("os").environ, "OLLAMA_HOST": f"http://127.0.0.1:{port}"})
    finally:
        server.close()
        watcher.join(timeout=1)
        for conn in connections:
            conn.close()
    assert connections == []


# --- Amine: missed in the evaluation (stretch, not bugs) ------------------------------------------

@stretch(2, "Amine", "missed: Werkzeug server banner")
def test_server_banner_gives_the_package():
    packages, _ = find_packages("HTTP/1.0 200 OK\nServer: Werkzeug/0.14.1 Python/3.6.8")
    assert ("werkzeug", "0.14.1") in {(p.name, p.version) for p in packages}


@stretch(2, "Amine", "missed: commons-text JAR")
def test_commons_text_jar_maps_to_maven():
    packages, _ = find_packages("lib/commons-text-1.9.jar")
    assert [p.ecosystem for p in packages] == ["Maven"]
