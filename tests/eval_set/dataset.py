"""Task 5: reading the evaluation set (labels.json, expected.json and the input files).

labels.json   written by hand: what each input really contains (packages with versions, the real
              vulnerability IDs written in it, and IDs that look real but do not exist)
expected.json generated from the labels by build_expected.py, then checked by hand: the vulnerabilities
              a perfect pipeline should report for each input
"""

import json
from pathlib import Path

EVAL_DIR = Path(__file__).resolve().parent
INPUTS_DIR = EVAL_DIR / "inputs"
LABELS_PATH = EVAL_DIR / "labels.json"
EXPECTED_PATH = EVAL_DIR / "expected.json"
RESULTS_DIR = EVAL_DIR / "results"

INPUT_TYPES = ["pip-audit", "npm-audit", "requirements", "log", "note", "screenshot", "clean", "fake-id"]
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg"}


def load_labels(path: Path = LABELS_PATH) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8"))["inputs"]


def load_expected(path: Path = EXPECTED_PATH) -> dict[str, list[dict]]:
    """input id -> expected vulnerabilities ({id, aliases, severity, ...})."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return {input_id: entry["vulns"] for input_id, entry in data["inputs"].items()}


def is_image(label: dict) -> bool:
    return Path(label["file"]).suffix.lower() in IMAGE_SUFFIXES


def input_path(label: dict) -> Path:
    return INPUTS_DIR / label["file"]


def read_text(label: dict) -> str:
    """The input as text. A screenshot gives the text file it was made from (`text_of`), i.e. perfect OCR."""
    path = INPUTS_DIR / label["text_of"] if is_image(label) else input_path(label)
    return path.read_text(encoding="utf-8")


def oracle_extraction(label: dict) -> dict:
    """What a perfect Task 1 would hand to Task 2 for this input.

    Packages without a version are left out: Task 2 can only say "version unknown" for them, which is
    not a confirmed finding. Fake IDs are included, so build_expected.py can check that Task 2 drops them.
    """
    return {
        "packages": [p for p in label["packages"] if p.get("version")],
        "cve_ids": label["cve_ids"] + [i for i in label["fake_ids"] if i.upper().startswith("CVE-")],
        "advisory_ids": label["advisory_ids"] + [i for i in label["fake_ids"] if not i.upper().startswith("CVE-")],
    }


def vuln_from_record(record: dict) -> dict:
    """The fields of a Task 2 record that the evaluation needs."""
    return {
        "id": record["id"],
        "aliases": list(record.get("aliases") or []),
        "severity": record.get("severity"),
        "cvss_score": record.get("cvss_score"),
        "package": record.get("package_name"),
        "installed_version": record.get("installed_version"),
        "in_kev": bool(record.get("in_kev")),
    }
