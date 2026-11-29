"""Rebuild tests/fixtures/t3/ from Task 2's saved API responses (no network).

Run from the project folder:  python scripts/make_t3_fixtures.py

Task 2's real retrieve() runs against a fake HTTP session that answers from
tests/fixtures/t2/, so the Task 3 fixtures are exactly what Task 2 returns for
the demo inputs.
"""

import json
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.retrieval import build_service  # noqa: E402
from tests.unit.fakes import FakeClock, FakeResponse, FakeSleep, load_fixture  # noqa: E402

OUT_DIR = PROJECT_ROOT / "tests" / "fixtures" / "t3"

OSV_QUERIES = {
    "org.apache.logging.log4j:log4j-core": "osv_query_log4j_core_2.14.1.json",
    "jinja2": "osv_query_jinja2_2.10.json",
}

INPUTS = {
    "log4shell": {
        "packages": [
            {"name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1", "ecosystem": "Maven"},
            {"name": "org.apache.logging.log4j:log4j-api", "version": "2.14.1", "ecosystem": "Maven"},
        ],
        "cve_ids": [],
        "advisory_ids": [],
    },
    "jinja2": {
        "packages": [{"name": "jinja2", "version": "2.10", "ecosystem": "PyPI"}],
        "cve_ids": [],
        "advisory_ids": [],
    },
}


class FixtureSession:
    """Answers like OSV, NVD and KEV, from Task 2's saved responses."""

    def post(self, url, json=None, **kwargs):
        name = OSV_QUERIES.get(json["package"]["name"])
        return FakeResponse(200, load_fixture(name) if name else {})

    def get(self, url, params=None, **kwargs):
        if url.startswith("https://services.nvd.nist.gov/"):
            known = params["cveId"] == "CVE-2021-44228"
            return FakeResponse(200, load_fixture("nvd_CVE-2021-44228.json" if known else "nvd_not_found.json"))
        return FakeResponse(200, load_fixture("kev_excerpt.json"))


def main() -> None:
    clock = FakeClock()
    with tempfile.TemporaryDirectory() as folder:
        env = {"CVE_CACHE_PATH": str(Path(folder) / "cache.sqlite3")}
        service = build_service(FixtureSession(), env, clock=clock, sleep=FakeSleep(clock))
        for label, extraction in INPUTS.items():
            result = service.retrieve(extraction)
            path = OUT_DIR / f"retrieval_{label}.json"
            path.write_text(json.dumps(result.model_dump(), indent=2) + "\n", encoding="utf-8")
            print(f"{path.name}: {len(result.records)} records, upgrades {result.recommended_upgrades}")


if __name__ == "__main__":
    main()
