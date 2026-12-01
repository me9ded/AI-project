"""Task 4 - GET /health: is everything the demo needs reachable? (proposal 2.2.5)

Each check returns {"ok": bool, "detail": str}. The checks run at the same time, with short timeouts,
so the page answers in a few seconds even when the Wi-Fi is down.

    ollama   the local model server answers and the model in OLLAMA_MODEL is pulled (Tasks 1 and 3)
    neo4j    the graph connection opened at start-up works (Task 3); "not configured" is not an error
    osv      api.osv.dev answers (Task 2)
    nvd      the NVD API answers (Task 2)
    cache    Task 2's cache file exists, so the demo inputs work offline (proposal 4.1, demo readiness)
"""

import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable

import requests

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TIMEOUT = 4  # seconds per check

OSV_URL = "https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q"                       # Log4Shell's advisory
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228"


def settings() -> dict:
    """.env first, real environment variables win (same rule as Tasks 2 and 3)."""
    from dotenv import dotenv_values

    return {**dotenv_values(PROJECT_ROOT / ".env"), **os.environ}


def _result(ok: bool, detail: str) -> dict:
    return {"ok": ok, "detail": detail}


def ollama_url(env: dict) -> str:
    host = (env.get("OLLAMA_HOST") or "").strip() or "http://localhost:11434"
    if "://" not in host:
        host = "http://" + host
    return host.rstrip("/")


def check_ollama(env: dict, get: Callable = requests.get) -> dict:
    model = (env.get("OLLAMA_MODEL") or "").strip() or "llama3.1:8b"
    try:
        response = get(ollama_url(env) + "/api/tags", timeout=TIMEOUT)
        response.raise_for_status()
        names = {item.get("name", "") for item in response.json().get("models", [])}
    except Exception as error:
        return _result(False, f"Ollama is not reachable at {ollama_url(env)} ({type(error).__name__}). "
                              "Start it with 'ollama serve'.")
    if model in names or f"{model}:latest" in names:
        return _result(True, f"{model} is ready")
    return _result(False, f"Ollama runs, but {model} is not pulled. Run 'ollama pull {model}'.")


def check_neo4j(driver, env: dict) -> dict:
    if driver is None:
        if (env.get("NEO4J_URI") or "").strip():
            return _result(False, "Neo4j was not reachable when the API started; reports are built without "
                                  "the graph. Start Neo4j, then restart the API.")
        return _result(True, "not configured (NEO4J_URI is empty): reports are built without the graph")
    try:
        driver.verify_connectivity()
    except Exception as error:
        return _result(False, f"Neo4j stopped answering ({type(error).__name__})")
    return _result(True, "connected")


def check_url(name: str, url: str, get: Callable = requests.get) -> dict:
    try:
        response = get(url, timeout=TIMEOUT)
    except Exception as error:
        return _result(False, f"{name} is not reachable ({type(error).__name__}); cached answers are used")
    if response.status_code >= 500:
        return _result(False, f"{name} answered HTTP {response.status_code}; cached answers are used")
    return _result(True, f"{name} answers")


def check_cache(env: dict) -> dict:
    path = Path(env.get("CVE_CACHE_PATH") or "cache/retrieval.sqlite3").expanduser()
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    if path.is_file():
        return _result(True, f"{path.name} ({path.stat().st_size / 1024:.0f} KB)")
    return _result(False, "no cache yet: run each demo input once while online (or scripts/warm_cache.py)")


def health(driver=None, env: dict | None = None, get: Callable = requests.get) -> dict:
    """Run every check. status is "ok" when all pass, otherwise "degraded" (the app still answers)."""
    env = settings() if env is None else env
    jobs = {
        "ollama": lambda: check_ollama(env, get),
        "neo4j": lambda: check_neo4j(driver, env),
        "osv": lambda: check_url("OSV.dev", OSV_URL, get),
        "nvd": lambda: check_url("NVD", NVD_URL, get),
        "cache": lambda: check_cache(env),
    }
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        futures = {name: pool.submit(job) for name, job in jobs.items()}
        checks = {name: future.result() for name, future in futures.items()}
    return {"status": "ok" if all(c["ok"] for c in checks.values()) else "degraded", "checks": checks}
