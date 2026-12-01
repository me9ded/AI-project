# AI-Powered CVE Tracker

CST8327 Section 011, Group 5. A web app that turns scanner output, logs and screenshots
into a grounded vulnerability report (see the group proposal for the full design).

Each task documents its own component below.

---

## Task 2 – Retrieval

Looks up the packages and IDs found by Task 1 in **OSV.dev**, **NVD** and the
**CISA KEV** catalog, checks whether the installed version is really affected, and
returns one record per vulnerability for Task 3's Neo4j graph.

- Code: [`src/retrieval/`](src/retrieval/)
- Design and test plan: [`docs/task2-design-spec.md`](docs/task2-design-spec.md)

### Setup

Python 3.11 or newer.

1. Create a virtual environment:
   ```
   python -m venv .venv
   ```
2. Activate it, with the line for your shell:

   | Shell | Command |
   |-------|---------|
   | PowerShell | `.venv\Scripts\Activate.ps1` |
   | Command Prompt | `.venv\Scripts\activate.bat` |
   | Git Bash | `source .venv/Scripts/activate` |
   | macOS / Linux | `source .venv/bin/activate` |

3. Install the dependencies:
   ```
   pip install -r requirements.txt
   ```

Copy `.env.example` to `.env` and fill it in. `.env` is never committed.

| Variable | Default | What it does |
|----------|---------|--------------|
| `NVD_API_KEY` | none | Free key from <https://nvd.nist.gov/developers/request-an-api-key>. Raises NVD's limit from 5 to 50 requests per 30 seconds. |
| `CVE_CACHE_PATH` | `cache/retrieval.sqlite3` | Where the SQLite cache lives. A relative path is resolved from the project folder; `~` means your home folder. |

Real environment variables win over `.env`. Settings are read once per process, so
**restart the app after editing `.env`**.

### Usage

```python
from src.retrieval import retrieve, NVD_NOTICE

extraction = {                      # Task 1's output
    "packages": [{"name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1", "ecosystem": "Maven"}],
    "cve_ids": [],
    "advisory_ids": [],
}
result = retrieve(extraction)       # RetrievalResult (Pydantic)

for record in result.records:       # highest CVSS score first
    print(record.id, record.severity, record.cvss_score, record.in_kev)
print(result.recommended_upgrades)  # {"org.apache.logging.log4j:log4j-core": "2.25.4"} as of November 2026
print(result.incomplete, result.warnings)

data = result.model_dump()          # plain dict for Task 3 or the API
```

- The record fields and how they map onto the graph are in the spec, section 4.2.
- There is **one record per vulnerability per package version**. CVE and advisory IDs
  only ever come from the input or from OSV/NVD/KEV; nothing is invented.
- `incomplete` is `True` when an API was down and old cached data was used (or an item
  could not be looked up); `warnings` explains what happened.
- **UI (Task 4):** NVD asks apps that use its API to show `NVD_NOTICE`:
  "This product uses data from the NVD API but is not endorsed or certified by the NVD."

### Before the demo: fill the cache

```bash
python scripts/warm_cache.py --check-offline
```

This runs the three demo inputs (Log4Shell log line, pip-audit screenshot with jinja2,
Jackson databind note), stores every API answer in the cache, then runs them again with
no network and checks the answers match. It exits with code 1 and says
"Cache NOT fully filled" if an API failed; run it again when online.

- Cache entries are fresh for 24 hours. After that the app still uses them when the
  network is down, but marks results as incomplete, so **run this on demo day**.
- **Get an NVD key first.** Without one, the Jackson input (about 60 CVEs) takes about
  6 minutes because of NVD's rate limit; with one, about 40 seconds.

### Tests

```bash
python -m pytest            # unit tests: no network, no real waiting (about 5 seconds)
python -m pytest -m live    # live checks against the real APIs (about 1 minute without a key)
```

The unit tests use saved API responses in [`tests/fixtures/t2/`](tests/fixtures/t2/).
To refresh them from the real APIs, run `python scripts/refresh_fixtures.py` and then the
tests; answers that depend on the date (such as the recommended Log4j upgrade) may change.

The component was built test-first (Red → Green → Refactor); the commit history on the
`brian` branch shows each failing test before the code that made it pass.

---

## Task 4 – Frontend & Integration

The web app: a FastAPI layer that runs the pipeline (Task 1 → 2 → 3) and a Streamlit page with a paste box,
a screenshot upload and result cards (severity and "actively exploited" badges, upgrade advice, a source link
under every card). Code: [`src/api/`](src/api/) and [`src/frontend/`](src/frontend/). Tests:
[`tests/unit/test_api.py`](tests/unit/test_api.py). Prompt log: [`docs/prompt-log-task4.md`](docs/prompt-log-task4.md).

| Endpoint | What it does |
|---|---|
| `POST /analyze` | Form field `text` (pasted text) **or** file `image` (PNG/JPG). Returns `status`, `message`, `extraction` (Task 1), `report` (Task 3: `cards` most severe first, `guardrail_log`, `warnings`), `recommended_upgrades`, `warnings`, `timings`. Answers 400 for a bad request and 500, naming the failing stage, if a component raises. |
| `GET /health` | Checks Ollama (and that the model is pulled), Neo4j, OSV.dev, NVD and the cache file. |
| `GET /docs` | FastAPI's page for trying both endpoints by hand. |

### Running the app (demo laptop)

Needs Tasks 1–3 on the branch (all merged to `main`). Open **three terminals** in the project folder.

```bash
# once
python -m venv .venv
.venv\Scripts\activate                      # Windows (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt
copy .env.example .env                      # macOS/Linux: cp; then fill in NVD_API_KEY (and Neo4j if used)
ollama pull llama3.1:8b

# terminal 1: the model (skip if the Ollama app is already running)
ollama serve

# terminal 2: the API (wait for "Application startup complete": the OCR model takes about 20 s)
uvicorn src.api.main:app --port 8000

# terminal 3: the web page (opens http://localhost:8501)
streamlit run src/frontend/app.py
```

The sidebar shows whether Ollama, Neo4j, OSV.dev, NVD and the cache are ready. Neo4j is optional: with
`NEO4J_URI` empty the reports are built straight from Task 2's records. Start Neo4j **before** the API; the API
connects once at start-up, so restart it if Neo4j was started later.

### Demo checklist (proposal 4.1)

1. **Demo day, while online:** `python scripts/warm_cache.py --check-offline` (fills Task 2's cache).
2. Start the three terminals above; check the sidebar is all green.
3. **Demo inputs** tab: run *Input 1: Log4Shell* and *Input 2: pip-audit screenshot* once before the audience
   arrives, so the model is loaded and the OCR model is warm.
4. In the demo: open *What was recognised in the input* to show the OCR text and confidence, then the cards.
   *Input 2, text version* gives the same packages as the screenshot (image path = text path).
5. Backup: the OBS recording in `docs/presentation/`.
