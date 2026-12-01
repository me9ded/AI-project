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

## Task 3 – AI Analysis, Report Generation & Graph RAG

Loads Task 2's records into Neo4j, reads one fact sheet per vulnerability back with a Cypher query, and asks
the local Llama model (Ollama) to explain each one: what it is, what an attacker could do, and how to fix it.
Code checks every answer before it reaches the user. The model only explains facts it is given; severity,
CVSS score, KEV flag and fixed versions are copied from the record by code.

- Code: `src/graph/` (schema, loader, Cypher query) and `src/analysis/` (prompts, report, guardrails)
- Spec: [docs/task3-brief.md](docs/task3-brief.md) · Prompt log: [docs/prompt-log-task3.md](docs/prompt-log-task3.md)

### Setup

On top of the Task 2 setup:

1. `pip install -r requirements.txt` (adds `neo4j` and `ollama`).
2. Install [Ollama](https://ollama.com/download) and run `ollama pull llama3.1:8b` once. It's the same model as Task 1.
3. Neo4j: start a database in Neo4j Desktop (or use the team's AuraDB Free instance) and fill in `.env`:

| Variable | Default | What it does |
|----------|---------|--------------|
| `NEO4J_URI` | none | `bolt://localhost:7687` for Desktop, `neo4j+s://….databases.neo4j.io` for AuraDB. Blank = no graph: the report is built from Task 2's records directly, with a warning. |
| `NEO4J_USER`, `NEO4J_PASSWORD` | `neo4j`, none | Database login |
| `NEO4J_DATABASE` | default database | Only if you created another database |
| `OLLAMA_MODEL`, `OLLAMA_HOST`, `OLLAMA_TIMEOUT` | `llama3.1:8b`, local, 120 | Same settings as Task 1 |
| `REPORT_MAX_LLM` | 10 | How many of the most severe vulnerabilities get an AI explanation; the rest get template text |
| `REPORT_CACHE_PATH` | `cache/reports.sqlite3` | Cache of checked answers, so a second run is instant |

The constraints in `src/graph/schema.cypher` are created automatically on first use.

### Usage

```python
from src.retrieval import retrieve
from src.analysis import analyze

result = retrieve(extraction)              # Task 2
report = analyze(result)                   # plain dict, ready to return from FastAPI

for card in report["cards"]:               # most severe first
    print(card["vuln_id"], card["severity"], card["in_kev"], card["generated_by"])
    print(card["explanation"], card["impact"], card["mitigation"], card["citations"])
print(report["warnings"], report["guardrail_log"], report["graph_used"])
```

- `analyze()` never crashes because Neo4j or Ollama is down. Without Neo4j it uses Task 2's records; without
  Ollama every card uses the template text. `warnings` says which happened, so the UI can show it.
- Each card has `generated_by`: `"llm"` (the answer passed every check) or `"template"` (built only from record
  fields, after two rejected answers or when Ollama is off).
- `guardrail_log` lists every rejected answer and why (invented CVE, link that is not a source, version that is
  not a fix). Task 5 counts these.
- For the API, open one Neo4j driver at start-up and pass it in: `analyze(result, driver=driver)`
  (`from src.graph import connect`).

### Guardrails

Every answer is checked before it is shown. A failed check is retried once with the problems listed; a second
failure gives the template card.

1. `cve_id` must be the vulnerability that was asked about.
2. Any CVE, GHSA or PYSEC ID in the text must be that vulnerability, one of its aliases, or named in its summary.
3. Citations that are not sources are removed; a link in the text that is not a source fails the check.
4. Every version in the mitigation must be a real upgrade (a fixed version above the installed one, or the
   recommended upgrade), and every version in the explanation or impact must be written in the summary.
   Standards and scores such as "CVSS 3.1", "TLS 1.2" or "9.8" are not counted as versions.

### Demo (proposal 4.3, step 3)

```
python scripts/demo_task3.py                   # Log4Shell: cards, guardrail log, Cypher for Neo4j Browser
python scripts/demo_task3.py jinja2            # the pip-audit screenshot input
python scripts/demo_task3.py --guardrail-demo  # first answer replaced by a simulated hallucination,
                                               # to show the check rejecting it
```

It uses Task 2's saved output in `tests/fixtures/t3/`, so it needs no internet. Run it once before the demo so
the answers are cached.

### Tests

```
python -m pytest                                          # unit tests: no Neo4j, Ollama or network
python -m pytest -m live tests/integration/test_graph_live.py   # real Neo4j round trip, replacement and one real report
```

The unit tests use an in-memory graph that answers the same queries, and a fake model that reads the CONTEXT
block or plays back bad answers (invented CVE, wrong version, foreign link, broken JSON, Ollama down). The live
tests run the real Cypher on Neo4j Desktop or AuraDB and skip themselves if it isn't reachable.
