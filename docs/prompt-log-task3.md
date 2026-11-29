# Task 3 – Prompt log (Fouzi Haidar)

Evidence for the final report: what was asked of Claude, what it produced, and how it was checked.
Spec: `docs/task3-brief.md`.

---

## Step 1 – Brief, models and fixtures (2026-11-29)

**Prompt**
> This is the GitHub AI project. Now since we divided the tasks please do my task and add the commits like other
> students, and create a branch for me like the ones for Brian and Nibir. The proposal has everyone's tasks; I'm
> doing Task 3 (AI analysis & report generation: feed the retrieved CVE records to the LLM to produce a plain-English
> explanation, impact, CVSS-based severity and mitigation steps; guardrails: the model may only cite CVEs that Task 2
> actually returned, and every claim links to its source). Task 1 is on the nibir branch and Task 2 (Brian) is on main.

**Files**
- `docs/task3-brief.md` – the spec for this task, taken from proposal sections 2.2.2, 2.2.4 and Table 11.
- `src/analysis/schema.py` – `VulnContext`, `Finding`, `ReportCard`, `GuardrailEvent`, `Report`.
- `scripts/make_t3_fixtures.py`, `tests/fixtures/t3/` – Task 2's real output for the Log4Shell and jinja2 inputs.
- `tests/unit/test_t3_fixtures.py` – 8 tests.

**Checks**
- The fixtures are made by running Task 2's own `retrieve()` on its saved API responses, and a test re-runs it, so
  Task 3 cannot drift from what Task 2 returns.
- Full suite: **219 passed** (211 Task 2 + 8 Task 3).

**What had to be fixed or decided**
- The branch starts from `main` (Task 2). Task 1 is still in an open pull request, so Task 3 does not import
  `src.parser`; the guardrail uses the same ID patterns as Task 1's `find_ids()` (proposal Table 1) and a test
  compares the two once Task 1 is merged.
- Real Task 2 data lists fixed versions for every release branch (`2.3.1, 2.12.2, 2.15.0` for Log4Shell). Only
  versions above the installed one are real upgrades, so the context gets a separate `fixes_above_installed` list.
- `Finding` has no field for severity, score or KEV: the model cannot write the numbers on the card.

---

## Step 2 – Neo4j schema, loader and retrieval query (2026-11-29)

**Prompt**
> (same session) Build src/graph/ from the brief: schema.cypher, loader.py with MERGE, and the Cypher retrieval
> query in queries.py that returns one context per CVE, most severe first. Test it without needing Neo4j.

**Files**
- `src/graph/schema.cypher` – 6 uniqueness constraints (the 2 from the proposal plus Version, Weakness, Advisory, Source).
- `src/graph/loader.py` – `ensure_schema()`, `load_result()`: one `UNWIND … MERGE` query for all records.
- `src/graph/queries.py` – `fetch_contexts()` (Cypher) and `contexts_from_records()` (no-Neo4j fallback), sharing one
  finishing step.
- `src/graph/__init__.py` – `connect()` from `.env`, `graph_contexts()`; every failure becomes `GraphUnavailable`.
- `tests/unit/test_graph.py` – 27 tests. `FakeGraph` stores what the load query writes and answers the retrieval
  query like Neo4j, so load → query → contexts is tested end to end without a database.
- `.env.example` (`NEO4J_*`), `requirements.txt` (`neo4j`).

**Checks**
- For both demo inputs the graph path gives exactly the same contexts as the records (test), so the report does not
  depend on whether Neo4j is up.
- Full suite: **246 passed** (211 Task 2 + 35 Task 3).

**What had to be fixed or decided**
- The proposal's `Version {number}` would merge log4j-core 2.17.1 and log4j-api 2.17.1 into one node, so a fix for one
  package could show up for the other. Version nodes are keyed by package (`Maven:…log4j-core@2.17.1`) and the query
  only follows `FIXED_IN` versions that hang off the same package. Test added.
- A record with no installed version (`affected = None`) would lose its package link, so it gets an `"unknown"`
  version node and `AFFECTED_BY {confirmed: false}`.
- `ORDER BY cvss DESC` puts unscored records first in Neo4j (null sorts high), and most demo CVEs have no NVD score.
  Sorting is done in Python: severity label, then KEV, then score. CVE-2021-45046 (OSV "CRITICAL", in KEV) now comes
  right after Log4Shell.
- Pattern comprehensions collect CWEs, fixes, sources and aliases without multiplying rows.
- Neo4j could not be installed in the build environment, so the real Cypher is covered by a live test (step 5) to run
  on Neo4j Desktop or AuraDB.
