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

---

## Step 3 – Guardrails and the template card (2026-11-29)

**Prompt**
> (same session) Build src/analysis/guardrails.py: the checks after generation from proposal 2.2.2 (allowed CVEs,
> identifier scan, citation check, version check) and the template report used when the model fails twice.

**Files**
- `src/analysis/guardrails.py` – `check_finding()`, `template_finding()`, `build_card()`.
- `tests/unit/test_guardrails.py` – 35 tests (one skips until Task 1 is merged).

**Checks**
- Every template card for both demo inputs passes the same guardrails (test), so the fallback can never be the thing
  that shows a wrong ID, link or version.
- Tested against Task 1's real `find_ids()` by merging `nibir` into a scratch copy: same IDs found.
- Full suite: **280 passed, 1 skipped** (211 Task 2 + 69 Task 3).

**What had to be fixed or decided**
- Rule 4 would have rejected the best advice for Log4Shell: the package-wide upgrade (2.25.4) is not in that CVE's
  own fixed list. The recommended upgrade and the installed version are allowed too.
- An NVD summary can name another CVE ("the fix for CVE-2021-44228 was incomplete"), so IDs and links written in
  the summary are allowed in the text.
- Only the mitigation is checked for versions: the explanation legitimately says "2.0-beta9 through 2.14.1".
- Bad citations are removed instead of rejecting the answer (proposal rule 3); an unknown URL inside the text is
  rejected, because the user would click it.
- Version pattern ignores CVE numbers and dates (`CVE-2021-44228`, `2021-12-10`).

---

## Step 4 – Prompts, report generation and analyze() (2026-11-29)

**Prompt**
> (same session) Build prompts.py and report.py: one Ollama call per CVE with JSON-schema output, temperature 0.2,
> severity set by code, guardrails after every answer, one retry, then the template card. Add analyze() for Task 4.

**Files**
- `src/analysis/prompts.py` – system prompt (the five proposal rules plus KEV and upgrade guidance), CONTEXT block,
  retry message.
- `src/analysis/report.py` – `explain()` for one vulnerability, `generate_report()` for all; Ollama settings shared
  with Task 1 (`OLLAMA_MODEL`, `OLLAMA_HOST`, `OLLAMA_TIMEOUT`); `REPORT_MAX_LLM`; SQLite cache of checked answers.
- `src/analysis/__init__.py` – `analyze(result) -> dict` and `build_report()`: graph first, records if Neo4j is down.
- `tests/unit/test_report.py` – 29 tests. `FakeModel` reads the CONTEXT block and answers like the model, or plays
  back scripted bad answers (invented CVE, wrong version, foreign link, broken JSON, Ollama down).

**Checks**
- Full suite: **309 passed, 1 skipped** (211 Task 2 + 98 Task 3).
- `analyze()` output goes through `json.dumps` and validates back into `Report` (test), so Task 4 can return it as is.

**What had to be fixed or decided**
- Ollama down must not cost one timeout per CVE: after the first failure every remaining card uses the template and
  one warning explains why.
- Jackson databind 2.9.8 has about 60 CVEs; at ~20 s per answer on a CPU that is 20 minutes. Only the
  `REPORT_MAX_LLM` (default 10) most severe go to the model, the rest get template cards, with a warning (risk T3-R3).
- Answers are cached by a hash of the exact context, prompt version and model, so a changed record can never reuse an
  old answer. Cached answers are checked again by the guardrails; template cards are never cached.
- `src.graph` uses `src.analysis.schema`, so `src.analysis` imports `src.graph` inside `build_report()` to avoid a
  circular import.
- The model may add fields such as `severity`; `Finding` ignores them and the card copies severity from the record
  (test).

---

## Step 5 – Demo script, live tests and README (2026-11-29)

**Prompt**
> (same session) Add what the demo needs (proposal 4.3, step 3: Neo4j subgraph, generated report, CVE check), live
> tests for real Neo4j and Ollama, and the Task 3 section of the README for Task 4.

**Files**
- `scripts/demo_task3.py` – prints the cards, the guardrail log and a Cypher query for Neo4j Browser.
  `--guardrail-demo` replaces the first answer with a clearly labelled simulated hallucination, so the audience sees
  the check reject it even when the model behaves.
- `tests/integration/test_graph_live.py` – real Cypher round trip on Neo4j and one real Log4Shell report (marked
  `live`, skipped when Neo4j or Ollama is not reachable).
- `README.md` – Task 3 setup, settings, usage for Task 4, guardrails, demo and tests.
- `.env.example` (`REPORT_MAX_LLM`, `REPORT_CACHE_PATH`), `requirements.txt` (`ollama`).

**Checks**
- Unit suite: **309 passed, 1 skipped** (the Task 1 comparison test, until `nibir` is merged).
- `python scripts/demo_task3.py --no-graph` runs end to end without Neo4j or Ollama (template cards and two warnings).
- Live tests could not run in the build environment (no Neo4j or Ollama there); they need to be run once on a laptop
  with Neo4j Desktop and Ollama before the demo.

**Merge notes for Task 4**
- `requirements.txt` and `.env.example` also change on `nibir`; both sides only add lines, so keep both blocks
  (`ollama>=0.4` appears in both: keep one).

---

## Step 6 – First run with the real model (2026-11-29)

**Prompt**
> python scripts/demo_task3.py --no-graph --max-llm 3   (output pasted back from the Mac, Llama 3.1 8B on Ollama)

**What the real model did**
- All 3 answers passed the guardrails; the upgrade advice (2.25.4) was right on every card.
- CVE-2021-45046: "was not fully fixed in version 2.14.1". Wrong: 2.14.1 is the user's version and the incomplete
  fix was 2.15.0. The summary only says "Incomplete fix for Apache Log4j vulnerability", so the model guessed.
- The same card added "If no fixed version is available, refer to the sources" although a fix exists.
- Mitigations said "Upgrade the package" instead of naming it.

**What was changed**
- New guardrail (rule 4): versions in the explanation and impact must be written in the summary. The real answer is
  now a test case and is rejected.
- Prompt `t3-v2`: installed_version is not the bug or fix version; mitigation is one sentence naming the package;
  the "no fix" sentence only when there is no fix. The CONTEXT block gets `package_short` ("log4j-core").
  The new prompt version means old cached answers are not reused.
- Full suite: **311 passed, 1 skipped**.

---

## Step 7 – Live run on Neo4j Desktop and polish (2026-11-29)

**What was run** (Fouzi's Mac: Neo4j Desktop 2, instance `cve-tracker` on Neo4j 2026.10.2; Ollama, Llama 3.1 8B)
- `python -m pytest -m live tests/integration/test_graph_live.py -v` → **4 passed**: the real Cypher load and query give
  the same contexts as the records for both demo inputs, loading twice changes nothing, and a real Log4Shell report
  through the graph passes the guardrails.
- `demo_task3.py --guardrail-demo` → the simulated answer was rejected for the invented CVE, the foreign link and the
  wrong version; the retry passed.
- `demo_task3.py --no-graph --max-llm 3` (prompt t3-v2) → the model again wrote "2.14.1" for CVE-2021-45046; the new
  rule rejected it and the retry was clean. A real hallucination caught live.

**Polish**
- The retry message reminds the model to keep the system prompt's rules (one retry answer had dropped the package name).
- Warning wording for one card ("the most severe vulnerability was…"); the demo script hides the raw log line
  because it prints the guardrail log itself.
- Full suite: **312 passed, 1 skipped**.

---

## Step 8 – Fixes from Amine's review of PR #4 (2026-12-01)

**Prompt**
> Amine commented on my pull request (review of the Task 3 code: 4 likely bugs and 6 smaller issues).

Every point was checked against the code; all were real. Each fix has a test named after the review.

| Review point | Fix |
|---|---|
| 1. Rule 4 accepts "upgrade to 2.14.1" (installed) or 2.3.1 / 2.12.2 (older branches) | The mitigation may only name `fixes_above_installed` or the recommended upgrade |
| 2. "CVSS 3.1", "TLS 1.2", "HTTP/1.1", "Java 1.8", "9.8" counted as hallucinated versions | Numbers after those words are skipped; plain two-part numbers are skipped in the explanation and impact |
| 3. Any exception = "Ollama is down"; attempt-1 rejection lost if the retry fails | Only a failed model call turns the AI off; a bug in our code gives that one card the template and an "Internal error" warning; `LlmUnavailable` carries earlier rejections into the log |
| 4. Graph facts pile up and mix between runs and concurrent requests | Each load first clears the old CWEs, sources, aliases and same-package fixes of its vulnerabilities; load and read run in one write transaction |
| Constraints created on every request (and need admin on AuraDB) | Once per process; a refusal is a warning, not a failure |
| New Ollama client and `.env` read per call | `make_ollama_chat()`: one client per report |
| `--max-llm -1` and a wrong "Only the N" warning | Negative = 0; the warning counts the cards the AI really wrote |
| `recommended_upgrades` keyed by name only (Task 2) | Not used when the same name is in two ecosystems in one result |
| Useless `ORDER BY` | Removed |
| Exact URL comparison | http/https, host case and a trailing slash are ignored; the card shows the source URL as it is |

**Checks**
- Full suite: **332 passed, 1 skipped** on Python 3.11, 3.12 and 3.13 (21 new tests).
- New live test: a stale load followed by a fresh one gives the same contexts as the records on real Neo4j.
