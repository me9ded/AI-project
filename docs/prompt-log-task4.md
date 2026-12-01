# Task 4 – Prompt log (Meryem Naddam)

Evidence for the final report: what was asked of Claude, what it produced, and how it was checked.
Spec: proposal sections 2.2.5, 2.3.1, 2.3.2, Table 12 and section 4.

---

## Step 1 – Understand the task and review Task 5 (2026-11-30)

**Prompts**
> can u access my github and tell me what is this about and what task am i assigned to
> i don't know what is my task

Claude read PR #2 (Task 1) and PR #3 (Task 5) and the group proposal, and confirmed the Task 4 scope from
Table 12 and section 6.2: FastAPI layer, Streamlit UI, final merges, demo lead.

Review of PR #3 (drafted for a review comment): results CSVs recomputed from `pipeline_runs.json` (identical);
found that packages labelled without a version (npm audit, e16/e17) can never match in the extraction score;
baseline results not committed yet; `tests.yml` will install the CUDA PyTorch wheel once Task 1 is merged.

## Step 2 – Build Task 4 (2026-11-30)

**Prompt**
> help me make it

**Files**
- `src/api/pipeline.py`: `run_pipeline()` = extract → retrieve → analyze; "nothing found" path (proposal 2.3.1);
  `InputError` (400) and `PipelineError` naming the failing stage (500).
- `src/api/main.py`: FastAPI, `POST /analyze`, `GET /health`; loads the OCR model and opens one Neo4j
  connection at start-up (advice from Tasks 1 and 3).
- `src/api/health.py`: Ollama + model pulled, Neo4j, OSV.dev, NVD, cache file; run in parallel, 4 s timeouts.
- `src/frontend/app.py`, `components.py`: Streamlit page (paste, upload, saved demo inputs), result cards,
  badges, upgrade table, OCR text and confidence, guardrail log.
- `tests/unit/test_api.py`: 34 tests.

**Decisions**
- The response puts Task 3's report under `report` and Task 1's output under `extraction`, which is exactly
  what Task 5's `run_api()` reads, so the evaluation can call the real API (proposal 2.2.5).
- All logic is in plain functions (`run_pipeline`, `analyze_request`, `health`, the card helpers); `main.py` and
  `app.py` only connect them to FastAPI and Streamlit, so most tests need neither library.
- One analysis at a time (a lock): Ollama and EasyOCR on one laptop are not faster in parallel.
- If Neo4j is not reachable at start-up, reports are built without the graph (`use_graph=False`) instead of
  waiting 10 s for a timeout on every request; `/health` says so.
- Card text comes from the model, so it is shown as escaped Markdown, never HTML. `$` is escaped too:
  Streamlit would render the Log4Shell string `${jndi:...}` as maths.

**Checks**
- With `nibir` and `fouzi` merged locally: the real Task 1 parser and Task 3 report on the Log4Shell log and the
  pip-audit text (Task 2's saved answers in `tests/fixtures/t3/`): CVE-2021-44228 first, CRITICAL, actively
  exploited, upgrade log4j-core to 2.25.4; jinja2 2.10 → 6 vulnerabilities, upgrade to 3.1.6.
- The rendering code was run on those real reports with a stand-in for Streamlit (no errors).
- Not checked by Claude (no FastAPI/Streamlit in its sandbox): the four endpoint tests and the live page.
  Run `python -m pytest tests/unit/test_api.py` and the steps in the README on a laptop.
