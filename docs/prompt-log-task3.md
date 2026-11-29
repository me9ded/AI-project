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
