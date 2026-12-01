# Task 5 – Evaluation, Testing & Documentation (brief)

**Project:** AI-Powered CVE Tracker, CST8327 Group 5 · **Repo:** `me9ded/AI-project`
**Owner:** Mohamed Amine Jmal (group leader, PM) · **Branch:** `mohamed` · **Folders:** `tests/eval_set/`, `docs/`
**Source of truth:** the group proposal, sections 4.1 (step 5), 4.2 (Table 13 and the metrics list), 5 (risks T5-R1, T5-R2).

## 1. What Task 5 does
Measures how well the full pipeline (Task 1 → 2 → 3, later through Task 4's API) finds the right vulnerabilities,
and compares it with Llama 3.1 8B answering **from memory, without retrieval**. The numbers go into the final
report and the demo (proposal Table 8, 7:30–9:00).

## 2. Files (proposal Table 13)
| File | Job |
|---|---|
| `tests/eval_set/inputs/` | 33 inputs (section 4) |
| `tests/eval_set/labels.json` | Hand labels: true packages + versions, real IDs written in the input, fake IDs |
| `tests/eval_set/build_expected.py` | Labels → `expected.json` through Task 2 (perfect extraction); `--diff` shows changes |
| `tests/eval_set/expected.json` | The correct vulnerabilities per input, checked by hand |
| `tests/eval_set/metrics.py` | Pure metric functions (section 5) |
| `tests/eval_set/pipeline.py` | Runs one input in-process or through `POST /analyze` |
| `tests/eval_set/run_eval.py` | Runs the set and writes the pipeline CSVs |
| `tests/eval_set/baseline.py` | The no-retrieval baseline, same metrics |
| `tests/eval_set/make_charts.py` | Bar charts for the report and slides |
| `tests/eval_set/make_screenshots.py` | Renders 3 text inputs as screenshots |
| `tests/eval_set/results/` | CSVs, charts and the raw runs (JSON) |
| `tests/eval_set/ci_summary.py` | Markdown summary table for the GitHub Actions run page |
| `.github/workflows/eval.yml`, `.github/actions/eval-setup/` | The evaluation on GitHub Actions (section 3) |
| `tests/unit/test_eval_metrics.py`, `test_eval_set.py` | Unit tests, no network or Ollama |

## 3. How the pipeline is called
- **In-process (now):** `extract()` → `retrieve()` → `build_report(use_graph=False, cache=None)`. The report cache is
  off so every answer really goes through the model and the guardrails. Neo4j is optional (`--graph`): the report
  is the same either way, because the graph only stores and returns Task 2's records.
- **API (when Task 4 is merged):** `run_eval.py --api http://localhost:8000` posts the text (form field `text`) or
  the screenshot (file `image`) to `POST /analyze`, as the UI does (proposal 2.3.1). It expects the Task 3 report at
  the top level or under `report`, and Task 1's output under `extraction`. **Confirm this contract with Meryem**;
  only `run_api()` has to change.
- The teammates' modules are imported inside functions, so the `mohamed` branch does not contain their code.
  To run the evaluation, use a branch or worktree that has Tasks 1–3 merged.
- **GitHub Actions:** `eval.yml` (manual run, or a pushed `eval-*` tag) merges the task branches that are not
  on `main` yet, warms Task 2's cache once, runs the inputs as 6 parallel parts (`--shard K/6`), then combines
  the saved runs (`--rescore`) into the same CSVs and charts. Each part saves after every input, so a timed-out
  part still counts the inputs it finished; the summary says how many inputs are missing.

## 4. Evaluation set (33 inputs)
| Type | n | Inputs |
|---|---|---|
| `pip-audit` | 8 | real `pip-audit` 2.10 tables and JSON (Nov 2026): jinja2, requests, pyyaml, urllib3, django, flask, a 3-package scan |
| `npm-audit` | 2 | real `npm audit` text and JSON (lodash 4.17.15, minimist 1.2.0) |
| `requirements` | 2 | pinned requirements files |
| `log` | 7 | Log4Shell (demo), log4j 2.16 / 2.17, Jackson stack trace and Maven log, Werkzeug header, npm install log |
| `note` | 4 | messy notes (Jackson, PyYAML), an npm note, a ticket with CVE/GHSA IDs only |
| `screenshot` | 4 | the demo pip-audit screenshot (Task 1) + 3 rendered by `make_screenshots.py` (light and dark) |
| `clean` | 3 | up-to-date pins, a clean pip-audit, an ordinary log: the expected answer is empty |
| `fake-id` | 3 | IDs with the right shape that do not exist (e.g. `CVE-2099-0001`), one invented package |

**Expected answers (risk T5-R1).** `build_expected.py` gives Task 2 the *hand-labelled* packages and IDs (a perfect
Task 1) and keeps every confirmed vulnerability. It refuses to write the file if a lookup was incomplete, a fake
ID exists, or a labelled real ID is returned by no database (no exceptions: such an ID is relabelled as fake). The result is spot-checked by hand against osv.dev and nvd.nist.gov (prompt log).
**Limitation:** retrieval is also how the pipeline finds vulnerabilities, so the evaluation measures extraction,
the report and the guardrails end to end, while retrieval correctness rests on the hand check and Task 2's own tests.
Packages written without a version (npm audit text shows ranges only) are labelled but not looked up.
**Package labels** list every installed package the input names with its version, *including clean ones* (e.g.
`markupsafe 3.0.4` in e03's pip-audit JSON, `gunicorn` in e24), because extraction accuracy scores what Task 1
reads, not what is vulnerable. Version ranges such as `Flask>=2.0` are not installed versions and are not labelled.

## 5. Metrics (proposal 4.2), overall and per input type
A reported vulnerability matches an expected one if any ID or alias is shared (`CVE-2020-28493` ↔ `PYSEC-2021-66`).
| Metric | Definition |
|---|---|
| Precision | correct reported vulnerabilities / reported (micro-average over inputs) |
| Recall | expected vulnerabilities reported / expected; the rest are **missed** |
| Hallucinated | reported vulnerabilities not in the expected answer (pipeline cards and baseline IDs alike) |
| Other IDs in text | IDs written inside the card text that are not expected. Check each by hand: NVD descriptions quote related CVEs ("similar to CVE-…"), which Task 3 allows; an ID the model made up would be a real hallucination |
| Non-existent IDs | baseline only, `--check-exists`: wrong IDs that NVD/OSV do not know at all |
| Extraction accuracy | Task 1 packages vs labels (ecosystem + normalised name + version), per `extraction_method` |
| Severity agreement | severity on correct answers vs the NVD-based rating in `expected.json`; each correct vulnerability is compared once, even if reported under several aliases |
| Guardrail interventions | entries in Task 3's `guardrail_log` (retries and template fallbacks) |

## 6. Baseline
`llama3.1:8b` via Ollama, temperature 0, JSON-schema answer `{vulnerabilities: [{id, severity}]}`, system prompt in
`baseline.py` (`t5-baseline-v1`). It gets the raw input text; a screenshot is given as its source text (perfect OCR,
which favours the baseline). No OSV, NVD, KEV, graph or guardrails.

## 7. Out of scope here
The final report and slides (written in Week 13 from `results/`), and meeting notes.
