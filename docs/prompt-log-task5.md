# Task 5 – Prompt log (Mohamed Amine Jmal)

Evidence for the final report: what was asked of Claude Code, what it produced, and how it was checked.
Spec: `docs/task5-brief.md`.

---

## Step 1 – Plan, metrics (2026-11-30)

**Prompt**
> do my part we are supposed to use claude code to get it done

(Task 5 in the proposal: the 30–50 input evaluation set, the evaluation script, the no-retrieval baseline, results
for the report and slides. Decisions given to Claude: evaluation code now, report and slides later; push the
`mohamed` branch but do not open a pull request; pull `llama3.1:8b` to match the proposal.)

**Files**
- `tests/eval_set/metrics.py`: precision, recall, missed, hallucinated, extraction and severity scores.
- `tests/unit/test_eval_metrics.py`: written first and committed failing (red), then the code (green).

**What had to be fixed or decided**
- A reported ID matches an expected vulnerability through **any alias** (`CVE-2020-28493` ↔ `PYSEC-2021-66`),
  otherwise the pipeline (which reports OSV IDs) and the baseline (which reports CVEs) would not be comparable.
- A baseline that lists both a CVE and its GHSA alias is counted once, not as one correct and one wrong answer
  (a failing test caught the first version counting it twice).
- Precision and recall are **micro-averages** over all inputs; an input that expects nothing and gets nothing has
  no ratio, so it is not averaged as 0 or 1.

## Step 2 – Evaluation set (2026-11-30)

**Files**
- `tests/eval_set/inputs/` (33 files), `labels.json`, `make_screenshots.py`, `dataset.py`.

**How the inputs were made**
- Real scanner output, not typed by hand: `pip-audit 2.10` in a throwaway Python 3.12 venv
  (`pip-audit --no-deps --disable-pip -r req.txt`) for requests 2.19.0, PyYAML 5.3, urllib3 1.24.1, Django 2.2,
  Flask 0.12 and a 3-package file; `npm audit` (text and `--json`) for minimist 1.2.0 + lodash 4.17.15.
  axios 0.21.0 was dropped: it has 25+ advisories and would dominate the set.
- The Task 1 fixtures (including the demo screenshot) are reused; 3 more screenshots are rendered from text inputs.
- Clean inputs were checked with pip-audit ("No known vulnerabilities found").
- A unit test checks that every labelled ID is really written in its input.

## Step 3 – Expected answers (2026-11-30)

**Files**
- `tests/eval_set/build_expected.py`, `expected.json` (387 vulnerabilities for 33 inputs).

**Checks**
- The advisory IDs printed by **pip-audit** (an independent tool) match `expected.json` exactly on all 8 pip-audit
  inputs: none missing, same count.
- Log4Shell by hand: CVE-2021-44228 and CVE-2021-45046 CRITICAL and in KEV; CVE-2021-45105 and CVE-2021-44832
  MEDIUM; log4j 2.17.0 keeps CVE-2021-44832 but not CVE-2021-45105 (fixed in 2.17.0).
- All fake IDs are unknown to NVD/OSV (the script refuses to write the file otherwise); the clean inputs expect nothing.
- Without an NVD key the first build took about 22 minutes (NVD allows 5 requests per 30 s).

## Step 4 – Pipeline run (2026-11-30)

Tasks 1–3 merged in a local worktree (not pushed), Llama 3.1 8B on an Apple-silicon laptop, `REPORT_MAX_LLM=10`,
no Neo4j, report cache off. About 2 hours for 33 inputs (≈30 s per LLM card).

| | Result |
|---|---|
| Precision | 1.000 |
| Recall | 0.966 (374 of 387; 13 missed) |
| Hallucinated vulnerabilities | 0 (fake-ID inputs: 0 reported) |
| Severity agreement with NVD | 1.000 |
| Extraction | 27 of 33 inputs exact; by method: llm 2/2, ocr+regex 4/4, parser 1/2, regex 20/25 (rescored after e03's label gained the clean markupsafe 3.0.4, which the parser drops) |
| Guardrail interventions | 1 (e29); 104 LLM cards, 270 template cards |

**What had to be fixed or decided**
- Screenshots first read as empty: the python.org Python on macOS has no CA certificates, so EasyOCR could not
  download its models. Setting `SSL_CERT_FILE` to certifi's bundle fixed it (README note added). Not a Task 1 bug.
- The 13 misses are two Task 1 gaps: `commons-text-1.9.jar` (Text4Shell) is outside the required Maven mapping, and
  `Server: Werkzeug/0.14.1` is not extracted. Also found: in `npm audit` text the regex takes the *fix* version
  ("Will install lodash@4.18.1") as the installed one. Reported to Task 1.
- The first "text hallucination" count was 6, but every one was a cross-reference that NVD's own description
  quotes ("NOTE: this is similar to CVE-2020-26116") on a template card. The column was renamed
  `other_ids_in_text`; none of the 104 LLM-written cards mentions a stray ID.
- The baseline run was stopped by the laptop running out of memory (29 of 33 done) and lost its detail file, so the
  scripts now save after every input. The baseline is run on GitHub Actions instead (step 5).

## Step 5 – GitHub Actions (2026-11-30)

**Prompt**
> for the future make this pipeline run on the cloud or on github

**Files**
- `.github/workflows/eval.yml`, `.github/actions/eval-setup/action.yml`, `tests/eval_set/ci_summary.py`.
- `run_eval.py` / `baseline.py`: `--shard K/N`, `--rescore DIR...`; 5 new tests (shards cover every input once;
  rescoring the parts gives the same CSVs as one run).

**Decisions**
- GitHub's runners have no GPU (about a minute per card), so the inputs run as 6 parallel parts and a final job
  combines them. Torch is installed CPU-only (the default Linux wheel bundles CUDA).
- Until Tasks 1 and 3 are on `main`, the workflow merges `nibir` and `fouzi` first, keeping both sides of
  `README.md`, `requirements.txt` and `.env.example` (each task appends its own section).
