# Task 3 – AI Analysis, Report Generation & Graph RAG (brief)

**Project:** AI-Powered CVE Tracker, CST8327 Group 5 · **Repo:** `me9ded/AI-project`
**Owner:** Fouzi Haidar · **Branch:** `fouzi` · **Folders:** `src/graph/`, `src/analysis/`
**Source of truth:** the group proposal, sections 2.2.2, 2.2.4, 4.2 (Table 11) and 4.3 (step 3).

## What Task 3 does
Takes Task 2's `RetrievalResult`, loads it into Neo4j, reads back one small fact sheet ("context") per
vulnerability with a Cypher query, and asks the local LLM to explain each one in plain English. Every
answer is checked by code before it reaches the user. Task 4 calls `analyze()` from `POST /analyze`.

```
Task 1 extract()  ->  Task 2 retrieve()  ->  Task 3: load_result() -> fetch_contexts() -> generate_report()
                                                    (Neo4j)            (Cypher)            (Ollama + guardrails)
```

## Design rule
**The model may only explain facts it is given.** It never decides which vulnerabilities exist, and it never
writes a number that the card shows: severity, CVSS score, KEV flag and fixed versions are copied from the
record by code.

## Files (proposal Table 11)
| File | Job |
|---|---|
| `src/graph/schema.cypher` | Uniqueness constraints (`Vulnerability.id`, `Package.key`, `Version.key`, …) |
| `src/graph/loader.py` | `load_result(result, session)`: writes Task 2 records with `MERGE` (no duplicates) |
| `src/graph/queries.py` | `fetch_contexts(result, session)`: one Cypher query, one context per record, most severe first |
| `src/graph/__init__.py` | `connect()` from `.env`, `graph_contexts(result)` (load + query in one call) |
| `src/analysis/schema.py` | Pydantic models: `VulnContext`, `Finding` (what the model may answer), `ReportCard`, `Report` |
| `src/analysis/prompts.py` | System prompt and the CONTEXT block for one vulnerability |
| `src/analysis/guardrails.py` | The five checks of section 2.2.2 and the template card |
| `src/analysis/report.py` | One Ollama call per vulnerability (JSON schema output), retry once, then template |
| `src/analysis/__init__.py` | `analyze(result) -> dict` for Task 4 |
| `tests/fixtures/t3/` | Real Task 2 output for the demo inputs (also usable by Tasks 4 and 5) |
| `tests/unit/test_graph.py`, `test_guardrails.py`, `test_report.py` | Unit tests, no Neo4j or Ollama needed |

## Graph schema (proposal Table 4, with two clarifications)
| Node / relationship | Notes |
|---|---|
| `(:Package {key, name, ecosystem})` | `key` = `"Maven:org.apache.logging.log4j:log4j-core"` (one name can exist in two ecosystems) |
| `(:Version {key, number})` | `key` = package key + `"@"` + number. **Versions belong to one package**: log4j-core 2.17.1 and log4j-api 2.17.1 are different nodes, so a fix for one package is never shown for another. |
| `(:Vulnerability {id, summary, cvss_score, severity, in_kev})` | |
| `(:Weakness {cwe_id})`, `(:Advisory {id})`, `(:Source {url})` | |
| `(Package)-[:HAS_VERSION]->(Version)` | installed version and fixed versions |
| `(Version)-[:AFFECTED_BY {confirmed}]->(Vulnerability)` | `confirmed: false` when Task 2 had no version (`affected = None`); the version node is then `"unknown"` |
| `(Vulnerability)-[:FIXED_IN]->(Version)` | |
| `(Vulnerability)-[:HAS_WEAKNESS]->(Weakness)`, `(Advisory)-[:ALIAS_OF]->(Vulnerability)`, `(Vulnerability)-[:DESCRIBED_BY]->(Source)` | |

A CVE that came only from the input (no package) is stored without a `Version`; the query still finds it by ID.

## Context (what the model sees for one vulnerability)
`vuln_id`, `aliases`, `package`, `ecosystem`, `installed_version`, `summary`, `cvss_score`, `severity`,
`cwes`, `fixed_versions`, `fixes_above_installed`, `recommended_upgrade`, `in_kev`, `sources`.
- `fixes_above_installed` is computed by code with Task 2's `parse_version()`, so the model does not have to
  know that 2.3.1 is not an upgrade from 2.14.1.
- `recommended_upgrade` is Task 2's `recommended_upgrades[package]` (the lowest version fixing **all** of the
  package's vulnerabilities). It is not stored in the graph because it belongs to the whole result.

## Guardrails (checks after generation, proposal 2.2.2)
1. `cve_id` must equal the context's `vuln_id`.
2. Every CVE / GHSA / PYSEC ID in the text must be the context's ID, one of its aliases, or written in its summary.
   (Same ID patterns as Task 1's `find_ids()`, proposal Table 1.)
3. Citations not in the context's sources are removed; if none are left, the context's sources are used.
   A URL written in the text that is not a source fails the check.
4. Every version number in the mitigation must be a real upgrade: a fixed version above the installed one, or the
   recommended upgrade (not the installed version, not an older branch's fix; changed after Amine's review).
   (The recommended upgrade is allowed on purpose: for Log4Shell the right advice is the package-wide upgrade,
   which is not in that CVE's own fixed list.) Every version in the explanation and impact must be written in the
   summary, so the model cannot guess which release had the bug or the fix. "CVSS 3.1", "TLS 1.2", "HTTP/1.1",
   "Java 1.8" and plain two-part numbers (scores) in the explanation are not treated as package versions.
5. A failed check is retried once with the problems appended. A second failure gives the **template card**,
   built only from record fields. Every failure is written to `guardrail_log` (Task 5 counts them).

## Settings (`.env`)
| Variable | Default | |
|---|---|---|
| `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD` | none | Neo4j Desktop or the shared AuraDB. Not set → the report is built from the records directly, with a warning. |
| `OLLAMA_MODEL`, `OLLAMA_HOST`, `OLLAMA_TIMEOUT` | `llama3.1:8b`, local, 120 | Same variables as Task 1 |
| `REPORT_MAX_LLM` | 10 | Only the N most severe vulnerabilities get an LLM explanation; the rest get template cards (risk T3-R3: Jackson has ~60 CVEs). |

## Out of scope
The UI, FastAPI and the evaluation script (Tasks 4 and 5). No new vulnerability data is fetched here.
