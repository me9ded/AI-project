# Task 3 fixtures

Real Task 2 output for two demo inputs (proposal 4.3), made **offline** from Task 2's saved API
responses in `tests/fixtures/t2/` (saved 2026-11-20), so they match what `retrieve()` returns today.

| File | Task 1 extraction it answers |
|------|------------------------------|
| `retrieval_log4shell.json` | log4j-core 2.14.1 + log4j-api 2.14.1 (Maven): 8 records, recommended upgrade 2.25.4 |
| `retrieval_jinja2.json` | jinja2 2.10 (PyPI): 6 records, recommended upgrade 3.1.6 |

Only CVE-2021-44228 has an NVD score in the saved data; the others use OSV's severity label, as Task 2 does
when NVD has no score. To rebuild them after Task 2's fixtures are refreshed:

```
python scripts/make_t3_fixtures.py
```

Tasks 4 and 5 can use these files to test the report without Neo4j, Ollama or the network.
