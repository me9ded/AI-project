"""Task 3 - AI analysis and report generation (docs/task3-brief.md, proposal 2.2.2 and 2.2.4).

Use it like this (Task 4's pipeline):

    from src.parser import extract        # Task 1
    from src.retrieval import retrieve    # Task 2
    from src.analysis import analyze      # Task 3

    result = retrieve(extract(text=pasted_text))
    report = analyze(result)              # plain dict, ready for JSON

`report["cards"]` is sorted most severe first. Each card has the model's `explanation`, `impact`,
`mitigation` and `citations`, plus `severity`, `cvss_score`, `in_kev`, `fixed_versions` and
`recommended_upgrade` copied from the record by code. `generated_by` is "llm" or "template".
`report["warnings"]` explains anything the UI should show (Neo4j or Ollama down, stale data).
"""

from src.analysis.report import default_cache, generate_report
from src.analysis.schema import Finding, GuardrailEvent, Report, ReportCard, VulnContext
from src.retrieval.vulnerability_models import RetrievalResult

__all__ = ["analyze", "build_report", "Report", "ReportCard", "Finding", "GuardrailEvent", "VulnContext"]

_DEFAULT = object()


def build_report(result: RetrievalResult | dict, *, driver=None, use_graph: bool = True, chat=None,
                 max_llm: int | None = None, cache=_DEFAULT, graph_env: dict | None = None) -> Report:
    """Task 2's result -> Report. Never raises because Neo4j or Ollama is down.

    driver     reuse one neo4j Driver (open it once when the API starts); None = connect from .env
    use_graph  False skips Neo4j and builds the contexts from the records (tests, evaluation)
    chat       replace the Ollama call (tests); max_llm overrides REPORT_MAX_LLM
    cache      a SqliteCache for checked answers, None for no cache; default cache/reports.sqlite3
    """
    # Imported here, not at the top: src.graph uses src.analysis.schema, so a top-level import would be circular.
    from src.graph import GraphUnavailable, contexts_from_records, graph_contexts

    if isinstance(result, dict):
        result = RetrievalResult.model_validate(result)
    warnings = list(result.warnings)

    graph_used = False
    if not result.records:
        contexts = []
    elif use_graph:
        try:
            contexts, graph_warnings = graph_contexts(result, driver=driver, env=graph_env)
            warnings += graph_warnings
            graph_used = True
        except GraphUnavailable as error:
            contexts = contexts_from_records(result)
            warnings.append(f"Neo4j was not used ({error}); the report was built from the retrieval records directly.")
    else:
        contexts = contexts_from_records(result)

    return generate_report(
        contexts,
        chat=chat,
        max_llm=max_llm,
        cache=default_cache() if cache is _DEFAULT else cache,
        warnings=warnings,
        incomplete=result.incomplete,
        graph_used=graph_used,
    )


def analyze(result: RetrievalResult | dict, **options) -> dict:
    """Same as build_report(), as a plain dict for the API (Task 4)."""
    return build_report(result, **options).model_dump()
