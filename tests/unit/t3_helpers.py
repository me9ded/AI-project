"""Shared helpers for the Task 3 unit tests (no Neo4j, no Ollama, no network)."""

import json
from pathlib import Path

from src.retrieval.vulnerability_models import RetrievalResult

T3_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "t3"


def load_retrieval(name: str) -> RetrievalResult:
    """Task 2's saved output for a demo input: "log4shell" or "jinja2"."""
    data = json.loads((T3_DIR / f"retrieval_{name}.json").read_text(encoding="utf-8"))
    return RetrievalResult.model_validate(data)
