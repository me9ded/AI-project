"""Task 3 - Neo4j Graph RAG (docs/task3-brief.md, proposal 2.2.4).

    from src.graph import graph_contexts
    contexts, warnings = graph_contexts(result)   # load Task 2's result, then read it back

Connection settings come from `.env` (real environment variables win), like Task 2:
    NEO4J_URI        e.g. bolt://localhost:7687 (Desktop) or neo4j+s://xxxx.databases.neo4j.io (AuraDB)
    NEO4J_USER       default "neo4j"
    NEO4J_PASSWORD
    NEO4J_DATABASE   optional (AuraDB Free and Desktop use the default database)
"""

import os
from pathlib import Path

from src.analysis.schema import VulnContext
from src.graph.loader import ensure_schema, load_result
from src.graph.queries import fetch_contexts as _fetch
from src.graph.queries import contexts_from_records, fetch_contexts
from src.retrieval.vulnerability_models import RetrievalResult

__all__ = ["GraphUnavailable", "connect", "graph_contexts", "contexts_from_records"]

PROJECT_ROOT = Path(__file__).resolve().parents[2]

_schema_ready: set[tuple[str, str]] = set()   # (uri, database) where the constraints were already created


class GraphUnavailable(RuntimeError):
    """Neo4j is not configured, not installed or not reachable."""


def settings() -> dict:
    from dotenv import dotenv_values

    return {**dotenv_values(PROJECT_ROOT / ".env"), **os.environ}


def connect(env: dict | None = None):
    """A connected neo4j Driver. Raises GraphUnavailable with a readable reason."""
    env = settings() if env is None else env
    uri = (env.get("NEO4J_URI") or "").strip()
    if not uri:
        raise GraphUnavailable("NEO4J_URI is not set")
    try:
        from neo4j import GraphDatabase
    except ImportError as error:
        raise GraphUnavailable("the 'neo4j' package is not installed") from error
    driver = GraphDatabase.driver(uri, auth=(env.get("NEO4J_USER") or "neo4j", env.get("NEO4J_PASSWORD") or ""),
                                  connection_timeout=10)
    try:
        driver.verify_connectivity()
    except Exception as error:   # wrong password, server down, DNS... all mean "no graph"
        driver.close()
        raise GraphUnavailable(f"cannot reach Neo4j at {uri} ({type(error).__name__})") from error
    return driver


def graph_contexts(result: RetrievalResult, driver=None, env: dict | None = None) -> tuple[list[VulnContext], list[str]]:
    """Load `result` into Neo4j and read one context per record back. Raises GraphUnavailable.

    Pass `driver` to reuse one connection (the API should open it once at start-up).
    """
    env = settings() if env is None else env
    own_driver = driver is None
    driver = connect(env) if own_driver else driver
    database = env.get("NEO4J_DATABASE") or None
    try:
        with driver.session(database=database) as session:
            warnings = []
            key = (env.get("NEO4J_URI") or str(id(driver)), database or "")
            if key not in _schema_ready:            # once per process, not on every request
                warnings += ensure_schema(session)
                _schema_ready.add(key)

            def load_and_read(tx):
                load_result(result, tx)
                return _fetch(result, tx)

            # One write transaction: the read sees exactly what this request wrote, and another
            # request writing the same vulnerabilities waits until this one is finished.
            contexts, read_warnings = session.execute_write(load_and_read)
            return contexts, warnings + read_warnings
    except GraphUnavailable:
        raise
    except Exception as error:
        raise GraphUnavailable(f"Neo4j query failed ({type(error).__name__}: {error})") from error
    finally:
        if own_driver:
            driver.close()
