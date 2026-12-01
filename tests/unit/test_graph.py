"""Task 3 graph: loader parameters, the retrieval query's rows -> contexts, and connection handling.

No Neo4j is needed. FakeGraph stores what LOAD_QUERY would write and answers CONTEXT_QUERY the way
Neo4j would, so the round trip (load -> query -> contexts) is tested end to end in Python. The real
Cypher runs in tests/integration/test_graph_live.py against Neo4j Desktop or AuraDB.
"""

import pytest

from src.graph import GraphUnavailable, connect, graph_contexts
import src.graph as graph_module
from src.graph.loader import (
    CLEAR_QUERY, LOAD_QUERY, UNKNOWN_VERSION, ensure_schema, load_result, package_key, record_params,
    schema_statements, version_key,
)
from src.graph.queries import CONTEXT_QUERY, contexts_from_records, fetch_contexts, sort_most_severe_first
from src.analysis.schema import VulnContext
from src.retrieval.vulnerability_models import RetrievalResult, VulnerabilityRecord
from tests.unit.t3_helpers import load_retrieval

LOG4J_CORE = "org.apache.logging.log4j:log4j-core"


class _Result:
    def __init__(self, rows):
        self._rows = rows

    def data(self):
        return list(self._rows)


class FakeGraph:
    """A tiny in-memory stand-in for a Neo4j session that understands our two queries."""

    def __init__(self):
        self.vulns, self.cwes, self.sources, self.aliases = {}, {}, {}, {}
        self.packages, self.versions = {}, {}
        self.has_version, self.affected, self.fixed_in = set(), {}, set()
        self.statements = []

    def execute_write(self, work):
        """Like neo4j's Session.execute_write: the work gets a transaction (here, the graph itself)."""
        self.transactions = getattr(self, "transactions", 0) + 1
        return work(self)

    def run(self, query, parameters=None):
        self.statements.append(query)
        if query == CLEAR_QUERY:
            for vid in parameters["ids"]:
                if vid in self.vulns:
                    self.cwes[vid], self.sources[vid] = set(), set()
                    self.aliases.pop(vid, None)
            for pkg in parameters["packages"]:
                self.fixed_in = {(v, k) for (v, k) in self.fixed_in
                                 if not (v == pkg["id"] and (pkg["package_key"], k) in self.has_version)}
            return _Result([])
        if query == LOAD_QUERY:
            for r in parameters["records"]:
                self._load(r)
            return _Result([])
        if query == CONTEXT_QUERY:
            return _Result([row for item in parameters["items"] if (row := self._row(item))])
        return _Result([])   # schema statements

    def _load(self, r):
        self.vulns[r["id"]] = {k: r[k] for k in ("summary", "cvss_score", "severity", "in_kev")}
        self.cwes.setdefault(r["id"], set()).update(r["cwes"])
        self.sources.setdefault(r["id"], set()).update(r["sources"])
        for alias in r["aliases"]:
            self.aliases.setdefault(r["id"], set()).add(alias)
        if r["package_key"] is None:
            return
        self.packages[r["package_key"]] = (r["package_name"], r["ecosystem"])
        self.versions[r["version_key"]] = r["version_number"]
        self.has_version.add((r["package_key"], r["version_key"]))
        self.affected[(r["version_key"], r["id"])] = r["confirmed"]
        for fix in r["fixed"]:
            self.versions[fix["key"]] = fix["number"]
            self.has_version.add((r["package_key"], fix["key"]))
            self.fixed_in.add((r["id"], fix["key"]))

    def _row(self, item):
        vid = item["id"]
        if vid not in self.vulns:
            return None
        pkey, vkey = item["package_key"], item["version_key"]
        path = (pkey, vkey) in self.has_version and (vkey, vid) in self.affected
        props = self.vulns[vid]
        return {
            "idx": item["idx"], "id": vid,
            "package": self.packages[pkey][0] if path else None,
            "ecosystem": self.packages[pkey][1] if path else None,
            "version": self.versions[vkey] if path else None,
            "confirmed": self.affected[(vkey, vid)] if path else None,
            "summary": props["summary"], "cvss": props["cvss_score"],
            "severity": props["severity"], "in_kev": props["in_kev"],
            "cwes": list(self.cwes[vid]),
            "fixed_in": [self.versions[k] for (v, k) in self.fixed_in if v == vid and (pkey, k) in self.has_version]
            if path else [],
            "sources": list(self.sources[vid]),
            "aliases": list(self.aliases.get(vid, ())),
        }


def record(**overrides) -> VulnerabilityRecord:
    base = dict(id="CVE-2021-44228", aliases=["GHSA-jfh8-c2jp-5v3q"], package_name=LOG4J_CORE, ecosystem="Maven",
                installed_version="2.14.1", affected=True, summary="JNDI lookup RCE", cvss_score=10.0,
                severity="CRITICAL", cwes=["CWE-502"], fixed_versions=["2.15.0", "2.3.1", "2.12.2"], in_kev=True,
                sources=["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"])
    return VulnerabilityRecord(**{**base, **overrides})


def result_of(*records, upgrades=None) -> RetrievalResult:
    return RetrievalResult(records=list(records), recommended_upgrades=upgrades or {}, incomplete=False, warnings=[])


# --- schema and loader ---------------------------------------------------------

def test_schema_has_the_proposal_constraints():
    statements = schema_statements()
    assert len(statements) == 6
    assert all(s.startswith("CREATE CONSTRAINT") and "IF NOT EXISTS" in s for s in statements)
    joined = " ".join(statements)
    assert "(v:Vulnerability) REQUIRE v.id IS UNIQUE" in joined
    assert "(p:Package) REQUIRE p.key IS UNIQUE" in joined


def test_ensure_schema_runs_every_statement():
    graph = FakeGraph()
    ensure_schema(graph)
    assert graph.statements == schema_statements()


def test_keys_keep_ecosystems_and_packages_apart():
    assert package_key("Maven", LOG4J_CORE) == f"Maven:{LOG4J_CORE}"
    assert package_key(None, "x") is None and package_key("PyPI", None) is None
    assert version_key("Maven:a", "2.17.1") != version_key("Maven:b", "2.17.1")


def test_record_params_for_a_confirmed_package_version():
    params = record_params(record())
    assert params["package_key"] == f"Maven:{LOG4J_CORE}"
    assert params["version_key"] == f"Maven:{LOG4J_CORE}@2.14.1"
    assert params["confirmed"] is True
    assert {"key": f"Maven:{LOG4J_CORE}@2.15.0", "number": "2.15.0"} in params["fixed"]


def test_record_without_version_uses_the_unknown_version_and_is_not_confirmed():
    params = record_params(record(installed_version=None, affected=None))
    assert params["version_number"] == UNKNOWN_VERSION
    assert params["confirmed"] is False


def test_record_without_package_has_no_package_or_version():
    params = record_params(record(package_name=None, ecosystem=None, installed_version=None, affected=None))
    assert params["package_key"] is None and params["version_key"] is None and params["fixed"] == []


@pytest.fixture(autouse=True)
def fresh_schema_memory():
    graph_module._schema_ready.clear()
    yield
    graph_module._schema_ready.clear()


def test_load_sends_two_queries_for_all_records():
    graph = FakeGraph()
    assert load_result(load_retrieval("log4shell"), graph) == 8
    assert graph.statements == [CLEAR_QUERY, LOAD_QUERY]


def test_a_new_load_replaces_old_facts_instead_of_piling_up():
    """Review by Amine (PR #4): sources, CWEs, aliases and fixes from an older run must not stay."""
    graph = FakeGraph()
    load_result(result_of(record(sources=["https://old.example/a"], cwes=["CWE-1"], aliases=["GHSA-2222-3333-4444"],
                                 fixed_versions=["9.0.0"])), graph)
    fresh = result_of(record())
    load_result(fresh, graph)
    context = fetch_contexts(fresh, graph)[0][0]
    assert context.sources == ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]
    assert context.cwes == ["CWE-502"] and context.aliases == ["GHSA-jfh8-c2jp-5v3q"]
    assert "9.0.0" not in context.fixed_versions
    assert context == contexts_from_records(fresh)[0]


def test_reloading_one_package_keeps_the_other_packages_fixes():
    graph = FakeGraph()
    api = record(package_name="org.apache.logging.log4j:log4j-api", fixed_versions=["9.9.9"])
    load_result(result_of(record(), api), graph)
    load_result(result_of(record()), graph)             # a later request about log4j-core only
    contexts, _ = fetch_contexts(result_of(api), graph)
    assert contexts[0].fixed_versions == ["9.9.9"]


def test_same_package_name_in_two_ecosystems_gets_no_package_wide_upgrade():
    """Review by Amine (PR #4): Task 2 keys recommended_upgrades by name only."""
    pypi = record(package_name="shared-name", ecosystem="PyPI", fixed_versions=["1.0.1"], installed_version="1.0.0")
    npm = record(package_name="shared-name", ecosystem="npm", fixed_versions=["2.0.1"], installed_version="2.0.0")
    contexts = contexts_from_records(result_of(pypi, npm, upgrades={"shared-name": "2.0.1"}))
    assert all(c.recommended_upgrade is None for c in contexts)


def test_load_skips_the_query_for_an_empty_result():
    graph = FakeGraph()
    assert load_result(result_of(), graph) == 0
    assert graph.statements == []


def test_loading_twice_changes_nothing():
    graph = FakeGraph()
    result = load_retrieval("log4shell")
    load_result(result, graph)
    first = fetch_contexts(result, graph)
    load_result(result, graph)
    assert fetch_contexts(result, graph) == first


def test_load_query_uses_merge_not_create():
    assert "CREATE" not in LOAD_QUERY and LOAD_QUERY.count("MERGE") >= 10


def test_query_has_no_order_by_because_python_sorts():
    assert "ORDER BY" not in CONTEXT_QUERY


# --- retrieval query -------------------------------------------------------------

@pytest.mark.parametrize("name", ["log4shell", "jinja2"])
def test_graph_round_trip_gives_the_same_contexts_as_the_records(name):
    result = load_retrieval(name)
    graph = FakeGraph()
    load_result(result, graph)
    contexts, warnings = fetch_contexts(result, graph)
    assert warnings == []
    assert contexts == contexts_from_records(result)


def test_log4shell_context_has_the_demo_facts():
    result = load_retrieval("log4shell")
    graph = FakeGraph()
    load_result(result, graph)
    first = fetch_contexts(result, graph)[0][0]
    assert first.vuln_id == "CVE-2021-44228"
    assert (first.severity, first.cvss_score, first.in_kev) == ("CRITICAL", 10.0, True)
    assert first.aliases == ["GHSA-jfh8-c2jp-5v3q"]
    assert first.fixed_versions == ["2.3.1", "2.12.2", "2.15.0"]      # sorted as versions, not text
    assert first.fixes_above_installed == ["2.15.0"]                  # 2.3.1 is not an upgrade from 2.14.1
    assert first.recommended_upgrade == "2.25.4"
    assert first.sources[0].startswith("https://nvd.nist.gov/")
    assert first.version_confirmed is True


def test_most_severe_first_puts_unscored_critical_before_medium():
    contexts = contexts_from_records(load_retrieval("log4shell"))
    assert [c.vuln_id for c in contexts[:3]] == ["CVE-2021-44228", "CVE-2021-45046", "CVE-2021-45105"]


def test_severity_comes_from_the_score_when_there_is_one():
    contexts = contexts_from_records(result_of(record(cvss_score=7.5, severity="CRITICAL")))
    assert contexts[0].severity == "HIGH"


def test_fixed_versions_of_another_package_are_not_used():
    core = record()
    api = record(package_name="org.apache.logging.log4j:log4j-api", fixed_versions=["9.9.9"])
    result = result_of(core, api)
    graph = FakeGraph()
    load_result(result, graph)
    contexts, _ = fetch_contexts(result, graph)
    by_package = {c.package: c for c in contexts}
    assert "9.9.9" not in by_package[LOG4J_CORE].fixed_versions
    assert by_package["org.apache.logging.log4j:log4j-api"].fixed_versions == ["9.9.9"]


def test_cve_without_a_package_is_still_found():
    result = result_of(record(package_name=None, ecosystem=None, installed_version=None, affected=None,
                              fixed_versions=[]))
    graph = FakeGraph()
    load_result(result, graph)
    context = fetch_contexts(result, graph)[0][0]
    assert context.package is None and context.version_confirmed is None
    assert context.fixes_above_installed == [] and context.recommended_upgrade is None


def test_unknown_installed_version_keeps_every_fix_as_an_option():
    context = contexts_from_records(result_of(record(installed_version=None, affected=None)))[0]
    assert context.fixes_above_installed == context.fixed_versions
    assert context.version_confirmed is False


def test_record_missing_from_the_graph_is_kept_with_a_warning():
    result = load_retrieval("jinja2")
    contexts, warnings = fetch_contexts(result, FakeGraph())   # nothing loaded
    assert len(contexts) == 6
    assert len(warnings) == 6 and "not found in the graph" in warnings[0]


def test_empty_result_makes_no_query():
    graph = FakeGraph()
    assert fetch_contexts(result_of(), graph) == ([], [])
    assert graph.statements == []


def test_query_reads_fixed_versions_only_through_the_same_package():
    assert "(c)-[:FIXED_IN]->(f:Version)<-[:HAS_VERSION]-(p)" in CONTEXT_QUERY


def test_sort_is_stable_for_equal_cards():
    a = VulnContext(vuln_id="CVE-2", severity="MEDIUM")
    b = VulnContext(vuln_id="CVE-1", severity="MEDIUM")
    assert [c.vuln_id for c in sort_most_severe_first([a, b])] == ["CVE-1", "CVE-2"]


# --- connection ----------------------------------------------------------------

def test_connect_without_uri_is_unavailable():
    with pytest.raises(GraphUnavailable, match="NEO4J_URI"):
        connect({})


def test_connect_to_a_closed_port_is_unavailable():
    with pytest.raises(GraphUnavailable, match="cannot reach Neo4j"):
        connect({"NEO4J_URI": "bolt://127.0.0.1:1", "NEO4J_PASSWORD": "x"})


class FakeDriver:
    def __init__(self, session):
        self._session = session
        self.databases = []

    def session(self, database=None):
        self.databases.append(database)
        driver = self

        class _Ctx:
            def __enter__(self):
                return driver._session

            def __exit__(self, *exc):
                return False

        return _Ctx()


def test_graph_contexts_creates_schema_loads_and_queries():
    graph = FakeGraph()
    contexts, warnings = graph_contexts(load_retrieval("log4shell"), driver=FakeDriver(graph), env={})
    assert len(contexts) == 8 and warnings == []
    assert graph.statements[:6] == schema_statements()
    assert graph.statements[6:] == [CLEAR_QUERY, LOAD_QUERY, CONTEXT_QUERY]
    assert graph.transactions == 1                       # load and read in one write transaction


def test_schema_is_created_once_not_on_every_request():
    graph = FakeGraph()
    driver = FakeDriver(graph)
    graph_contexts(load_retrieval("jinja2"), driver=driver, env={"NEO4J_URI": "bolt://x"})
    graph.statements.clear()
    graph_contexts(load_retrieval("jinja2"), driver=driver, env={"NEO4J_URI": "bolt://x"})
    assert graph.statements == [CLEAR_QUERY, LOAD_QUERY, CONTEXT_QUERY]


def test_no_admin_rights_for_constraints_is_a_warning_not_a_failure():
    class NoAdmin(FakeGraph):
        def run(self, query, parameters=None):
            if query.startswith("CREATE CONSTRAINT"):
                raise PermissionError("not allowed")
            return super().run(query, parameters)

    contexts, warnings = graph_contexts(load_retrieval("jinja2"), driver=FakeDriver(NoAdmin()), env={})
    assert len(contexts) == 6 and "constraint" in warnings[0]


def test_graph_contexts_uses_the_configured_database():
    driver = FakeDriver(FakeGraph())
    graph_contexts(load_retrieval("jinja2"), driver=driver, env={"NEO4J_DATABASE": "cves"})
    assert driver.databases == ["cves"]


def test_a_failing_query_becomes_graph_unavailable():
    class Broken(FakeGraph):
        def run(self, query, parameters=None):
            if query.startswith("CREATE CONSTRAINT"):
                return _Result([])
            raise RuntimeError("boom")

    with pytest.raises(GraphUnavailable, match="boom"):
        graph_contexts(load_retrieval("jinja2"), driver=FakeDriver(Broken()), env={})
