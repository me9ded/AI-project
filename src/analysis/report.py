"""Report generation: one Ollama call per vulnerability (proposal 2.2.2, docs/task3-brief.md).

    generate_report(contexts, ...) -> Report

For each context, most severe first:
1. ask the model with the CONTEXT block (JSON-schema output, temperature 0.2);
2. validate the answer with Pydantic and the guardrails;
3. on a problem, retry once with the problems appended; on a second problem, use the template card.
Every rejected answer is logged in Report.guardrail_log.

If Ollama is not running, every card uses the template text and one warning says why; the report
never crashes. Only the REPORT_MAX_LLM most severe vulnerabilities are sent to the model (risk T3-R3:
an input with 60 CVEs would take many minutes on a CPU). Checked answers are cached by the exact
context, prompt version and model, so a second run of the demo is instant.
"""

import hashlib
import json
import logging
import os
from collections.abc import Callable
from pathlib import Path

from pydantic import ValidationError

from src.analysis.guardrails import build_card, check_finding, template_finding
from src.analysis.prompts import PROMPT_VERSION, first_messages, retry_message
from src.analysis.schema import Finding, GuardrailEvent, Report, ReportCard, VulnContext

log = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL = "llama3.1:8b"
DEFAULT_MAX_LLM = 10
DEFAULT_CACHE_PATH = "cache/reports.sqlite3"
CACHE_TTL_SECONDS = 30 * 24 * 60 * 60   # the key is the exact context, so old entries are never wrong
TEMPERATURE = 0.2

ChatFn = Callable[[list[dict], dict], str]   # (messages, json_schema) -> the model's reply text


class LlmUnavailable(RuntimeError):
    """Ollama is not installed, not running, or the model is missing.

    `events` holds guardrail rejections that happened before the failure (e.g. attempt 1 was rejected and
    the retry could not reach the model), so they still reach the guardrail log.
    """

    def __init__(self, message: str, events: list | None = None):
        super().__init__(message)
        self.events = list(events or [])


# ---------------------------------------------------------------------------
# Settings and Ollama
# ---------------------------------------------------------------------------

def settings() -> dict:
    """`.env` values, with real environment variables winning (same rule as Tasks 1 and 2)."""
    from dotenv import dotenv_values

    return {**dotenv_values(PROJECT_ROOT / ".env"), **os.environ}


def model_name(env: dict | None = None) -> str:
    env = settings() if env is None else env
    return env.get("OLLAMA_MODEL") or DEFAULT_MODEL


def max_llm_cards(env: dict | None = None) -> int:
    env = settings() if env is None else env
    try:
        return max(0, int(env.get("REPORT_MAX_LLM") or DEFAULT_MAX_LLM))
    except ValueError:
        return DEFAULT_MAX_LLM


def make_ollama_chat(env: dict | None = None) -> ChatFn:
    """A chat function with ONE Ollama client and the settings read once (call it once per report)."""
    try:
        import ollama
    except ImportError as error:
        def unavailable(messages, schema):
            raise LlmUnavailable("the 'ollama' package is not installed") from error
        return unavailable
    env = settings() if env is None else env
    client = ollama.Client(host=env.get("OLLAMA_HOST") or None, timeout=float(env.get("OLLAMA_TIMEOUT") or 120))
    model = model_name(env)

    def chat(messages: list[dict], schema: dict) -> str:
        try:
            response = client.chat(model=model, messages=messages, format=schema, options={"temperature": TEMPERATURE})
        except Exception as error:   # connection refused, timeout, model not pulled...
            raise LlmUnavailable(f"{type(error).__name__}: {error}") from error
        return response.message.content or ""

    return chat


def ollama_chat(messages: list[dict], schema: dict) -> str:
    """One chat request with a fresh client (scripts and tests). Reports use make_ollama_chat()."""
    return make_ollama_chat()(messages, schema)


def default_cache():
    """The SQLite report cache (Task 2's cache class). None if it cannot be opened."""
    from src.retrieval.cache import SqliteCache

    env = settings()
    path = Path(env.get("REPORT_CACHE_PATH") or DEFAULT_CACHE_PATH).expanduser()
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    try:
        return SqliteCache(path, ttl_seconds=CACHE_TTL_SECONDS)
    except Exception as error:
        log.warning("report cache disabled: %s", error)
        return None


def cache_key(context: VulnContext, model: str) -> str:
    payload = json.dumps({"prompt": PROMPT_VERSION, "model": model, "context": context.model_dump()},
                         sort_keys=True)
    return "report:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# One vulnerability
# ---------------------------------------------------------------------------

def explain(context: VulnContext, chat: ChatFn) -> tuple[ReportCard, list[GuardrailEvent]]:
    """Ask the model about one vulnerability. Raises LlmUnavailable if the model cannot be reached."""
    schema = Finding.model_json_schema()
    messages = first_messages(context)
    events: list[GuardrailEvent] = []
    for attempt in (1, 2):
        try:
            reply = chat(messages, schema)
        except Exception as error:   # anything the chat function raises means the model could not answer
            message = str(error) if isinstance(error, LlmUnavailable) else f"{type(error).__name__}: {error}"
            raise LlmUnavailable(message, events) from error
        try:
            finding = Finding.model_validate_json(reply)
        except ValidationError as error:
            problems = [f"the answer is not valid JSON for the schema ({error.error_count()} errors)"]
        else:
            finding, problems = check_finding(finding, context)
            if not problems:
                return build_card(context, finding, "llm"), events
        action = "retry" if attempt == 1 else "template"
        events.append(GuardrailEvent(vuln_id=context.vuln_id, attempt=attempt, problems=problems, action=action))
        log.warning("guardrail rejected the answer for %s (attempt %d): %s", context.vuln_id, attempt, problems)
        messages = [*messages, {"role": "assistant", "content": reply}, retry_message(problems)]
    return template_card(context), events


def template_card(context: VulnContext) -> ReportCard:
    return build_card(context, template_finding(context), "template")


# ---------------------------------------------------------------------------
# The whole report
# ---------------------------------------------------------------------------

def generate_report(contexts: list[VulnContext], *, chat: ChatFn | None = None, max_llm: int | None = None,
                    cache=None, model: str | None = None, warnings: list[str] | None = None,
                    incomplete: bool = False, graph_used: bool = True) -> Report:
    """One card per context, in the given order (most severe first). Never raises for model problems."""
    chat = chat or make_ollama_chat()
    max_llm = max(0, max_llm_cards() if max_llm is None else max_llm)
    model = model or model_name()
    warnings = list(warnings or [])
    cards: list[ReportCard] = []
    guardrail_log: list[GuardrailEvent] = []
    llm_down: str | None = None

    for index, context in enumerate(contexts):
        if index >= max_llm or llm_down:
            cards.append(template_card(context))
            continue
        cached = _from_cache(cache, context, model)
        if cached:
            cards.append(cached)
            continue
        try:
            card, events = explain(context, chat)
        except LlmUnavailable as error:   # only a failed model call turns the AI off for the rest
            llm_down = str(error)
            guardrail_log.extend(error.events)
            cards.append(template_card(context))
            continue
        except Exception as error:        # a bug in our own code: say so, keep the card, keep going
            log.exception("report generation failed for %s", context.vuln_id)
            warnings.append(f"Internal error while explaining {context.vuln_id} ({type(error).__name__}: {error}); "
                            "its card uses the template text.")
            cards.append(template_card(context))
            continue
        guardrail_log.extend(events)
        cards.append(card)
        if card.generated_by == "llm":
            _to_cache(cache, context, model, card)

    if llm_down:
        warnings.append(f"Ollama is not available ({llm_down}); the explanations use the template text "
                        "built from the sources.")
    if contexts and max_llm == 0:
        warnings.append("AI explanations are turned off (REPORT_MAX_LLM=0); every card uses the template text "
                        "built from the sources.")
    elif not llm_down:
        by_ai = sum(card.generated_by == "llm" for card in cards)
        if by_ai < len(cards):
            rest = len(cards) - by_ai
            warnings.append(f"The AI explained {by_ai} of {len(cards)} vulnerabilities; the other "
                            f"{'one uses' if rest == 1 else f'{rest} use'} the template text built from the sources.")
    return Report(cards=cards, guardrail_log=guardrail_log, warnings=warnings, incomplete=incomplete,
                  graph_used=graph_used)


def _from_cache(cache, context: VulnContext, model: str) -> ReportCard | None:
    """A cached finding, re-checked against today's context (cheap, and safe if the rules change)."""
    if cache is None:
        return None
    try:
        stored = cache.get(cache_key(context, model))
        if stored is None:
            return None
        finding, problems = check_finding(Finding.model_validate(stored), context)
    except Exception as error:   # a broken cache must never break the report
        log.warning("ignoring report cache entry for %s: %s", context.vuln_id, error)
        return None
    return None if problems else build_card(context, finding, "llm")


def _to_cache(cache, context: VulnContext, model: str, card: ReportCard) -> None:
    if cache is None:
        return
    finding = Finding(cve_id=card.vuln_id, explanation=card.explanation, impact=card.impact,
                      mitigation=card.mitigation, citations=card.citations)
    try:
        cache.set(cache_key(context, model), finding.model_dump())
    except Exception as error:
        log.warning("could not cache the report for %s: %s", context.vuln_id, error)
