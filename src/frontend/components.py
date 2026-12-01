"""Task 4 - result cards, badges and source links for the Streamlit app (proposal 2.2.5, Table 12).

The small helpers at the top are plain Python (tested in tests/unit/test_api.py). The render_* functions
take the `st` module as their first argument, so this file can be imported without Streamlit installed.

Safety: the card text comes from a language model, so it is shown as escaped Markdown, never as HTML.
Only the badges use HTML, and they are built from fixed values (severity names), escaped anyway.
"""

import html
import re
from urllib.parse import urlparse

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4, "PENDING": 5}

# Background colours with white text; each passes WCAG AA contrast (4.5:1) for small bold text.
SEVERITY_COLOUR = {
    "CRITICAL": "#b91c1c",
    "HIGH": "#c2410c",
    "MEDIUM": "#a16207",
    "LOW": "#15803d",
    "NONE": "#475569",
    "PENDING": "#475569",
}
KEV_COLOUR = "#7e22ce"

SOURCE_NAMES = {
    "nvd.nist.gov": "NVD",
    "osv.dev": "OSV.dev",
    "www.cisa.gov": "CISA KEV",
    "cisa.gov": "CISA KEV",
    "github.com": "GitHub Advisory",
}

_MARKDOWN_SPECIAL = re.compile(r"([\\`*_\[\]<>#|$~])")


# --- plain helpers -----------------------------------------------------------------------------------

def md_escape(text: str | None) -> str:
    """Show model text literally. `$` matters most: Streamlit would render `${jndi:...}` as maths."""
    return _MARKDOWN_SPECIAL.sub(r"\\\1", str(text or ""))


def badge(label: str, colour: str) -> str:
    return (f'<span style="background:{html.escape(colour)};color:#fff;padding:2px 8px;border-radius:4px;'
            f'font-size:0.8rem;font-weight:600;margin-right:6px">{html.escape(label)}</span>')


def severity_badge(severity: str | None) -> str:
    severity = (severity or "PENDING").upper()
    label = "SCORE PENDING" if severity == "PENDING" else severity
    return badge(label, SEVERITY_COLOUR.get(severity, SEVERITY_COLOUR["PENDING"]))


def kev_badge() -> str:
    return badge("ACTIVELY EXPLOITED", KEV_COLOUR)


def sort_cards(cards: list[dict]) -> list[dict]:
    """Most severe first; within a severity, actively exploited first, then the higher CVSS score."""
    return sorted(cards, key=lambda c: (SEVERITY_RANK.get((c.get("severity") or "PENDING").upper(), 9),
                                        not c.get("in_kev"), -(c.get("cvss_score") or 0)))


def short_package(name: str | None) -> str:
    """Maven names are long (org.apache.logging.log4j:log4j-core): show the artifact part."""
    return (name or "").rsplit(":", 1)[-1]


def card_title(card: dict) -> str:
    package = short_package(card.get("package"))
    version = card.get("installed_version")
    if package and version:
        return f"{card['vuln_id']} · {package} {version}"
    return f"{card['vuln_id']} · {package}" if package else card["vuln_id"]


def source_label(url: str) -> str:
    host = urlparse(url).netloc.lower()
    return SOURCE_NAMES.get(host, host or url)


def source_links(card: dict) -> list[tuple[str, str]]:
    """(label, url) for every citation and source of the card; only http(s) links, no duplicates."""
    links, seen = [], set()
    for url in list(card.get("citations") or []) + list(card.get("sources") or []):
        if url in seen or urlparse(url).scheme not in ("http", "https"):
            continue
        seen.add(url)
        links.append((source_label(url), url))
    return links


def links_markdown(links: list[tuple[str, str]]) -> str:
    return " · ".join(f"[{md_escape(label)}]({url.replace(')', '%29').replace(' ', '%20')})"
                      for label, url in links)


def summary_counts(cards: list[dict]) -> dict:
    counts = {severity: 0 for severity in SEVERITY_RANK}
    for card in cards:
        severity = (card.get("severity") or "PENDING").upper()
        counts[severity if severity in counts else "PENDING"] += 1
    counts["KEV"] = sum(1 for card in cards if card.get("in_kev"))
    return counts


def upgrade_rows(body: dict) -> list[dict]:
    """One row per package: what is installed and the lowest version that fixes all its vulnerabilities."""
    installed = {}
    for card in body.get("report", {}).get("cards", []):
        if card.get("package"):
            installed.setdefault(card["package"], card.get("installed_version"))
    return [{"Package": short_package(name), "Installed": installed.get(name) or "?", "Upgrade to": version}
            for name, version in (body.get("recommended_upgrades") or {}).items()]


def confidence_text(confidence: float | None) -> str:
    if confidence is None:
        return "n/a"
    return f"{confidence:.0%}" + ("  (low: check the result)" if confidence < 0.6 else "")


# --- Streamlit rendering -----------------------------------------------------------------------------

def render_card(st, card: dict) -> None:
    with st.container(border=True):
        badges = severity_badge(card.get("severity")) + (kev_badge() if card.get("in_kev") else "")
        score = card.get("cvss_score")
        score_text = f"CVSS {score:.1f}" if isinstance(score, (int, float)) else "CVSS score pending"
        st.markdown(f"{badges}<span style='font-weight:600'>{html.escape(card_title(card))}</span>"
                    f"<span style='color:#666;margin-left:8px'>{html.escape(score_text)}</span>",
                    unsafe_allow_html=True)
        st.markdown(f"**What it is.** {md_escape(card.get('explanation'))}")
        st.markdown(f"**Impact.** {md_escape(card.get('impact'))}")
        st.markdown(f"**What to do.** {md_escape(card.get('mitigation'))}")

        facts = []
        if card.get("recommended_upgrade"):
            facts.append(f"Recommended upgrade: **{md_escape(card['recommended_upgrade'])}**")
        if card.get("fixed_versions"):
            facts.append("Fixed in: " + md_escape(", ".join(card["fixed_versions"])))
        if card.get("cwes"):
            facts.append("Weakness: " + md_escape(", ".join(card["cwes"])))
        if card.get("aliases"):
            facts.append("Also known as: " + md_escape(", ".join(card["aliases"])))
        if facts:
            st.caption("  \n".join(facts))

        links = source_links(card)
        st.markdown("Sources: " + (links_markdown(links) if links else "_none returned_"))
        if card.get("generated_by") == "template":
            st.caption("Template text built from the database records (no AI explanation for this card).")


def render_summary(st, cards: list[dict]) -> None:
    counts = summary_counts(cards)
    columns = st.columns(5)
    for column, (label, key) in zip(columns, [("Critical", "CRITICAL"), ("High", "HIGH"), ("Medium", "MEDIUM"),
                                              ("Low / pending", None), ("Actively exploited", "KEV")]):
        value = counts["LOW"] + counts["NONE"] + counts["PENDING"] if key is None else counts[key]
        column.metric(label, value)


def render_extraction(st, extraction: dict) -> None:
    """What Task 1 recognised: shown in the demo to prove the image path and the text path agree."""
    with st.expander("What was recognised in the input (Task 1)", expanded=False):
        if extraction.get("source_type") == "screenshot":
            st.markdown(f"OCR confidence: **{confidence_text(extraction.get('ocr_confidence'))}**")
            st.text_area("Text read from the screenshot", extraction.get("raw_text") or "", height=160, disabled=True)
        shown = {key: extraction.get(key) for key in
                 ("source_type", "extraction_method", "packages", "cve_ids", "advisory_ids", "ocr_confidence")}
        st.json(shown)


def render_result(st, body: dict) -> None:
    report = body.get("report") or {}
    cards = sort_cards(report.get("cards") or [])

    for warning in body.get("warnings") or []:
        st.warning(warning)
    if report.get("incomplete"):
        st.warning("Some vulnerability data was missing or out of date, so the results may be incomplete.")

    status = body.get("status")
    if status == "ok":
        st.success(body.get("message", ""))
    else:
        st.info(body.get("message", ""))

    render_extraction(st, body.get("extraction") or {})

    if cards:
        render_summary(st, cards)
        rows = upgrade_rows(body)
        if rows:
            st.markdown("#### Upgrade advice")
            st.table(rows)
        st.markdown(f"#### {len(cards)} vulnerabilit{'y' if len(cards) == 1 else 'ies'}, most severe first")
        for card in cards:
            render_card(st, card)

    guardrail_log = report.get("guardrail_log") or []
    with st.expander(f"Guardrail log ({len(guardrail_log)} AI answers rejected)", expanded=False):
        if guardrail_log:
            st.table([{"Vulnerability": e["vuln_id"], "Attempt": e["attempt"], "Action": e["action"],
                       "Problems": "; ".join(e["problems"])} for e in guardrail_log])
        else:
            st.write("Every AI explanation passed the checks.")

    timings = body.get("timings") or {}
    graph = "Neo4j graph" if report.get("graph_used") else "retrieval records (no graph)"
    st.caption(f"Analysed in {timings.get('total', 0):.1f} s · report built from the {graph} · "
               f"{body.get('nvd_notice', '')}")
