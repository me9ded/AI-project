"""Task 4 - the Streamlit app (proposal 2.2.5, Table 12, demo step 4).

Start the API first, then this app, from the project folder:

    uvicorn src.api.main:app --port 8000
    streamlit run src/frontend/app.py

The app only talks to the API (CVE_API_URL, default http://localhost:8000), the same way Task 5's
evaluation does, so what the demo shows is what the evaluation measures.
"""

import os
import sys
from pathlib import Path

import requests
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:  # `streamlit run` does not add the project folder
    sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import dotenv_values  # noqa: E402

from src.frontend import components as ui  # noqa: E402

SETTINGS = {**dotenv_values(PROJECT_ROOT / ".env"), **os.environ}   # .env first, real variables win
API_URL = (SETTINGS.get("CVE_API_URL") or "http://localhost:8000").rstrip("/")
TIMEOUT = 900  # seconds: on a CPU-only laptop a large input (60 CVEs) takes several minutes

# Demo inputs saved as files, so nothing is typed live (proposal 4.1, "Script fixed now").
DEMO_INPUTS = {
    "Input 1: Log4Shell log line (text)": "tests/fixtures/t1/log4shell.log",
    "Input 2: pip-audit screenshot (image)": "tests/fixtures/t1/pip_audit_dark.png",
    "Input 2, text version: pip-audit table": "tests/fixtures/t1/pip_audit.txt",
    "Backup: messy note about Jackson": "tests/fixtures/t1/jackson_note.txt",
}
IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg")

st.set_page_config(page_title="AI-Powered CVE Tracker", page_icon="🛡️", layout="wide")


@st.cache_data(ttl=30, show_spinner=False)
def api_health() -> dict | None:
    try:
        return requests.get(f"{API_URL}/health", timeout=20).json()
    except Exception:
        return None


def call_api(text: str | None = None, image: bytes | None = None, filename: str = "screenshot.png") -> dict:
    """POST /analyze. Returns the JSON body, or {"error": ...} for the page to show."""
    try:
        if image is not None:
            kind = "image/jpeg" if filename.lower().endswith((".jpg", ".jpeg")) else "image/png"
            response = requests.post(f"{API_URL}/analyze", files={"image": (filename, image, kind)}, timeout=TIMEOUT)
        else:
            response = requests.post(f"{API_URL}/analyze", data={"text": text}, timeout=TIMEOUT)
    except requests.ConnectionError:
        return {"error": f"The API is not running at {API_URL}. Start it with: uvicorn src.api.main:app --port 8000"}
    except requests.Timeout:
        return {"error": "The analysis took too long. Try a smaller input, or check that Ollama is running."}
    try:
        body = response.json()
    except ValueError:
        return {"error": f"The API answered HTTP {response.status_code} without JSON."}
    if response.status_code != 200:
        return {"error": body.get("detail", f"HTTP {response.status_code}")}
    return body


def analyse(label: str, text: str | None = None, image: bytes | None = None, filename: str = "") -> None:
    with st.spinner("Reading the input, looking up OSV.dev and NVD, writing the report..."):
        body = call_api(text=text, image=image, filename=filename or "screenshot.png")
    st.session_state["result"] = {"label": label, "body": body, "image": image}


# --- sidebar: is everything running? ----------------------------------------------------------------
with st.sidebar:
    st.header("System status")
    status = api_health()
    if status is None:
        st.error(f"API not reachable at {API_URL}")
    else:
        st.write("All systems ready" if status["status"] == "ok" else "Running with limitations")
        for name, check in status["checks"].items():
            st.markdown(f"{'✅' if check['ok'] else '⚠️'} **{name}**: {ui.md_escape(check['detail'])}")
        for note in status.get("startup_warnings", []):
            st.caption(note)
    if st.button("Check again"):
        api_health.clear()
        st.rerun()

# --- input ------------------------------------------------------------------------------------------
st.title("AI-Powered CVE Tracker")
st.caption("Paste scanner output, a log or a stack trace, or upload a screenshot. Vulnerability IDs come only "
           "from your input and from OSV.dev, NVD and CISA KEV; the AI only explains them.")

paste_tab, upload_tab, demo_tab = st.tabs(["Paste text", "Upload screenshot", "Demo inputs"])

with paste_tab:
    with st.form("paste"):
        text = st.text_area("Scanner output, log, stack trace or requirements file", height=220,
                            placeholder="e.g. Classpath: /opt/app/lib/log4j-core-2.14.1.jar")
        text_file = st.file_uploader("...or open a text file", type=["txt", "log", "json", "csv"])
        if st.form_submit_button("Analyze", type="primary"):
            if text_file is not None:
                text = text_file.getvalue().decode("utf-8", errors="replace")
            if text.strip():
                analyse("Pasted text", text=text)
            else:
                st.error("Paste some text or open a file first.")

with upload_tab:
    with st.form("upload"):
        upload = st.file_uploader("Screenshot of a terminal, scanner report or Dependabot alert",
                                  type=["png", "jpg", "jpeg"])
        if st.form_submit_button("Analyze", type="primary"):
            if upload is None:
                st.error("Choose a PNG or JPG screenshot first.")
            else:
                analyse(upload.name, image=upload.getvalue(), filename=upload.name)

with demo_tab:
    available = {label: PROJECT_ROOT / path for label, path in DEMO_INPUTS.items() if (PROJECT_ROOT / path).is_file()}
    if not available:
        st.info("The demo inputs are in tests/fixtures/t1/, which arrives with Task 1 (branch nibir).")
    else:
        choice = st.selectbox("Saved demo input", list(available))
        path = available[choice]
        if path.suffix.lower() in IMAGE_SUFFIXES:
            st.image(str(path), width=700)
        else:
            st.code(path.read_text(encoding="utf-8"), language=None)
        if st.button("Analyze this input", type="primary"):
            if path.suffix.lower() in IMAGE_SUFFIXES:
                analyse(choice, image=path.read_bytes(), filename=path.name)
            else:
                analyse(choice, text=path.read_text(encoding="utf-8"))

# --- result -----------------------------------------------------------------------------------------
result = st.session_state.get("result")
if result:
    st.divider()
    st.subheader(f"Report: {result['label']}")
    if result["image"]:
        with st.expander("Uploaded screenshot", expanded=False):
            st.image(result["image"], width=700)
    if "error" in result["body"]:
        st.error(result["body"]["error"])
    else:
        ui.render_result(st, result["body"])
