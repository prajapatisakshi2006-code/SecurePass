"""Streamlit interface for the local SecurePass Intelligence services."""

import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pandas as pd
import streamlit as st

# Streamlit Cloud may execute this file with ``frontend`` as the script path.
# Add the repository root explicitly so the sibling ``app`` package resolves
# the same way in local runs and hosted deployments.
REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from app.ai.advisor import sanitize_metadata
from app.ai.education import answer_question
from app.analytics.data_processor import load_assessment_csv
from app.analytics.security_metrics import compare_assessments, summarize
from app.analytics.visualizations import charts
from app.core.password_generator import generate_password, generate_passphrase
from app.services.report import render_report
from app.simulation.brute_force_demo import search_space
from app.simulation.dictionary_demo import demonstrate
from app.simulation.pattern_demo import demonstrate as pattern_examples
from app.standards.recommendations import standards_dashboard


def configured_api_url() -> str:
    """Read the backend URL from environment or Streamlit Cloud secrets."""
    value = os.getenv("SECUREPASS_API_URL", "").strip()
    if not value:
        try:
            value = str(st.secrets.get("SECUREPASS_API_URL", "")).strip()
        except (FileNotFoundError, KeyError):
            value = ""
    value = (value or "http://127.0.0.1:8000").rstrip("/")
    parsed = urlparse(value)
    is_loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme != "https" and not (parsed.scheme == "http" and is_loopback):
        raise ValueError("SECUREPASS_API_URL must use HTTPS outside local development.")
    if not parsed.netloc:
        raise ValueError("SECUREPASS_API_URL must be a valid HTTP or HTTPS URL.")
    return value


API_URL = configured_api_url()

PRIMARY_PAGES = [
    "Password Analyzer",
    "Password Generator",
    "Security Overview",
    "Account",
]

ADVANCED_PAGES = [
    "Threat Intelligence",
    "Pattern Detection",
    "Entropy Analysis",
    "AI Security Advisor",
    "Security Analytics",
    "Attack Simulation Lab",
    "Security Standards",
]

ALL_PAGES = PRIMARY_PAGES + ADVANCED_PAGES

PAGE_DESCRIPTIONS = {
    "Password Analyzer": "Understand password strength and get practical ways to improve it.",
    "Account": "Create an account and manage password history for its sign-in password.",
    "Security Overview": "A quick guide to what SecurePass checks and how it handles your data.",
    "Threat Intelligence": "Check an assessment against the optional Pwned Passwords corpus.",
    "Pattern Detection": "Review recognizable patterns that can make passwords easier to guess.",
    "Entropy Analysis": "See the theoretical character-pool estimate and its limitations.",
    "AI Security Advisor": "Get plain-language guidance based on a sanitized assessment summary.",
    "Password Generator": "Create a random password or passphrase on this computer.",
    "Security Analytics": "Explore synthetic or authorized aggregate assessment data.",
    "Attack Simulation Lab": "Learn how guessing risk works through local demonstrations.",
    "Security Standards": "Explore educational mappings to password security guidance.",
}

st.set_page_config(page_title="Password Analyzer | SecurePass", page_icon="\U0001F510", layout="wide")
st.markdown(
    """
    <style>
    :root { color-scheme: light; --ink:#152a35; --muted:#64777a; --line:#dce7e1; --accent:#087f67; }
    [data-testid="stAppViewContainer"] { background: radial-gradient(ellipse at 84% 2%, rgba(168,224,202,.22), transparent 31%), #f5f8f4; }
    [data-testid="stHeader"] { background: rgba(245,248,244,.9); }
    [data-testid="stSidebar"] { background: #142b2b; border-right: 1px solid #294442; }
    [data-testid="stSidebar"] * { color: #e9f0f6; }
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p { color: #a9bacb; }
    [data-testid="stSidebar"] [role="radiogroup"] label { padding: .48rem .65rem; border-radius: .55rem; margin: .08rem 0; }
    [data-testid="stSidebar"] [role="radiogroup"] label:hover { background: #203b37; }
    [data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) { background: #245044; }
    .block-container { max-width: 1220px; padding-top: 2rem; padding-bottom: 4rem; }
    h1, h2, h3 { color: var(--ink); letter-spacing: -.028em; }
    h1 { font-weight: 720; }
    [data-testid="stMetric"] { background: rgba(255,255,255,.88); border: 1px solid var(--line); padding: 1rem 1.1rem; border-radius: .85rem; box-shadow: 0 8px 28px rgba(20,40,34,.045); height: 100%; }
    [data-testid="stMetricLabel"] { color: var(--muted); }
    div[data-testid="stForm"], div[data-testid="stVerticalBlockBorderWrapper"] { border-color: var(--line); border-radius: .9rem; background: rgba(255,255,255,.82); }
    div.stButton > button, div.stFormSubmitButton > button, div[data-testid="stDownloadButton"] button {
      background: var(--accent); color: white; border: 0; border-radius: .58rem; min-height: 2.7rem; font-weight: 650; transition: transform .16s ease, background .16s ease;
    }
    div.stButton > button:hover, div.stFormSubmitButton > button:hover, div[data-testid="stDownloadButton"] button:hover {
      background: #06614e; color: white; border: 0; transform: translateY(-1px);
    }
    [data-testid="stProgress"] > div > div { background: #087f67; }
    [data-testid="stTextInput"] input, [data-testid="stNumberInput"] input { border-radius: .55rem; }
    .brand-mark { font-size: 1.2rem; font-weight: 760; letter-spacing: -.035em; color: #f5fbff; }
    .brand-mark span { color: #51c1c7; }
    .eyebrow { color: var(--accent); font-size: .74rem; text-transform: uppercase; font-weight: 750; letter-spacing: .12em; margin-bottom: .35rem; }
    .muted { color: var(--muted); }
    .section-kicker { color: #718397; font-size: .76rem; text-transform: uppercase; font-weight: 700; letter-spacing: .09em; }
    .hero-panel { margin: .4rem 0 1.1rem; padding: 1.2rem 1.4rem; border: 1px solid #d8e7df; border-radius: 1rem; background: linear-gradient(115deg, rgba(232,246,237,.92), rgba(255,255,255,.9) 62%, rgba(242,247,226,.82)); }
    .hero-panel p { margin: .2rem 0; color: #45605a; font-size: .94rem; }
    .hero-label { color: #087f67; text-transform: uppercase; letter-spacing: .12em; font-size: .69rem; font-weight: 800; }
    .brand-mark { font-size: 1.23rem; font-weight: 760; letter-spacing: -.035em; color: #f5fbff; }
    @media (prefers-reduced-motion: reduce) { *, *::before, *::after { transition: none !important; scroll-behavior: auto !important; } }
   /* Main content text visibility */
[data-testid="stAppViewContainer"] {
    color: #14283d !important;
}

[data-testid="stAppViewContainer"] h1,
[data-testid="stAppViewContainer"] h2,
[data-testid="stAppViewContainer"] h3,
[data-testid="stAppViewContainer"] h4 {
    color: #14283d !important;
}

[data-testid="stAppViewContainer"] [data-testid="stMarkdownContainer"] p,
[data-testid="stAppViewContainer"] [data-testid="stWidgetLabel"] p,
[data-testid="stAppViewContainer"] label {
    color: #334155 !important;
}

[data-testid="stAppViewContainer"] [data-testid="stCaptionContainer"] {
    color: #607286 !important;
}

/* Input visibility */
[data-testid="stAppViewContainer"] input,
[data-testid="stAppViewContainer"] textarea {
    background-color: #ffffff !important;
    color: #14283d !important;
    border-color: #cbd5e1 !important;
} @media (max-width: 700px) { .block-container { padding: 1.4rem 1rem 2.5rem; } }
  /* Fix sidebar text visibility */
[data-testid="stSidebar"] p,
[data-testid="stSidebar"] label,
[data-testid="stSidebar"] span,
[data-testid="stSidebar"] div,
[data-testid="stSidebar"] summary {
    color: #e9f0f6 !important;
}

/* Navigation labels */
[data-testid="stSidebar"] [role="radiogroup"] label,
[data-testid="stSidebar"] [role="radiogroup"] label p,
[data-testid="stSidebar"] [role="radiogroup"] label div {
    color: #e9f0f6 !important;
}

/* Advanced tools heading */
[data-testid="stSidebar"] [data-testid="stExpander"] summary {
    color: #ffffff !important;
}  </style>
    """,
    unsafe_allow_html=True,
)


class ApiRequestError(RuntimeError):
    """Safe API error message for user-facing form feedback."""


def api_request(path: str, body: dict[str, object] | None = None, token: str | None = None) -> dict[str, object]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(
        API_URL + path,
        data=json.dumps(body).encode("utf-8") if body is not None else None,
        headers=headers,
        method="POST" if body is not None else "GET",
    )
    try:
        with urlopen(request, timeout=15) as response:
            return json.loads(response.read(1_000_000).decode("utf-8"))
    except HTTPError as exc:
        try:
            data = json.loads(exc.read(16_000).decode("utf-8"))
            detail = data.get("detail", "The request could not be completed.")
        except (ValueError, UnicodeDecodeError):
            detail = "The request could not be completed."
        raise ApiRequestError(str(detail)) from None


def post_json(path: str, body: dict[str, object], token: str | None = None) -> dict[str, object]:
    return api_request(path, body, token)


def get_json(path: str, token: str | None = None) -> dict[str, object]:
    return api_request(path, token=token)


def render_strength(result: dict[str, object]) -> None:
    score = int(result["strength_score"])
    labels = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]
    st.markdown('<div class="section-kicker">Deterministic assessment</div>', unsafe_allow_html=True)
    score_col, bar_col = st.columns([1, 3], vertical_alignment="center")
    score_col.metric("Security score", f"{score} / 4", labels[score])
    with bar_col:
        st.progress((score + 1) / 5, text=f"{labels[score]} strength estimate")
        st.caption("Score is produced by the existing password strength estimator; it is not a security guarantee.")
    metrics = st.columns(2)
    metrics[0].metric("Password length", f"{result['length']} characters")
    metrics[1].metric("Estimated crack time", str(result["cracking_time_display"]))
    if result.get("warning"):
        st.info(str(result["warning"]))
    st.caption(str(result["limitations"]))


def render_analysis(result: dict[str, object], page: str) -> None:
    if page == "Password Analyzer":
        st.subheader("Assessment results")
        render_strength(result)
        st.write("")
        left, right = st.columns(2)
        entropy = result["entropy"]
        with left, st.container(border=True):
            st.markdown("#### Unpredictability estimate")
            st.metric("Theoretical entropy", f"{entropy['theoretical_entropy_bits']} bits", str(entropy["category"]).replace("_", " ").title())
            st.caption(f"Category: {entropy['category']}. This estimate assumes characters were selected randomly and independently.")
        with right, st.container(border=True):
            st.markdown("#### Common password check")
            if result["dictionary_match"]:
                st.error("This matches a common password. Replace it anywhere you use it.")
            else:
                st.success("No exact match in the local common-password list.")
                st.caption("A non-match does not prove a password is unique or safe.")
        patterns = result["patterns"]
        st.subheader("Predictable patterns")
        if patterns:
            for finding in patterns:
                with st.container(border=True):
                    st.markdown(f"**{finding['id'].replace('_', ' ').title()}** · {finding['severity'].title()} concern")
                    st.write(finding["explanation"])
        else:
            st.success("No listed local construction patterns were detected.")
        st.subheader("Breach check")
        breach = result["breach"]
        if breach["status"] == "not_checked":
            st.info("Not checked. You can request the optional lookup when you assess a password.")
        elif breach["status"] == "exposed":
            st.error(f"Found in the breach corpus · {breach['occurrences']:,} reported occurrences. Replace it anywhere it is used.")
        elif breach["status"] == "not_found":
            st.success("No match in the checked breach corpus. This does not prove it was never exposed.")
        else:
            st.warning("Lookup unavailable. Breach status is unknown.")
        st.subheader("Recommended next steps")
        for index, recommendation in enumerate(result["recommendations"], start=1):
            st.markdown(f"**{index}.** {recommendation}")
        st.download_button("Download password-free report", render_report(result), "securepass-assessment.md", "text/markdown")
    elif page == "Threat Intelligence":
        st.subheader("Breach corpus result")
        breach = result["breach"]
        if breach["status"] == "not_checked":
            st.info("Run an assessment with the optional breach lookup selected to see a result here.")
        elif breach["status"] == "exposed":
            st.error(f"Found · {breach['occurrences']:,} reported occurrences. Replace it anywhere it is used.")
        elif breach["status"] == "not_found":
            st.success("No match found in the checked corpus.")
        else:
            st.warning("Lookup unavailable; status is unknown.")
        st.caption("Only the first five hexadecimal SHA-1 characters are sent. The remaining suffix is compared locally. Not found does not mean never exposed.")
    elif page == "Pattern Detection":
        st.subheader("Pattern findings")
        if result["patterns"]:
            for finding in result["patterns"]:
                with st.container(border=True):
                    st.markdown(f"**{finding['id'].replace('_', ' ').title()}** · {finding['severity'].title()} concern")
                    st.write(finding["explanation"])
        else:
            st.success("No listed local patterns were detected.")
        st.caption("Additional pattern categories from the strength estimator: " + (", ".join(result["zxcvbn_patterns"]) or "none"))
    else:
        entropy = result["entropy"]
        st.subheader("Entropy estimate")
        st.metric("Theoretical entropy", f"{entropy['theoretical_entropy_bits']} bits", str(entropy["category"]).replace("_", " ").title())
        st.info(entropy["explanation"])


# Sidebar navigation

if st.session_state.get("active_page") not in ALL_PAGES:
    st.session_state["active_page"] = "Password Analyzer"

st.session_state.setdefault(
    "primary_navigation",
    st.session_state["active_page"]
    if st.session_state["active_page"] in PRIMARY_PAGES
    else "Password Analyzer",
)

st.session_state.setdefault(
    "advanced_navigation",
    st.session_state["active_page"]
    if st.session_state["active_page"] in ADVANCED_PAGES
    else ADVANCED_PAGES[0],
)


def update_primary_page():
    st.session_state["active_page"] = st.session_state["primary_navigation"]
    st.session_state["advanced_navigation"] = ADVANCED_PAGES[0]


def update_advanced_page():
    st.session_state["active_page"] = st.session_state["advanced_navigation"]
    st.session_state["primary_navigation"] = PRIMARY_PAGES[0]


with st.sidebar:
    st.markdown('<div class="brand-mark">Secure<span>Pass</span></div>', unsafe_allow_html=True)
    st.caption("Private, practical password guidance")

    st.markdown("<div class='section-kicker'>Workspace</div>", unsafe_allow_html=True)

    st.radio(
        "Navigate",
        PRIMARY_PAGES,
        key="primary_navigation",
        on_change=update_primary_page,
        label_visibility="collapsed",
        format_func=lambda page: {
            "Password Analyzer": "🔐  Password Analyzer",
            "Password Generator": "🔑  Password Generator",
            "Security Overview": "📊  Security Insights",
            "Account": "👤  Account",
        }[page],
    )

    with st.expander("⚙️ Advanced Security Tools"):
        st.radio(
            "Advanced Tools",
            ADVANCED_PAGES,
            key="advanced_navigation",
            on_change=update_advanced_page,
            label_visibility="collapsed",
        )

    if st.session_state.get("auth_token"):
        st.caption(f"Signed in as {st.session_state.get('auth_username', 'account')}")
        if st.button("Sign out", key="sign_out"):
            st.session_state.pop("auth_token", None)
            st.session_state.pop("auth_username", None)
            st.rerun()

    st.markdown("---")
    st.caption("Password checks run through the local API. Passwords are not saved by this app.")

page = st.session_state["active_page"]

st.markdown('<div class="eyebrow">SECUREPASS / SECURITY WORKSPACE</div>', unsafe_allow_html=True)
st.title(page)
st.caption(PAGE_DESCRIPTIONS[page])

if page == "Password Analyzer":
    st.markdown(
        '<div class="hero-panel"><div class="hero-label">A clearer view of your next move</div>'
        '<p>Check length, common-password exposure and predictable patterns, then turn the findings into a stronger, unique credential.</p></div>',
        unsafe_allow_html=True,
    )

if page == "Security Overview":
    st.subheader("Simple checks. Clear guidance.")
    columns = st.columns(3)
    for column, title, body in zip(columns, ("Local analysis", "Optional breach lookup", "No password history"),
                                   ("Strength, patterns and recommendations are assessed by the local service.",
                                    "Only a short hash prefix is sent; matching happens on this computer.",
                                    "Assessments are held in memory for this session and are not stored by the app.")):
        with column, st.container(border=True):
            st.markdown(f"#### {title}")
            st.write(body)
    st.info("Assessment estimates have limitations. Use a unique password for every service and keep it in a trusted password manager.")

elif page == "Account":
    notice = st.session_state.pop("account_notice", None)
    if notice:
        st.success(notice)
    token = st.session_state.get("auth_token")
    if not token:
        st.subheader("Create an account or sign in")
        st.caption("Account credentials are stored only as salted Argon2id hashes. Password history applies to account password changes; analyzer checks are not added to your history.")
        action = st.radio("Account action", ["Sign in", "Create account"], horizontal=True, key="account_action")
        with st.form("account_form", clear_on_submit=True):
            username = st.text_input("Username", max_chars=64)
            password = st.text_input("Password", type="password", max_chars=1024,
                                     help="Use at least 15 characters. Passphrases are welcome.")
            submitted = st.form_submit_button(action, type="primary")
        if submitted:
            endpoint = "/auth/login" if action == "Sign in" else "/auth/register"
            try:
                response = post_json(endpoint, {"username": username, "password": password})
                if action == "Create account":
                    st.success("Account created. Sign in with your new credentials.")
                else:
                    st.session_state["auth_token"] = response["access_token"]
                    st.session_state["auth_username"] = response["username"]
                    st.rerun()
            except ApiRequestError as exc:
                st.error(str(exc))
            except Exception:
                st.error("The account service is unavailable. Try again shortly.")
    else:
        try:
            account_data = get_json("/auth/me", token)
            st.subheader(f"Welcome, {account_data['username']}")
            st.metric("Previous passwords in history", account_data["previous_password_count"])
            st.caption("Only salted Argon2id hashes are stored. History entries are limited by the backend configuration.")
            with st.form("change_account_password", clear_on_submit=True):
                current_password = st.text_input("Current password", type="password", max_chars=1024)
                new_password = st.text_input("New password", type="password", max_chars=1024,
                                             help="Use at least 15 characters and avoid recent account passwords.")
                change_submitted = st.form_submit_button("Update password", type="primary")
            if change_submitted:
                result = post_json("/auth/password", {
                    "current_password": current_password,
                    "new_password": new_password,
                }, token=token)
                st.session_state.pop("auth_token", None)
                st.session_state.pop("auth_username", None)
                st.session_state["account_notice"] = result["message"]
                st.rerun()
        except ApiRequestError as exc:
            if "Authentication is required" in str(exc):
                st.session_state.pop("auth_token", None)
                st.session_state.pop("auth_username", None)
                st.warning("Your sign-in session expired. Please sign in again.")
            else:
                st.error(str(exc))
        except Exception:
            st.error("The account service is unavailable. Try again shortly.")

elif page in {"Password Analyzer", "Threat Intelligence", "Pattern Detection", "Entropy Analysis"}:
    with st.container(border=True):
        st.markdown("#### Check a password")
        st.caption("Your password is sent over the configured connection to the analysis service and is not included in saved results. The input clears after assessment.")
        show_password = st.checkbox("Show password while typing", key="show_password")
        with st.form("password_assessment", clear_on_submit=True):
            password = st.text_input("Password", type="default" if show_password else "password", max_chars=1024,
                                     placeholder="Enter a password to assess")
            check_breach = st.checkbox("Also check the optional breach corpus")
            submitted = st.form_submit_button("Assess password", type="primary")
    if submitted:
        if not password:
            st.error("Enter a password to assess.")
        else:
            try:
                st.session_state["last_assessment"] = post_json(
                    "/analyze", {"password": password, "include_breach_check": check_breach}
                )
            except Exception:
                st.error("The local analysis service is unavailable. Start the FastAPI service and try again.")
    result = st.session_state.get("last_assessment")
    if result:
        render_analysis(result, page)
    elif not submitted:
        st.info("Enter a password above to see its strength, patterns and recommendations. Your password will not be shown in the results.")

elif page == "AI Security Advisor":
    st.subheader("Plain-language password guidance")
    topic = st.selectbox("Choose a topic", ["entropy", "strength estimates", "breach exposure", "password guessing", "secure password storage"])
    with st.container(border=True):
        st.write(answer_question(topic))
    if st.button("Explain my latest assessment"):
        result = st.session_state.get("last_assessment")
        if not result:
            st.info("Assess a password first to get an explanation of your findings.")
        else:
            try:
                advice = post_json("/advisor", sanitize_metadata(result))
                st.write(advice["explanation"])
                st.caption("Only an allowlisted summary is sent. If an AI API key is configured, that summary goes to the configured provider. The deterministic assessment remains authoritative.")
            except Exception:
                st.error("Advisor service unavailable. The local findings remain available.")

elif page == "Password Generator":
    st.subheader("Create a strong, unique credential")
    mode = st.radio("Credential type", ["Random password", "Passphrase"], horizontal=True)
    with st.container(border=True):
        if mode == "Random password":
            length = st.slider("Length", 8, 64, 20)
            groups = st.multiselect("Include character types", ["Uppercase", "Lowercase", "Numbers", "Special"],
                                    default=["Uppercase", "Lowercase", "Numbers", "Special"])
            ambiguous = st.checkbox("Exclude characters that can look alike")
            if st.button("Generate password", type="primary"):
                try:
                    generated = generate_password(length, "Uppercase" in groups, "Lowercase" in groups,
                                                  "Numbers" in groups, "Special" in groups, ambiguous)
                    st.code(generated)
                    st.caption("Generated by the app server with Python secrets. Save it in a password manager; this app does not store it.")
                except ValueError as exc:
                    st.error(str(exc))
        else:
            words = st.slider("Number of words", 4, 8, 5)
            if st.button("Generate passphrase", type="primary"):
                st.code(generate_passphrase(words))
                st.caption("Generated by the app server. Save it in a password manager; this app does not store it.")

elif page == "Security Analytics":
    st.subheader("Explore aggregate assessment data")
    st.warning("Upload only synthetic or authorized aggregate data. Do not upload passwords, hashes or account identifiers.")
    upload = st.file_uploader("Assessment CSV", type=["csv"])
    if upload:
        try:
            frame = load_assessment_csv(upload.getvalue())
            metrics = summarize(frame)
            columns = st.columns(3)
            columns[0].metric("Rows", metrics["records"])
            columns[1].metric("Mean score", metrics["mean_score"])
            columns[2].metric("Mean length", metrics["mean_length"])
            for chart in charts(frame).values():
                st.plotly_chart(chart, width="stretch")
        except ValueError as exc:
            st.error(str(exc))
    else:
        sample = pd.DataFrame({"strength_score": [0, 1, 2, 2, 3, 4], "length": [6, 8, 12, 14, 18, 24],
                               "entropy_category": ["low", "low", "moderate", "moderate", "high", "very_high"],
                               "vulnerabilities": ["dictionary", "sequence", "", "date", "", ""],
                               "breach_exposed": [True, False, False, True, False, False]})
        st.caption("Synthetic example")
        for chart in charts(sample).values():
            st.plotly_chart(chart, width="stretch")
    st.subheader("Before and after comparison")
    before_col, after_col = st.columns(2)
    with before_col:
        before_score = st.number_input("Before score", min_value=0, max_value=4, value=1, key="before_score")
        before_length = st.number_input("Before length", min_value=0, max_value=1024, value=8, key="before_length")
    with after_col:
        after_score = st.number_input("After score", min_value=0, max_value=4, value=3, key="after_score")
        after_length = st.number_input("After length", min_value=0, max_value=1024, value=20, key="after_length")
    st.json(compare_assessments({"strength_score": before_score, "length": before_length},
                                {"strength_score": after_score, "length": after_length}))

elif page == "Attack Simulation Lab":
    st.subheader("Safe, local learning demonstrations")
    st.info("These examples are conceptual. They do not attempt logins or crack real accounts.")
    length = st.slider("Hypothetical random password length", 4, 64, 16)
    alphabet = st.slider("Character-set size", 2, 94, 94)
    st.json(search_space(length, alphabet))
    st.subheader("Local dictionary example")
    st.json(demonstrate("password"))
    st.subheader("Pattern examples")
    for example in pattern_examples():
        with st.container(border=True):
            st.markdown(f"**{example['example_label']}**")
            st.write(example["findings"], example["defense"])
    st.subheader("Common defensive takeaways")
    st.dataframe(pd.DataFrame([
        {"Example": "Short", "Likely weakness": "Limited search space", "Takeaway": "Increase length"},
        {"Example": "Common", "Likely weakness": "Early dictionary match", "Takeaway": "Avoid common passwords"},
        {"Example": "Predictable", "Likely weakness": "Known sequence or suffix", "Takeaway": "Avoid human patterns"},
        {"Example": "Generated", "Likely weakness": "Reuse across services", "Takeaway": "Use a password manager"},
    ]), hide_index=True, width="stretch")

elif page == "Security Standards":
    st.subheader("Password security guidance")
    st.caption("Educational mapping only; this project does not claim compliance or certification.")
    for item in standards_dashboard():
        with st.expander(item["finding"]):
            st.write(item["mitigation"])
            st.markdown(f"[{item['reference']['name']}]({item['reference']['url']})")
