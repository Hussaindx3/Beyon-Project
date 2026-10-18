"""RAN Data Security dashboard (Streamlit), served by Nginx at https://127.0.0.1:8443/dashboard/

Security behaviour:
* sign-in goes to the API (same lockout, rate limit and logging as /docs); the token is kept
  only in this browser tab's server-side session, never in a cookie or in the browser;
* the dashboard has no password, key or database account of its own: every page asks the API
  with the user's token, so roles, masking and logging are exactly the API's;
* pages are offered by permission, but the API is what refuses (hiding is not the protection);
* nothing user-specific is cached across sessions (no st.cache_*), so one person's data can
  never be served to another;
* a temporary password must be changed here before anything else; signing out revokes the token.
"""
from pathlib import Path

import streamlit as st

from dashboard import logic, views
from dashboard.client import Api, ApiError

SITE = str(Path(__file__).with_name("site.svg"))        # the coverage plot of a three-sector site (our own file)
LOGO = str(Path(__file__).with_name("logo.svg"))        # the same site, small, with the name, for the sidebar
ICONS = {"quality": ":material/network_check:", "anomalies": ":material/troubleshoot:",
         "security": ":material/shield_lock:", "sheets": ":material/table_view:"}   # bundled with Streamlit

st.set_page_config(page_title="RAN Data Security", page_icon=SITE, layout="wide")   # nothing loads from outside


def client_ip() -> str | None:
    """The address Nginx recorded for this browser (it overwrites any value the browser sent)."""
    try:
        return st.context.headers.get("X-Forwarded-For")
    except Exception:
        return None


def sign_in() -> None:
    art, form = st.columns([1.15, 1], gap="large", vertical_alignment="center")
    with art:
        st.title("RAN Data Security")
        st.caption("Site and equipment data for the radio access network: checked against the rules, sealed when it "
                   "is published, and every action recorded. Synthetic data only.")
        st.image(SITE, width=360)
    with form, st.container(border=True):
        st.subheader("Sign in with your lab account")
        with st.form("sign-in", border=False):
            username = st.text_input("Username", max_chars=50)
            password = st.text_input("Password", type="password", max_chars=128)
            submitted = st.form_submit_button("Sign in", type="primary")
    if not submitted:
        return
    api = Api(client_ip=client_ip())
    try:
        result = api.login(username.strip(), password)
    except ApiError as error:
        st.error({401: "Wrong username or password, or the account is locked.",
                  429: "Too many attempts. Wait a minute and try again."}.get(error.status, error.detail))
        return
    st.session_state["api"] = api
    st.session_state["must_change"] = result.get("password_change_required", False)
    st.rerun()


def change_password() -> None:
    st.title("Choose your own password")
    st.info("You signed in with a temporary password. Choose your own (15 characters or more) before anything else.")
    with st.form("change-password"):
        current = st.text_input("Temporary password", type="password", max_chars=128)
        new = st.text_input("New password", type="password", max_chars=128)
        again = st.text_input("New password again", type="password", max_chars=128)
        submitted = st.form_submit_button("Change password")
    if not submitted:
        return
    if new != again:
        st.error("The two new passwords are different.")
        return
    try:
        st.session_state["api"].change_password(current, new)
    except ApiError as error:
        st.error(error.detail)
        return
    st.session_state.clear()                       # every older session ended; sign in again
    st.success("Password changed. Please sign in again with your new password.")


def sign_out() -> None:
    st.session_state["api"].logout()
    st.session_state.clear()


def main() -> None:
    if "api" not in st.session_state:
        sign_in()
        return
    if st.session_state.get("must_change"):
        change_password()
        return
    api = st.session_state["api"]
    st.logo(LOGO, size="large")
    with st.sidebar:
        st.markdown(f"**{api.me.get('username', '')}**")
        st.caption(api.me.get("role", ""))
        st.button("Sign out", on_click=sign_out, icon=":material/logout:")
    functions = {"quality": views.quality_page, "anomalies": views.anomalies_page, "security": views.security_page,
                 "sheets": views.sheet_page}
    pages = [st.Page(functions[key], title=logic.PAGES[key][0], url_path=key, icon=ICONS[key])
             for key in logic.pages_for(api.me.get("permissions"))]
    if not pages:
        st.info("Your role has no dashboard pages.")
        return
    st.navigation(pages).run()


main()
