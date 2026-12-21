"""RAN Data Security dashboard (Streamlit), served by Nginx at https://127.0.0.1:8443/dashboard/

Security behaviour:
* sign-in goes to the API (same lockout, rate limit and logging as /docs); the token is kept
  on the server only, never in a cookie or in the browser; a refresh finds it again through the
  browser's random HttpOnly identifier and the tab's own (sessions.py, DC-44, DC-54), for as long as
  the API still accepts it, so two tabs signed in as two people stay two people (a new tab signs in);
* the dashboard has no password, key or database account of its own: every page asks the API
  with the user's token, so roles, masking and logging are exactly the API's;
* pages are offered by permission, but the API is what refuses (hiding is not the protection);
* nothing user-specific is cached across sessions (no st.cache_*), so one person's data can
  never be served to another;
* a temporary password must be changed here before anything else; signing out revokes the token.
"""
from pathlib import Path

import streamlit as st

from dashboard import logic, sessions, views
from dashboard.client import Api, ApiError

SITE = str(Path(__file__).with_name("site.svg"))        # the coverage plot of a three-sector site (our own file)
LOGO = str(Path(__file__).with_name("logo.svg"))        # the same site, small, with the name, for the sidebar
LOGO_ICON = str(Path(__file__).with_name("logo_icon.svg"))   # the site alone, dark on light: closed sidebar, phones
ICONS = {"home": ":material/home:", "quality": ":material/network_check:", "site": ":material/cell_tower:",
         "map": ":material/map:",
         "workflow": ":material/account_tree:", "anomalies": ":material/troubleshoot:",
         "security": ":material/shield_lock:", "sheets": ":material/table_view:", "files": ":material/policy:",
         "sitesheets": ":material/add_location_alt:",
         "guard": ":material/block:", "audit": ":material/manage_search:",
         "admin": ":material/manage_accounts:", "deletions": ":material/person_remove:"}                                       # bundled with Streamlit
SECTIONS = {"home": "", "quality": "Data", "site": "Data", "map": "Data", "workflow": "Data", "sheets": "Data",
            "sitesheets": "Data", "anomalies": "Risk", "security": "Risk", "files": "Risk", "guard": "Risk", "audit": "Risk",
            "admin": "Admin", "deletions": "Admin"}                                                         # menu groups

st.set_page_config(page_title="RAN Data Security", page_icon=SITE, layout="wide")   # our own icon; only the Site map's
#                                                     street tiles come from outside (OpenStreetMap, DC-70)


def client_ip() -> str | None:
    """The address Nginx recorded for this browser (it overwrites any value the browser sent)."""
    try:
        return st.context.headers.get("X-Forwarded-For")
    except Exception:
        return None


def cookies() -> dict:
    """The cookies this browser sent when the page opened (only Nginx's identifier is ever used)."""
    try:
        return dict(st.context.cookies)
    except Exception:
        return {}


def this_browser() -> str | None:
    """The random identifier Nginx gave this browser (HttpOnly cookie, DC-44), or None."""
    return sessions.browser_id(cookies())


def address_tab() -> str | None:
    """The tab identifier in this tab's address (?tab=, DC-54), or None."""
    try:
        return sessions.tab_id(st.query_params.get(sessions.TAB))
    except Exception:
        return None


def keep_tab_in_address() -> None:
    """Put this tab's identifier back in its address: moving to another page of the menu clears the address's
    parameters, and a refresh must find this tab's own sign-in."""
    tab = st.session_state.get("tab")
    if tab and address_tab() != tab:
        st.query_params[sessions.TAB] = tab


def drop_tab_from_address() -> None:
    if sessions.TAB in st.query_params:
        del st.query_params[sessions.TAB]


def front_page(form_title: str):
    """The two halves of the sign-in and password pages: the name and the form on the left, the drawing on
    the right. On a phone the halves stack in that order, so the form comes before the drawing.
    Returns the bordered card that holds the form. The company's logo is at the top right, as on every page (DC-67)."""
    views.company_logo(st.container(horizontal=True, horizontal_alignment="right"))
    form, art = st.columns([1, 1], gap="large", vertical_alignment="center")
    with form:
        st.title("RAN Data Security")
        st.caption("Site and equipment data for the radio access network: checked against the rules, sealed when it "
                   "is published, and every action recorded. Synthetic data only.")
        card = st.container(border=True)
        card.subheader(form_title)
    with art:
        st.image(SITE, width=420)
    return card


def sign_in() -> None:
    card = front_page("Sign in")
    with card:
        st.caption("Use your lab account. Five wrong attempts lock the account for 15 minutes.")
        with st.form("sign-in", border=False, enter_to_submit=True):
            username = st.text_input("Username", max_chars=50, autocomplete="username", icon=":material/person:",
                                     placeholder="for example eng3")
            password = st.text_input("Password", type="password", max_chars=128, autocomplete="current-password",
                                     icon=":material/lock:")
            submitted = st.form_submit_button("Sign in", type="primary", icon=":material/login:", width="stretch")
        messages = st.container()                       # the sign-in's errors, right under its button
        forgot_password()
        if not submitted:
            return
        if not username.strip() or not password:
            messages.error("Enter both your username and your password.", icon=":material/error:")
            return
        api = Api(client_ip=client_ip())
        try:
            with messages, st.spinner("Signing in…"):
                result = api.login(username.strip(), password)
        except ApiError as error:
            messages.error({401: "Wrong username or password, or the account is locked.",
                            429: "Too many attempts. Wait a minute and try again."}.get(error.status, error.detail),
                           icon=":material/error:")
            return
    st.session_state["api"] = api
    st.session_state["tab"] = tab = sessions.new_tab_id()      # a new one at every sign-in, never one from a link
    st.session_state["must_change"] = result.get("password_change_required", False)
    if not st.session_state["must_change"]:              # a temporary password is never kept for a refresh
        sessions.STORE.remember(this_browser(), tab, api.token, api.me, result.get("expires_in", 0))
    keep_tab_in_address()
    st.rerun()


def forgot_password() -> None:
    """"Forgot your password?" (DC-68): the Admins are told; an Admin checks it is the person and gives a temporary
    password in person. Nothing changes on the account, and the answer is the same for every name, so this tells
    nobody which accounts exist. The lab sends no e-mail, and a password is never shown here."""
    with st.expander("Forgot your password?", icon=":material/help:"):
        st.caption("Type your username and the Admins are told. An Admin checks it is you and gives you a temporary "
                   "password in person; you choose your own when you sign in with it. Until then your account stays "
                   "as it is.")
        with st.form("forgot-password", border=False, enter_to_submit=True):
            username = st.text_input("Username", max_chars=50, autocomplete="username", key="forgot-username")
            asked = st.form_submit_button("Tell an Admin", icon=":material/send:")
        if not asked:
            return
        name = username.strip()
        if not logic.valid_username(name):
            st.error("Type your username: 3 to 50 letters, digits, '.', '_' or '-'.", icon=":material/error:")
            return
        try:
            with st.spinner("Telling the Admins…"):
                answer = Api(client_ip=client_ip()).forgot_password(name)
        except ApiError as error:
            st.error({429: "Too many requests from here. Try again later, or ask an Admin in person."}
                     .get(error.status, error.detail), icon=":material/error:")
            return
        st.success(logic.neutralise(answer), icon=":material/mark_email_read:")


def change_password() -> None:
    card = front_page("Choose your own password")
    with card:
        st.info("You signed in with a temporary password. Choose your own before anything else.",
                icon=":material/key:")
        with st.form("change-password", border=False):
            current = st.text_input("Temporary password", type="password", max_chars=128,
                                    autocomplete="current-password")
            new = st.text_input("New password", type="password", max_chars=128, autocomplete="new-password",
                                help="15 to 128 characters, not a common password, and without your username.")
            again = st.text_input("New password again", type="password", max_chars=128, autocomplete="new-password")
            submitted = st.form_submit_button("Change password", type="primary", icon=":material/key:",
                                              width="stretch")
        st.button("Sign out", on_click=sign_out, type="tertiary", icon=":material/logout:")
        if not submitted:
            return
        if new != again:
            st.error("The two new passwords are different.", icon=":material/error:")
            return
        try:
            with st.spinner("Changing the password…"):
                st.session_state["api"].change_password(current, new)
        except ApiError as error:
            st.error(error.detail, icon=":material/error:")
            return
    sessions.STORE.forget(this_browser(), st.session_state.get("tab"))
    st.session_state.clear()                       # every older session ended; sign in again
    drop_tab_from_address()
    st.success("Password changed. Sign in again with your new password.", icon=":material/check_circle:")


def sign_out() -> None:
    sessions.STORE.forget(this_browser(), st.session_state.get("tab"))   # a refresh then shows the sign-in page
    st.session_state["api"].logout()
    st.session_state.clear()
    drop_tab_from_address()


def only(page) -> None:
    """Show one page and no menu: before sign-in, and until a temporary password is changed. (Without this the
    menu of the last signed-in user stayed in the sidebar after Sign out; its pages showed nothing, but the
    menu itself should go.)"""
    st.navigation([st.Page(page, title="Sign in", url_path="sign-in", default=True)], position="hidden").run()


def main() -> None:
    if "api" not in st.session_state:
        tab = address_tab()
        resumed = sessions.resume(cookies(), tab, sessions.STORE, lambda: Api(client_ip=client_ip()))
        if resumed is None:
            only(sign_in)
            return
        st.session_state["api"], st.session_state["tab"] = resumed, tab   # a refresh: this tab's own sign-in
    keep_tab_in_address()
    if st.session_state.get("must_change"):
        only(change_password)
        return
    api = st.session_state["api"]
    st.logo(LOGO, size="large", icon_image=LOGO_ICON)
    with st.sidebar:
        st.text(api.me.get("username", ""))                   # plain text: a name is never read as markdown
        st.badge(api.me.get("role", ""), icon=":material/badge:", color="blue")
        st.button("Sign out", on_click=sign_out, type="tertiary", icon=":material/logout:",
                  help="Ends this session; the token is revoked at once.")
    functions = {"home": views.home_page, "quality": views.quality_page, "site": views.site_page,
                 "map": views.map_page,
                 "workflow": views.workflow_page, "anomalies": views.anomalies_page, "security": views.security_page,
                 "sheets": views.sheet_page, "sitesheets": views.site_sheet_page, "files": views.file_page,
                 "guard": views.guard_page,
                 "audit": views.audit_page,
                 "admin": views.admin_page, "deletions": views.deletions_page}
    sections, menu = {}, {}
    for key in logic.pages_for(api.me.get("permissions")):
        page = st.Page(functions[key], title=logic.PAGES[key][0], url_path=key, icon=ICONS[key],
                       default=key == "home")                                # the first page after sign-in
        sections.setdefault(SECTIONS[key], []).append(page)
        menu[key] = page
    if not sections:
        st.info("Your role has no dashboard pages.", icon=":material/info:")
        return
    st.session_state[views.MENU] = menu                     # Home's tasks link to these pages (this session's only)
    st.navigation(sections).run()


main()
