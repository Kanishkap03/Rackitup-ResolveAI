import html
import json
import secrets
import altair as alt
import pandas as pd
import streamlit as st

from auth import (
    ALLOWED_THEMES,
    VALID_ROLES,
    can_assign_ticket,
    can_delete_ticket,
    can_manage_users,
    can_respond_to_ticket,
    can_update_status,
    can_view_analytics,
    can_view_complaint_intelligence,
)
from database import (
    ALLOWED_DEPARTMENTS,
    DEFAULT_SLA_POLICIES,
    SESSION_TTL_HOURS,
    SLA_PRIORITIES,
    authenticate_user,
    assign_ticket_for_user,
    bootstrap_admin,
    change_own_password,
    compute_sla_analytics,
    compute_tickets_fingerprint,
    count_duplicate_tickets_for_user,
    create_table,
    create_ticket_for_user,
    create_user_by_admin,
    create_user_session,
    delete_ticket_for_user,
    evaluate_ticket_sla,
    format_duration_compact,
    get_cached_complaint_intelligence,
    get_sla_policies,
    get_tickets_for_complaint_intelligence,
    get_tickets_for_user,
    get_unresolved_tickets_for_duplicate_check,
    get_user_by_id,
    has_admin_user,
    list_assignable_agents,
    list_users_for_admin,
    parse_utc_timestamp,
    register_customer,
    remove_duplicate_tickets_for_user,
    respond_to_ticket_for_user,
    revoke_user_session,
    save_complaint_intelligence_cache,
    save_resolution_recommendations_for_user,
    update_own_profile,
    update_own_theme,
    update_sla_policy_for_user,
    update_status_for_user,
    update_user_by_admin,
    validate_user_session,
)
from ai_engine import (
    analyze_complaint,
    analyze_complaint_intelligence,
    classify_category,
    detect_duplicate_complaints,
    generate_resolution_recommendations,
)


# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="ResolveAI | Support Workspace",
    page_icon="⚡",
    layout="wide",
    initial_sidebar_state="collapsed",
)

create_table()


# ==========================================
# SESSION STATE DEFAULTS
# ==========================================

if "nav_page" not in st.session_state:
    st.session_state["nav_page"] = "Tickets"

if "show_kpis" not in st.session_state:
    st.session_state["show_kpis"] = True

if "ticket_view_mode" not in st.session_state:
    st.session_state["ticket_view_mode"] = "Table"

if "selected_ticket_id" not in st.session_state:
    st.session_state["selected_ticket_id"] = None

if "sidebar_open" not in st.session_state:
    st.session_state["sidebar_open"] = True


SESSION_COOKIE_NAME = "resolveai_session"


@st.cache_resource
def get_session_cookie_component():
    """Register a minimal bidirectional component to set, clear, or read the session cookie."""
    return st.components.v2.component(
        "resolveai_session_cookie",
        js="""
        export default function(component) {
            const { data, setTriggerValue } = component;
            if (!data || !data.action) return;
            const isHttps = window.location.protocol === 'https:';
            const secure = isHttps ? '; Secure' : '';
            let crossOriginFrame = false;
            if (window.self !== window.top) {
                try {
                    crossOriginFrame = window.top.location.origin !== window.location.origin;
                } catch (e) {
                    crossOriginFrame = true;
                }
            }
            const sameSite = (isHttps && crossOriginFrame)
                ? '; SameSite=None; Partitioned'
                : '; SameSite=Lax';
            if (data.action === 'set' && data.token) {
                const maxAge = Number(data.max_age || 604800);
                document.cookie = 'resolveai_session=' + encodeURIComponent(data.token)
                    + '; Path=/' + sameSite + '; Max-Age=' + maxAge + secure;
            } else if (data.action === 'clear') {
                document.cookie = 'resolveai_session=; Path=/' + sameSite + '; Max-Age=0' + secure;
                if (sameSite !== '; SameSite=Lax') {
                    document.cookie = 'resolveai_session=; Path=/; SameSite=Lax; Max-Age=0' + secure;
                }
            } else if (data.action === 'read' && typeof setTriggerValue === 'function') {
                const nonce = String(data.nonce || '');
                if (!nonce) return;
                window.__resolveaiCookieReadNonces = window.__resolveaiCookieReadNonces || {};
                if (window.__resolveaiCookieReadNonces[nonce]) return;
                window.__resolveaiCookieReadNonces[nonce] = true;
                let token = '';
                const prefix = 'resolveai_session=';
                const parts = document.cookie ? document.cookie.split(/;\\s*/) : [];
                for (let i = 0; i < parts.length; i++) {
                    if (parts[i].startsWith(prefix)) {
                        try {
                            token = decodeURIComponent(parts[i].slice(prefix.length));
                        } catch (e) {
                            token = '';
                        }
                        break;
                    }
                }
                setTriggerValue('cookie', { nonce: nonce, token: token });
            }
        }
        """,
        isolate_styles=False,
    )


def sync_pending_session_cookie():
    """Flush any pending session cookie set/clear operation to the browser."""
    pending = st.session_state.pop("pending_cookie_sync", None)
    if pending:
        comp = get_session_cookie_component()
        comp(data=pending, key="session_cookie_sync")


def clear_auth_session():
    for key in (
        "auth_user_id",
        "auth_session_token",
        "cookie_read_nonce",
        "selected_ticket_id",
        "last_ticket_id",
        "last_analysis",
        "last_complaint",
        "nav_page",
        "pending_duplicate_dialog",
        "pending_duplicate_page",
        "intel_fallback_cache",
        "intel_force_retry",
    ):
        st.session_state.pop(key, None)


def logout_current_user():
    """Revoke server-side session, clear session state, and remove browser cookie."""
    cookie_token = st.context.cookies.get(SESSION_COOKIE_NAME)
    raw_token = (
        st.session_state.get("auth_session_token")
        or (cookie_token if isinstance(cookie_token, str) else None)
    )
    if raw_token:
        revoke_user_session(raw_token)
    clear_auth_session()
    st.session_state["cookie_read_completed"] = True
    st.session_state["pending_cookie_sync"] = {"action": "clear"}


def _establish_user_session(user_id: int):
    """Create a backend session token and schedule browser cookie persistence."""
    token = create_user_session(user_id, ttl_hours=SESSION_TTL_HOURS)
    clear_auth_session()
    st.session_state["auth_user_id"] = int(user_id)
    st.session_state["auth_session_token"] = token
    st.session_state["cookie_read_completed"] = True
    st.session_state["pending_cookie_sync"] = {
        "action": "set",
        "token": token,
        "max_age": SESSION_TTL_HOURS * 3600,
    }


def _resolve_active_user():
    """Resolve the active user exclusively via server-side session token validation."""
    uid = st.session_state.get("auth_user_id")
    sess_token = st.session_state.get("auth_session_token")

    if uid is not None:
        if sess_token:
            user = validate_user_session(sess_token)
            if user and user["id"] == int(uid):
                return user
        # Missing or invalid session token: clear auth state and force re-login
        logout_current_user()
        return None

    cookie_token = st.context.cookies.get(SESSION_COOKIE_NAME)
    if isinstance(cookie_token, str) and cookie_token:
        user = validate_user_session(cookie_token)
        if user:
            st.session_state["auth_user_id"] = user["id"]
            st.session_state["auth_session_token"] = cookie_token
            st.session_state["cookie_read_completed"] = True
            return user
        clear_auth_session()
        st.session_state["cookie_read_completed"] = True
        if "pending_cookie_sync" not in st.session_state:
            st.session_state["pending_cookie_sync"] = {"action": "clear"}
    return None


def _hydrate_session_from_browser_cookie() -> bool:
    """Attempt a one-time client-side cookie read when server context lacked the cookie.

    Returns True while waiting for the browser trigger response (caller stops before
    rendering the login screen), or False when restoration finished or was skipped.
    """
    if st.session_state.get("auth_user_id") is not None:
        return False
    if st.session_state.get("cookie_read_completed"):
        return False
    if st.session_state.get("pending_cookie_sync"):
        return False

    nonce = st.session_state.get("cookie_read_nonce")
    if not nonce:
        nonce = secrets.token_urlsafe(12)
        st.session_state["cookie_read_nonce"] = nonce

    comp = get_session_cookie_component()
    result = comp(
        data={"action": "read", "nonce": nonce},
        key="session_cookie_read",
        on_cookie_change=lambda: None,
    )

    payload = result.get("cookie")
    if payload is None or not isinstance(payload, dict) or payload.get("nonce") != nonce:
        return True

    st.session_state["cookie_read_completed"] = True
    st.session_state.pop("cookie_read_nonce", None)

    raw_token = payload.get("token")
    if isinstance(raw_token, str) and raw_token:
        user = validate_user_session(raw_token)
        if user:
            st.session_state["auth_user_id"] = int(user["id"])
            st.session_state["auth_session_token"] = raw_token
            st.rerun()
        clear_auth_session()
        st.session_state["cookie_read_completed"] = True
        st.session_state["pending_cookie_sync"] = {"action": "clear"}

    return False


_preloaded_user = _resolve_active_user()
active_theme = (
    _preloaded_user.get("theme_preference", "System Default")
    if _preloaded_user
    else "System Default"
)
if active_theme not in ALLOWED_THEMES:
    active_theme = "System Default"


# ==========================================
# DESIGN SYSTEM CSS (LIGHT / DARK / SYSTEM)
# ==========================================

_LIGHT_THEME_VARS = """
    --bg-canvas: #FFFFFF;
    --bg-surface: #FFFFFF;
    --bg-subtle: #F8F9FA;
    --bg-thead: #FAFAFA;
    --bg-hover: #F3F4F6;
    --bg-selected: #FEFCE8;
    --bg-input: #FFFFFF;
    --border-hairline: #EAECEF;
    --border-row: #F3F4F6;
    --border-input: #E5E7EB;
    --border-hover: #D1D5DB;
    --text-primary: #000000;
    --text-body: #111827;
    --text-secondary: #374151;
    --text-muted: #4B5563;
    --accent-yellow: #FACC15;
    --accent-yellow-hover: #EAB308;
    --btn-outline-bg: #FFFFFF;
    --btn-outline-text: #374151;
    --btn-dark-bg: #111827;
    --btn-dark-hover: #1F2937;
    --btn-dark-text: #FFFFFF;
    --avatar-topbar-bg: #111827;
    --avatar-topbar-text: #FFFFFF;
    --box-reply-bg: #FFFBEB;
    --box-reply-border: #FDE68A;
    --box-reply-title: #92400E;
    --box-official-bg: #ECFDF5;
    --box-official-border: #A7F3D0;
    --box-official-title: #047857;
    --pill-open-bg: #E0F2FE; --pill-open-fg: #0369A1; --pill-open-bd: #BAE6FD;
    --pill-prog-bg: #FEF3C7; --pill-prog-fg: #B45309; --pill-prog-bd: #FDE68A;
    --pill-res-bg: #DCFCE7;  --pill-res-fg: #15803D;  --pill-res-bd: #BBF7D0;
    --pill-pos-bg: #ECFDF5;  --pill-pos-fg: #047857;  --pill-pos-bd: #A7F3D0;
    --pill-neu-bg: #F8FAFC;  --pill-neu-fg: #475569;  --pill-neu-bd: #E2E8F0;
    --pill-neg-bg: #FEF2F2;  --pill-neg-fg: #B91C1C;  --pill-neg-bd: #FECACA;
    --trend-up: #059669;
    --trend-warn: #D97706;
    --trend-danger: #E11D48;
    --prio-crit: #B91C1C;
    --prio-high: #EF4444;
    --prio-med: #2563EB;
    --prio-low: #6B7280;
    --shadow-sm: rgba(17, 24, 39, 0.04);
"""

_DARK_THEME_VARS = """
    --bg-canvas: #0F172A;
    --bg-surface: #1E293B;
    --bg-subtle: #162032;
    --bg-thead: #162032;
    --bg-hover: #273549;
    --bg-selected: #2D2A18;
    --bg-input: #1E293B;
    --border-hairline: #334155;
    --border-row: #253247;
    --border-input: #334155;
    --border-hover: #475569;
    --text-primary: #FFFFFF;
    --text-body: #F3F4F6;
    --text-secondary: #E5E7EB;
    --text-muted: #CBD5E1;
    --accent-yellow: #FACC15;
    --accent-yellow-hover: #EAB308;
    --btn-outline-bg: #1E293B;
    --btn-outline-text: #E2E8F0;
    --btn-dark-bg: #FACC15;
    --btn-dark-hover: #EAB308;
    --btn-dark-text: #111827;
    --avatar-topbar-bg: #FACC15;
    --avatar-topbar-text: #111827;
    --box-reply-bg: #2B2412;
    --box-reply-border: #854D0E;
    --box-reply-title: #FDE047;
    --box-official-bg: #0D2B24;
    --box-official-border: #065F46;
    --box-official-title: #34D399;
    --pill-open-bg: #0C4A6E; --pill-open-fg: #7DD3FC; --pill-open-bd: #0369A1;
    --pill-prog-bg: #451A03; --pill-prog-fg: #FCD34D; --pill-prog-bd: #92400E;
    --pill-res-bg: #064E3B;  --pill-res-fg: #6EE7B7;  --pill-res-bd: #047857;
    --pill-pos-bg: #064E3B;  --pill-pos-fg: #6EE7B7;  --pill-pos-bd: #047857;
    --pill-neu-bg: #1E293B;  --pill-neu-fg: #CBD5E1;  --pill-neu-bd: #475569;
    --pill-neg-bg: #450A0A;  --pill-neg-fg: #FCA5A5;  --pill-neg-bd: #991B1B;
    --trend-up: #34D399;
    --trend-warn: #FBBF24;
    --trend-danger: #FB7185;
    --prio-crit: #F87171;
    --prio-high: #FCA5A5;
    --prio-med: #60A5FA;
    --prio-low: #CBD5E1;
    --shadow-sm: rgba(0, 0, 0, 0.25);
"""

if active_theme == "Dark Mode":
    _theme_vars_css = f":root {{\n{_DARK_THEME_VARS}\n}}\nhtml, body, .stApp {{ color-scheme: dark; }}"
elif active_theme == "Light Mode":
    _theme_vars_css = f":root {{\n{_LIGHT_THEME_VARS}\n}}\nhtml, body, .stApp {{ color-scheme: light; }}"
else:
    _theme_vars_css = (
        f":root {{\n{_LIGHT_THEME_VARS}\n}}\n"
        f"html, body, .stApp {{ color-scheme: light; }}\n"
        f"@media (prefers-color-scheme: dark) {{\n"
        f":root {{\n{_DARK_THEME_VARS}\n}}\n"
        f"html, body, .stApp {{ color-scheme: dark; }}\n"
        f"}}"
    )

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');

__THEME_VARS__

/* Global font & canvas surface (scoped to root containers so nested widgets keep their own surface) */
html, body, .stApp {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif !important;
}

html, body, .stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
    background-color: var(--bg-canvas) !important;
    color: var(--text-primary) !important;
}

h1, h2, h3, h4, h5, h6,
[data-testid="stMarkdownContainer"] h1,
[data-testid="stMarkdownContainer"] h2,
[data-testid="stMarkdownContainer"] h3,
[data-testid="stMarkdownContainer"] h4,
[data-testid="stMarkdownContainer"] p,
[data-testid="stMarkdownContainer"] li,
[data-testid="stMarkdownContainer"] strong,
[data-testid="stMarkdownContainer"] code,
[data-testid="stWidgetLabel"] label,
[data-testid="stWidgetLabel"] p,
[data-testid="stRadio"] label,
[data-testid="stRadio"] p,
[data-testid="stCheckbox"] label,
[data-testid="stCheckbox"] label p,
[data-testid="stCheckbox"] label span,
[data-testid="stToggle"] label,
[data-testid="stToggle"] label p,
[data-testid="stToggle"] label span,
[data-testid="stSpinner"] p {
    color: var(--text-primary) !important;
}

[data-testid="stMarkdownContainer"] a {
    color: var(--accent-yellow-hover) !important;
}

button [data-testid="stMarkdownContainer"] p,
button [data-testid="stMarkdownContainer"] span,
button span[data-testid="stIconMaterial"] {
    color: inherit !important;
}

[data-testid="stToast"] {
    background-color: var(--bg-surface) !important;
    color: var(--text-primary) !important;
    border: 1px solid var(--border-hairline) !important;
    box-shadow: 0 4px 12px var(--shadow-sm) !important;
}

[data-testid="stToast"] p,
[data-testid="stToast"] span {
    color: var(--text-primary) !important;
}

[data-testid="stToast"] button svg {
    color: var(--text-secondary) !important;
    fill: currentColor !important;
}

[data-testid="stCaptionContainer"] p {
    color: var(--text-secondary) !important;
}

[data-testid="stMetricLabel"] p {
    color: var(--text-secondary) !important;
}

[data-testid="stMetricValue"] div {
    color: var(--text-primary) !important;
}

[data-testid="stMetricDelta"],
[data-testid="stMetricDelta"] div,
[data-testid="stMetricDelta"] svg {
    color: var(--text-secondary) !important;
    fill: currentColor !important;
}

[data-testid="stTooltipIcon"] svg,
[data-testid="stTooltipHoverTarget"] svg {
    color: var(--text-muted) !important;
    fill: currentColor !important;
}

[data-testid="stAlert"] {
    background-color: var(--bg-subtle) !important;
    border: 1px solid var(--border-hairline) !important;
    color: var(--text-primary) !important;
}

[data-testid="stAlert"] p,
[data-testid="stAlert"] li,
[data-testid="stAlert"] strong,
[data-testid="stAlert"] span {
    color: var(--text-primary) !important;
}

[data-testid="stForm"] {
    border-color: var(--border-hairline) !important;
}

.stTextInput input:disabled,
.stTextArea textarea:disabled,
.stNumberInput input:disabled {
    background-color: var(--bg-subtle) !important;
    color: var(--text-secondary) !important;
    -webkit-text-fill-color: var(--text-secondary) !important;
}

/* Dialogs, Popovers, Tooltips & Vega Chart Tooltips */
[data-testid="stDialog"] > div > div,
[data-testid="stDialog"] div[role="dialog"],
[data-testid="stDialog"] header,
[data-baseweb="popover"] > div,
[data-baseweb="menu"],
ul[role="listbox"] {
    background-color: var(--bg-surface) !important;
    color: var(--text-primary) !important;
    border-color: var(--border-hairline) !important;
}

[data-testid="stDialog"] header *,
[data-testid="stDialog"] button[aria-label="Close"] svg {
    color: var(--text-secondary) !important;
    fill: currentColor !important;
}

[data-baseweb="tooltip"],
[data-baseweb="tooltip"] > div,
[role="tooltip"],
[role="tooltip"] > div {
    background-color: var(--bg-surface) !important;
    color: var(--text-primary) !important;
    border: 1px solid var(--border-hairline) !important;
    box-shadow: 0 4px 12px var(--shadow-sm) !important;
}

[data-baseweb="tooltip"] *,
[role="tooltip"] * {
    color: var(--text-primary) !important;
}

ul[role="listbox"] li,
[data-baseweb="menu"] li {
    background-color: var(--bg-surface) !important;
    color: var(--text-primary) !important;
}

ul[role="listbox"] li *,
[data-baseweb="menu"] li * {
    color: var(--text-primary) !important;
}

ul[role="listbox"] li:hover,
ul[role="listbox"] li[aria-selected="true"],
[data-baseweb="menu"] li:hover,
[data-baseweb="menu"] li[aria-selected="true"] {
    background-color: var(--bg-hover) !important;
    color: var(--text-primary) !important;
}

#vg-tooltip-element,
.vg-tooltip {
    background-color: var(--bg-surface) !important;
    color: var(--text-primary) !important;
    border: 1px solid var(--border-hairline) !important;
    box-shadow: 0 4px 12px var(--shadow-sm) !important;
}

#vg-tooltip-element td.key,
.vg-tooltip td.key {
    color: var(--text-secondary) !important;
}

#vg-tooltip-element td.value,
.vg-tooltip td.value {
    color: var(--text-primary) !important;
}

[data-testid="stVegaLiteChart"] svg.marks .role-axis-label text,
[data-testid="stVegaLiteChart"] svg.marks .role-axis-title text,
[data-testid="stVegaLiteChart"] svg.marks .role-legend-label text,
[data-testid="stVegaLiteChart"] svg.marks .role-legend-title text,
[data-testid="stVegaLiteChart"] svg.marks .role-title-text text {
    fill: var(--text-secondary) !important;
}

[data-testid="stVegaLiteChart"] svg.marks .role-axis-grid path,
[data-testid="stVegaLiteChart"] svg.marks .role-axis-domain path,
[data-testid="stVegaLiteChart"] svg.marks .role-axis-tick path {
    stroke: var(--border-hairline) !important;
}

/* Tabs */
[data-testid="stTabs"] button {
    color: var(--text-secondary) !important;
}
[data-testid="stTabs"] button[aria-selected="true"] {
    color: var(--text-primary) !important;
}

/* Hide default Streamlit chrome */
[data-testid="stHeader"],
[data-testid="stToolbar"],
[data-testid="stSidebar"],
[data-testid="collapsedControl"],
#MainMenu,
footer {
    display: none !important;
}

.block-container {
    max-width: 100% !important;
    padding: 0.75rem 1.75rem 2.5rem 0.9rem !important;
    transition: padding 0.2s ease;
}

/* ChatGPT-Style Expandable Sidebar */
[data-testid="stColumn"] {
    transition: width 0.2s ease, flex 0.2s ease;
}

.st-key-left_rail {
    background-color: var(--bg-subtle);
    border: 1px solid var(--border-hairline);
    border-radius: 12px;
    padding: 0.75rem 0.65rem;
    min-height: 92vh;
    transition: all 0.2s ease;
}

.st-key-left_rail_collapsed {
    background-color: var(--bg-subtle);
    border: 1px solid var(--border-hairline);
    border-radius: 12px;
    padding: 0.75rem 0.35rem;
    min-height: 92vh;
    align-items: center;
    transition: all 0.2s ease;
}

.rail-logo {
    width: 32px;
    height: 32px;
    border-radius: 8px;
    background: var(--accent-yellow);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    box-shadow: 0 1px 2px rgba(17, 24, 39, 0.08);
}

.sidebar-brand-title {
    font-size: 15px;
    font-weight: 700;
    color: var(--text-primary);
    letter-spacing: -0.02em;
    line-height: 1.1;
}

.sidebar-brand-sub {
    font-size: 11px;
    color: var(--text-secondary);
    line-height: 1.1;
}

.rail-divider {
    width: 100%;
    height: 1px;
    background: var(--border-hairline);
    margin: 8px 0;
}

.sidebar-section-label {
    font-size: 10.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted);
    padding: 4px 8px 4px 8px;
}

.st-key-left_rail button {
    width: 100% !important;
    height: 38px !important;
    min-height: 38px !important;
    padding: 0 10px !important;
    border-radius: 8px !important;
    display: flex !important;
    align-items: center !important;
    justify-content: flex-start !important;
    gap: 10px !important;
    margin: 2px 0 !important;
    font-size: 13.5px !important;
    font-weight: 500 !important;
    box-shadow: none !important;
    transition: background-color 0.15s ease, color 0.15s ease, border-color 0.15s ease !important;
}

.st-key-left_rail button[kind="secondary"] {
    background: transparent !important;
    border: 1px solid transparent !important;
    color: var(--text-body) !important;
}

.st-key-left_rail button[kind="secondary"]:hover {
    background: var(--bg-hover) !important;
    color: var(--text-primary) !important;
}

.st-key-left_rail button[kind="primary"],
.st-key-left_rail_collapsed button[kind="primary"],
.st-key-left_rail button[kind="primary"]:hover,
.st-key-left_rail_collapsed button[kind="primary"]:hover,
.st-key-left_rail button[kind="primary"]:focus,
.st-key-left_rail_collapsed button[kind="primary"]:focus {
    background: var(--bg-surface) !important;
    border: 1px solid var(--border-hairline) !important;
    color: var(--text-primary) !important;
    font-weight: 600 !important;
    box-shadow: 0 1px 2px var(--shadow-sm) !important;
}

.st-key-left_rail button[kind="primary"]:hover,
.st-key-left_rail_collapsed button[kind="primary"]:hover {
    background: var(--bg-hover) !important;
    border-color: var(--border-hover) !important;
}

.st-key-left_rail_collapsed .rail-divider {
    width: 24px;
    margin: 6px auto;
}

.st-key-left_rail_collapsed .rail-logo {
    margin: 4px auto;
}

.st-key-left_rail_collapsed button {
    width: 38px !important;
    height: 38px !important;
    min-height: 38px !important;
    padding: 0 !important;
    margin: 2px auto !important;
    border-radius: 8px !important;
    display: flex !important;
    align-items: center !important;
    justify-content: center !important;
    gap: 0 !important;
    font-size: 16px !important;
    box-shadow: none !important;
    transition: background-color 0.15s ease, color 0.15s ease, border-color 0.15s ease !important;
}

.st-key-left_rail_collapsed button[kind="secondary"] {
    background: transparent !important;
    border: 1px solid transparent !important;
    color: var(--text-body) !important;
}

.st-key-left_rail_collapsed button[kind="secondary"]:hover {
    background: var(--bg-hover) !important;
    color: var(--text-primary) !important;
}

.sidebar-user-chip {
    display: flex;
    align-items: center;
    gap: 9px;
    padding: 8px 8px;
    border-radius: 9px;
    background: var(--bg-surface);
    border: 1px solid var(--border-hairline);
    margin-bottom: 6px;
}

.sidebar-user-name {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--text-primary);
    line-height: 1.2;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
}

.sidebar-user-role {
    font-size: 11px;
    color: var(--text-secondary);
    line-height: 1.2;
}

/* Unified Top-Left Sidebar Toggle Button (Expanded + Collapsed) */
.st-key-sidebar_toggle_btn button,
.st-key-sidebar_collapse_btn button {
    width: 34px !important;
    height: 34px !important;
    min-height: 34px !important;
    padding: 0 !important;
    margin: 0 !important;
    border-radius: 8px !important;
    background: var(--btn-outline-bg) !important;
    border: 1px solid var(--border-input) !important;
    color: var(--btn-outline-text) !important;
    font-size: 15px !important;
    line-height: 1 !important;
    display: inline-flex !important;
    align-items: center !important;
    justify-content: center !important;
    box-shadow: 0 1px 2px rgba(17, 24, 39, 0.02) !important;
    transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease !important;
}

.st-key-sidebar_toggle_btn button:hover,
.st-key-sidebar_collapse_btn button:hover {
    background: var(--bg-hover) !important;
    border-color: var(--border-hover) !important;
    color: var(--text-primary) !important;
}

.topbar-wrap {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 2px 0 10px 0;
    margin-bottom: 14px;
}

.topbar-divider {
    height: 1px;
    background: var(--border-hairline);
    margin: 4px 0 16px 0;
}

@media (max-width: 768px) {
    .block-container {
        padding: 0.5rem 0.75rem 2rem 0.75rem !important;
    }

    .st-key-left_rail {
        min-height: auto !important;
        padding: 0.6rem !important;
        margin-bottom: 0.75rem !important;
    }

    .st-key-left_rail_collapsed {
        min-height: auto !important;
        flex-direction: row !important;
        flex-wrap: wrap !important;
        justify-content: center !important;
        gap: 6px !important;
        padding: 0.5rem !important;
        margin-bottom: 0.75rem !important;
    }

    .st-key-left_rail_collapsed .rail-divider {
        width: 1px !important;
        height: 22px !important;
        margin: 0 4px !important;
    }

    .st-key-left_rail_collapsed .rail-logo,
    .st-key-left_rail_collapsed button {
        margin: 0 !important;
    }

    .topbar-wrap {
        flex-wrap: wrap;
        gap: 8px;
    }
}

.topbar-left {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 13px;
    color: var(--text-secondary);
}

.topbar-crumb-muted {
    color: var(--text-secondary);
    font-weight: 500;
}

.topbar-crumb-sep {
    color: var(--text-muted);
    font-size: 12px;
}

.topbar-crumb-active {
    color: var(--text-primary);
    font-weight: 600;
}

.topbar-right {
    display: flex;
    align-items: center;
    gap: 10px;
}

.topbar-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    background: var(--bg-subtle);
    border: 1px solid var(--border-hairline);
    font-size: 12px;
    font-weight: 500;
    color: var(--text-secondary);
}

.topbar-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #10B981;
}

.topbar-avatar {
    width: 30px;
    height: 30px;
    border-radius: 50%;
    background: var(--avatar-topbar-bg);
    color: var(--avatar-topbar-text);
    font-size: 12px;
    font-weight: 600;
    display: inline-flex;
    align-items: center;
    justify-content: center;
}

/* Page Title */
.page-title {
    font-size: 25px;
    font-weight: 700;
    color: var(--text-primary);
    letter-spacing: -0.025em;
    line-height: 1.2;
    margin: 0;
}

.page-subtitle {
    font-size: 13px;
    color: var(--text-secondary);
    margin-top: 3px;
}

/* Primary Yellow CTA Buttons */
.st-key-new_ticket_btn button,
.st-key-submit_page_btn button,
.st-key-dialog_submit_btn button,
.stFormSubmitButton button[kind="primaryFormSubmit"],
.stFormSubmitButton button {
    background-color: var(--accent-yellow) !important;
    color: #111827 !important;
    border: 1px solid #EAB308 !important;
    border-radius: 8px !important;
    font-weight: 600 !important;
    font-size: 13px !important;
    min-height: 36px !important;
    height: 36px !important;
    padding: 0 14px !important;
    box-shadow: 0 1px 2px rgba(17, 24, 39, 0.05) !important;
}

.st-key-new_ticket_btn button:hover,
.st-key-submit_page_btn button:hover,
.st-key-dialog_submit_btn button:hover,
.stFormSubmitButton button:hover,
.st-key-new_ticket_btn button:focus,
.st-key-submit_page_btn button:focus,
.st-key-dialog_submit_btn button:focus,
.stFormSubmitButton button:focus {
    background-color: var(--accent-yellow-hover) !important;
    color: #111827 !important;
    border-color: #CA8A04 !important;
}

/* Secondary / Outline Buttons */
.stButton button[kind="secondary"],
.stDownloadButton button {
    background-color: var(--btn-outline-bg) !important;
    color: var(--btn-outline-text) !important;
    border: 1px solid var(--border-input) !important;
    border-radius: 8px !important;
    font-weight: 500 !important;
    font-size: 13px !important;
    min-height: 36px !important;
    height: 36px !important;
    padding: 0 12px !important;
    box-shadow: 0 1px 2px rgba(17, 24, 39, 0.02) !important;
}

.stButton button[kind="secondary"]:hover,
.stDownloadButton button:hover {
    background-color: var(--bg-hover) !important;
    border-color: var(--border-hover) !important;
    color: var(--text-primary) !important;
}

/* Dark / Primary Action Button in Inspector & Settings */
.st-key-save_status_btn button,
.stButton button[kind="primary"] {
    background-color: var(--btn-dark-bg) !important;
    color: var(--btn-dark-text) !important;
    border: 1px solid var(--btn-dark-bg) !important;
    border-radius: 8px !important;
    font-weight: 600 !important;
    font-size: 13px !important;
    min-height: 36px !important;
    height: 36px !important;
}

.st-key-save_status_btn button:hover,
.stButton button[kind="primary"]:hover,
.st-key-save_status_btn button:focus,
.stButton button[kind="primary"]:focus {
    background-color: var(--btn-dark-hover) !important;
    color: var(--btn-dark-text) !important;
    border-color: var(--btn-dark-hover) !important;
}

/* Inputs & Selectboxes */
.stTextInput div[data-baseweb="input"],
.stTextInput div[data-baseweb="base-input"],
.stNumberInput div[data-baseweb="input"],
.stNumberInput div[data-baseweb="base-input"],
.stTextArea div[data-baseweb="textarea"],
.stTextArea div[data-baseweb="base-input"],
.stTextInput input,
.stNumberInput input,
.stTextArea textarea {
    background-color: var(--bg-input) !important;
    color: var(--text-primary) !important;
    caret-color: var(--text-primary) !important;
    border-color: var(--border-input) !important;
}

.stTextInput input,
.stNumberInput input,
.stTextArea textarea {
    border: 1px solid var(--border-input) !important;
    border-radius: 8px !important;
    font-size: 13px !important;
}

.stTextInput input:-webkit-autofill,
.stTextInput input:-webkit-autofill:hover,
.stTextInput input:-webkit-autofill:focus {
    -webkit-text-fill-color: var(--text-primary) !important;
    -webkit-box-shadow: 0 0 0 1000px var(--bg-input) inset !important;
    transition: background-color 5000s ease-in-out 0s;
}

[data-testid="stTextInput"] button,
[data-testid="stNumberInput"] button,
[data-testid="stNumberInputStepDown"],
[data-testid="stNumberInputStepUp"] {
    background-color: transparent !important;
    color: var(--text-secondary) !important;
    border-color: var(--border-input) !important;
}

[data-testid="stTextInput"] button svg,
[data-testid="stNumberInput"] button svg {
    color: var(--text-secondary) !important;
    fill: currentColor !important;
}

.stTextInput input {
    min-height: 38px !important;
    height: 38px !important;
}

.stTextInput input::placeholder,
.stTextArea textarea::placeholder {
    color: var(--text-muted) !important;
    opacity: 1 !important;
}

.stTextInput input:focus,
.stTextArea textarea:focus {
    border-color: var(--accent-yellow) !important;
    box-shadow: 0 0 0 2px rgba(250, 204, 21, 0.25) !important;
}

[data-testid="stSelectbox"] div[data-baseweb="select"] > div {
    background-color: var(--bg-input) !important;
    border: 1px solid var(--border-input) !important;
    border-radius: 8px !important;
    min-height: 38px !important;
    font-size: 13px !important;
    color: var(--text-primary) !important;
}

[data-testid="stSelectbox"] div[data-baseweb="select"][aria-disabled="true"] > div {
    background-color: var(--bg-subtle) !important;
    color: var(--text-secondary) !important;
}

[data-testid="stSelectbox"] div[data-baseweb="select"] input,
[data-testid="stSelectbox"] div[data-baseweb="select"] div,
[data-testid="stSelectbox"] div[data-baseweb="select"] span,
[data-testid="stSelectbox"] div[data-baseweb="select"] svg {
    color: var(--text-primary) !important;
    fill: var(--text-secondary) !important;
}

[data-testid="stSelectbox"] div[data-baseweb="select"][aria-disabled="true"] span,
[data-testid="stSelectbox"] div[data-baseweb="select"][aria-disabled="true"] div {
    color: var(--text-secondary) !important;
}

/* Segmented Control */
[data-testid="stSegmentedControl"] {
    background-color: var(--bg-hover) !important;
    border-radius: 8px !important;
    padding: 2px !important;
}

[data-testid="stSegmentedControl"] button {
    color: var(--text-secondary) !important;
}

[data-testid="stSegmentedControl"] button[aria-checked="true"],
[data-testid="stSegmentedControl"] button[aria-pressed="true"] {
    background-color: var(--bg-surface) !important;
    color: var(--text-primary) !important;
}

/* Nested KPI Card (Reference Match) */
.kpi-outer {
    background: var(--bg-subtle);
    border: 1px solid var(--border-hairline);
    border-radius: 12px;
    padding: 4px;
    margin-bottom: 14px;
}

.kpi-head {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 10px 7px 10px;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--text-secondary);
}

.kpi-inner {
    background: var(--bg-surface);
    border: 1px solid var(--border-hairline);
    border-radius: 9px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(17, 24, 39, 0.025);
}

.kpi-value {
    font-size: 28px;
    font-weight: 700;
    color: var(--text-primary);
    letter-spacing: -0.025em;
    line-height: 1.15;
}

.kpi-sub {
    margin-top: 7px;
    font-size: 12px;
    color: var(--text-secondary);
    display: flex;
    align-items: center;
    gap: 5px;
}

.kpi-trend-up {
    color: var(--trend-up);
    font-weight: 600;
}

.kpi-trend-warn {
    color: var(--trend-warn);
    font-weight: 600;
}

.kpi-trend-danger {
    color: var(--trend-danger);
    font-weight: 600;
}

.kpi-trend-neutral {
    color: var(--text-secondary);
    font-weight: 500;
}

/* Tickets Data Table */
.tickets-table-wrap {
    border: 1px solid var(--border-hairline);
    border-radius: 10px;
    background: var(--bg-surface);
    overflow-x: auto;
    margin-top: 6px;
}

.tickets-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
    text-align: left;
}

.tickets-table thead th {
    background: var(--bg-thead);
    color: var(--text-secondary);
    font-weight: 500;
    font-size: 12px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border-hairline);
    white-space: nowrap;
}

.tickets-table tbody tr {
    border-bottom: 1px solid var(--border-row);
    transition: background-color 0.12s ease;
}

.tickets-table tbody tr:last-child {
    border-bottom: none;
}

.tickets-table tbody tr:hover {
    background-color: var(--bg-hover);
}

.tickets-table tbody tr.row-selected {
    background-color: var(--bg-selected);
}

.tickets-table tbody td {
    padding: 11px 14px;
    vertical-align: middle;
    color: var(--text-primary);
    white-space: nowrap;
}

.td-id {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 12px;
    color: var(--text-secondary) !important;
    font-weight: 500;
}

.td-subject {
    max-width: 360px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-weight: 500;
    color: var(--text-primary);
}

/* Badges & Pills */
.pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 11.5px;
    font-weight: 500;
    line-height: 1.3;
    border: 1px solid transparent;
}

.pill-status-open {
    background: var(--pill-open-bg);
    color: var(--pill-open-fg);
    border-color: var(--pill-open-bd);
}

.pill-status-progress {
    background: var(--pill-prog-bg);
    color: var(--pill-prog-fg);
    border-color: var(--pill-prog-bd);
}

.pill-status-resolved {
    background: var(--pill-res-bg);
    color: var(--pill-res-fg);
    border-color: var(--pill-res-bd);
}

.pill-health-pos {
    background: var(--pill-pos-bg);
    color: var(--pill-pos-fg);
    border-color: var(--pill-pos-bd);
}

.pill-health-neu {
    background: var(--pill-neu-bg);
    color: var(--pill-neu-fg);
    border-color: var(--pill-neu-bd);
}

.pill-health-neg {
    background: var(--pill-neg-bg);
    color: var(--pill-neg-fg);
    border-color: var(--pill-neg-bd);
}

.pill-sla-ok {
    background: var(--pill-pos-bg);
    color: var(--pill-pos-fg);
    border-color: var(--pill-pos-bd);
}

.pill-sla-warn {
    background: var(--pill-prog-bg);
    color: var(--pill-prog-fg);
    border-color: var(--pill-prog-bd);
}

.pill-sla-overdue {
    background: var(--pill-neg-bg);
    color: var(--pill-neg-fg);
    border-color: var(--pill-neg-bd);
    font-weight: 600;
}

.pill-escalated {
    background: #991B1B;
    color: #FFFFFF;
    border-color: #7F1D1D;
    font-weight: 700;
}

.sla-banner {
    border-radius: 10px;
    padding: 10px 14px;
    margin-top: 8px;
    margin-bottom: 6px;
    font-size: 12.5px;
    line-height: 1.45;
    border: 1px solid var(--border-hairline);
    background: var(--bg-subtle);
    color: var(--text-primary);
}

.sla-banner-overdue {
    background: var(--pill-neg-bg);
    border-color: var(--pill-neg-bd);
    color: var(--pill-neg-fg);
}

.sla-banner-warn {
    background: var(--pill-prog-bg);
    border-color: var(--pill-prog-bd);
    color: var(--pill-prog-fg);
}

.sla-banner-ok {
    background: var(--pill-pos-bg);
    border-color: var(--pill-pos-bd);
    color: var(--pill-pos-fg);
}

.sla-meta-row {
    display: flex;
    flex-wrap: wrap;
    gap: 14px;
    margin-top: 6px;
    font-size: 12px;
    color: var(--text-secondary);
}

.priority-cell {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-weight: 500;
    font-size: 12.5px;
}

.prio-crit { color: var(--prio-crit); font-weight: 800; }
.prio-high { color: var(--prio-high); font-weight: 700; }
.prio-med  { color: var(--prio-med); font-weight: 700; }
.prio-low  { color: var(--prio-low); font-weight: 700; }

.avatar-cell {
    display: inline-flex;
    align-items: center;
    gap: 8px;
}

.avatar-circle {
    width: 22px;
    height: 22px;
    border-radius: 50%;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 10.5px;
    font-weight: 600;
    flex-shrink: 0;
}

.cat-cell {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text-body);
    font-weight: 500;
    font-size: 12.5px;
}

.date-cell {
    color: var(--text-secondary) !important;
    font-size: 12px !important;
}

/* Board Cards */
.board-col-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 10px 12px;
    background: var(--bg-subtle);
    border: 1px solid var(--border-hairline);
    border-radius: 10px;
    margin-bottom: 10px;
    font-size: 13px;
    font-weight: 600;
    color: var(--text-primary);
}

.board-count {
    background: var(--bg-surface);
    border: 1px solid var(--border-hairline);
    border-radius: 999px;
    padding: 1px 8px;
    font-size: 11.5px;
    color: var(--text-secondary);
}

.board-card {
    background: var(--bg-surface);
    border: 1px solid var(--border-hairline);
    border-radius: 10px;
    padding: 12px 14px;
    margin-bottom: 8px;
    box-shadow: 0 1px 2px rgba(17, 24, 39, 0.02);
    transition: background-color 0.12s ease, border-color 0.12s ease;
}

.board-card[data-ticket-id]:hover {
    background-color: var(--bg-hover);
    border-color: var(--border-hover);
    cursor: pointer;
}

.board-card.card-selected {
    background-color: var(--bg-selected);
    border-color: var(--accent-yellow-hover);
}

.tickets-table tbody tr[data-ticket-id] {
    cursor: pointer;
}

.board-card-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 7px;
}

.board-card-title {
    font-size: 13px;
    font-weight: 600;
    color: var(--text-primary);
    line-height: 1.35;
    margin-bottom: 10px;
}

.board-card-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 12px;
    color: var(--text-secondary);
}

/* Inspector & Containers */
[data-testid="stVerticalBlockBorderWrapper"] {
    background-color: var(--bg-surface) !important;
    border-color: var(--border-hairline) !important;
    border-radius: 12px !important;
}

.inspector-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--border-hairline);
    margin-bottom: 12px;
}

.inspector-box {
    background: var(--bg-subtle);
    border: 1px solid var(--border-hairline);
    border-radius: 9px;
    padding: 12px 14px;
    font-size: 13px;
    line-height: 1.55;
    color: var(--text-body);
}

.inspector-box-reply {
    background: var(--box-reply-bg);
    border-color: var(--box-reply-border);
}

.inspector-box-reply .inspector-box-title {
    color: var(--box-reply-title);
}

.inspector-box-official {
    background: var(--box-official-bg);
    border-color: var(--box-official-border);
}

.inspector-box-official .inspector-box-title {
    color: var(--box-official-title);
}

.inspector-box-title {
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-secondary);
    margin-bottom: 6px;
}

hr {
    border-color: var(--border-hairline) !important;
}
</style>
""".replace("__THEME_VARS__", _theme_vars_css), unsafe_allow_html=True)


# ==========================================
# DATA & FORMATTING HELPERS
# ==========================================

AVATAR_PALETTES = [
    ("#EEF2FF", "#4338CA"),
    ("#FEF3C7", "#B45309"),
    ("#ECFDF5", "#047857"),
    ("#FCE7F3", "#BE185D"),
    ("#E0F2FE", "#0369A1"),
    ("#F3E8FF", "#7E22CE"),
]


def row_to_ticket_dict(row) -> dict:
    return {
        "id": int(row["ID"]),
        "customer_name": row["Customer"],
        "complaint": row["Complaint"],
        "category": row["Category"],
        "priority": row["Priority"],
        "sentiment": row["Sentiment"],
        "summary": row["Summary"],
        "suggested_reply": row["Suggested Reply"],
        "status": row["Status"],
        "created_at": row["Created At"],
        "department": row["Department"],
        "priority_reason": row["Priority Reason"],
        "customer_id": None if pd.isna(row["Customer ID"]) else int(row["Customer ID"]),
        "assigned_agent_id": None if pd.isna(row["Assigned Agent ID"]) else int(row["Assigned Agent ID"]),
        "support_response": row["Support Response"],
        "updated_at": row["Updated At"],
        "first_response_at": row.get("First Response At"),
        "resolved_at": row.get("Resolved At"),
        "escalated": int(row.get("Escalated") or 0),
    }


def load_dataframe(actor: dict) -> pd.DataFrame:
    tickets = get_tickets_for_user(actor)
    base_columns = [
        "ID", "Customer", "Complaint", "Category", "Priority",
        "Sentiment", "Summary", "Suggested Reply", "Status",
        "Created At", "Department", "Priority Reason",
        "Customer ID", "Assigned Agent ID", "Support Response",
        "Updated At", "Assigned Agent", "Resolution Recommendations",
        "First Response At", "Resolved At", "Escalated",
    ]
    sla_columns = [
        "SLA Status", "SLA Remaining", "SLA Stage",
        "Response SLA", "Resolution SLA", "Needs Escalation",
        "Response Target Min", "Resolution Target Min",
        "Response Due At", "Resolution Due At",
    ]
    if not tickets:
        return pd.DataFrame(columns=base_columns + sla_columns)

    df = pd.DataFrame(tickets, columns=base_columns)
    policies = get_sla_policies()
    sla_records = [
        evaluate_ticket_sla(row_to_ticket_dict(r), policies=policies)
        for _, r in df.iterrows()
    ]
    df["SLA Status"] = [s["overall_status"] for s in sla_records]
    df["SLA Remaining"] = [s["remaining_label"] for s in sla_records]
    df["SLA Stage"] = [s["active_stage"] for s in sla_records]
    df["Response SLA"] = [s["response_remaining_label"] for s in sla_records]
    df["Resolution SLA"] = [s["resolution_remaining_label"] for s in sla_records]
    df["Needs Escalation"] = [bool(s["needs_escalation"]) for s in sla_records]
    df["Response Target Min"] = [int(s["response_target_minutes"]) for s in sla_records]
    df["Resolution Target Min"] = [int(s["resolution_target_minutes"]) for s in sla_records]
    df["Response Due At"] = [s["response_due_at"] for s in sla_records]
    df["Resolution Due At"] = [s["resolution_due_at"] for s in sla_records]
    return df


def render_auth_screen():
    """Render login, customer registration, or first-time admin bootstrap."""
    sync_pending_session_cookie()
    st.markdown("<div style='height:2.5rem;'></div>", unsafe_allow_html=True)
    _, center_col, _ = st.columns([3.5, 5.0, 3.5])

    with center_col:
        st.markdown(
            """
            <div style="display:flex;align-items:center;gap:10px;margin-bottom:16px;">
                <div class="rail-logo" style="margin:0;">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#111827" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/>
                    </svg>
                </div>
                <div>
                    <div style="font-size:20px;font-weight:700;color:var(--text-primary);line-height:1.15;">ResolveAI</div>
                    <div style="font-size:12.5px;color:var(--text-secondary);">Customer Support Workspace</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        with st.container(border=True):
            if not has_admin_user():
                st.markdown("#### Initialize Workspace Administrator")
                st.caption("No administrator exists yet. Create the initial admin account to unlock workspace access.")
                with st.form("admin_bootstrap_form"):
                    adm_name = st.text_input("Full name", placeholder="e.g., Alex Morgan")
                    adm_email = st.text_input("Admin email", placeholder="admin@company.com")
                    adm_pw = st.text_input("Password", type="password", placeholder="Min 8 chars, include letter & number")
                    adm_pw2 = st.text_input("Confirm password", type="password")
                    submitted = st.form_submit_button("Create Admin Account", use_container_width=True)

                if submitted:
                    if adm_pw != adm_pw2:
                        st.error("Passwords do not match.")
                    else:
                        try:
                            admin_id = bootstrap_admin(adm_name, adm_email, adm_pw)
                            _establish_user_session(admin_id)
                            st.rerun()
                        except Exception as err:
                            st.error(str(err))
            else:
                tab_login, tab_reg = st.tabs(["Sign In", "Customer Register"])

                with tab_login:
                    with st.form("login_form"):
                        email = st.text_input("Email", placeholder="you@company.com")
                        password = st.text_input("Password", type="password", placeholder="Enter your password")
                        login_submit = st.form_submit_button("Sign In", use_container_width=True)

                    if login_submit:
                        try:
                            user = authenticate_user(email, password)
                            if not user:
                                st.error("Invalid email or password.")
                            else:
                                _establish_user_session(user["id"])
                                st.rerun()
                        except Exception as err:
                            st.error(str(err))

                with tab_reg:
                    st.caption("Register as a customer to submit complaints and track ticket progress.")
                    with st.form("register_form"):
                        reg_name = st.text_input("Full name", placeholder="e.g., Annie Nguyen")
                        reg_email = st.text_input("Email", placeholder="annie@example.com")
                        reg_pw = st.text_input("Password", type="password", placeholder="Min 8 chars, include letter & number")
                        reg_pw2 = st.text_input("Confirm password", type="password")
                        reg_submit = st.form_submit_button("Create Customer Account", use_container_width=True)

                    if reg_submit:
                        if reg_pw != reg_pw2:
                            st.error("Passwords do not match.")
                        else:
                            try:
                                uid = register_customer(reg_name, reg_email, reg_pw)
                                _establish_user_session(uid)
                                st.rerun()
                            except Exception as err:
                                st.error(str(err))


def format_ticket_id(ticket_id) -> str:
    try:
        return f"#-{int(ticket_id):03d}"
    except (TypeError, ValueError):
        return f"#-{ticket_id}"


def format_short_date(ts) -> str:
    if not ts:
        return "—"
    parsed = pd.to_datetime(ts, errors="coerce")
    if pd.isna(parsed):
        return str(ts)
    return parsed.strftime("%b %d, %H:%M")


def avatar_style(name: str):
    text = (name or "?").strip()
    initial = html.escape(text[0].upper()) if text else "?"
    bg, fg = AVATAR_PALETTES[sum(ord(c) for c in text) % len(AVATAR_PALETTES)]
    return initial, bg, fg


def status_pill_html(status: str) -> str:
    safe = html.escape(status or "Open")
    if status == "Open":
        cls = "pill-status-open"
    elif status == "In Progress":
        cls = "pill-status-progress"
    else:
        cls = "pill-status-resolved"
    return f'<span class="pill {cls}">{safe}</span>'


def sentiment_pill_html(sentiment: str) -> str:
    safe = html.escape(sentiment or "Neutral")
    if sentiment == "Positive":
        cls = "pill-health-pos"
    elif sentiment == "Negative":
        cls = "pill-health-neg"
    else:
        cls = "pill-health-neu"
    return f'<span class="pill {cls}">● {safe}</span>'


def priority_html(priority: str) -> str:
    safe = html.escape(priority or "Medium")
    if priority == "Critical":
        icon = '<span class="prio-crit">‼</span>'
    elif priority == "High":
        icon = '<span class="prio-high">↑</span>'
    elif priority == "Low":
        icon = '<span class="prio-low">○</span>'
    else:
        icon = '<span class="prio-med">—</span>'
    return f'<span class="priority-cell">{icon}<span>{safe}</span></span>'


def sla_pill_html(
    overall_status: str,
    remaining_label: str = "",
    needs_escalation: bool = False,
    compact: bool = False,
) -> str:
    status_clean = str(overall_status or "On Track")
    if status_clean in ("Overdue", "Breached"):
        cls = "pill-sla-overdue"
    elif status_clean == "Approaching":
        cls = "pill-sla-warn"
    else:
        cls = "pill-sla-ok"

    rem_clean = str(remaining_label or "").strip()
    if compact or not rem_clean or status_clean in ("Met", "Breached"):
        text = status_clean
    else:
        short_rem = rem_clean.replace("Resp: ", "").replace("Res: ", "")
        text = f"{status_clean} · {short_rem}"
    esc_badge = (
        ' <span class="pill pill-escalated" title="Overdue high-impact ticket flagged for escalation">ESCALATED</span>'
        if needs_escalation
        else ""
    )
    return f'<span class="pill {cls}" title="{html.escape(rem_clean or status_clean)}">{html.escape(text)}</span>{esc_badge}'


def render_ticket_sla_panel(row: pd.Series, role: str = "customer"):
    """Display SLA countdown, response/resolution timestamps, warnings, and escalation notice."""
    overall = str(row.get("SLA Status") or "On Track")
    needs_esc = bool(row.get("Needs Escalation"))
    rem_label = str(row.get("SLA Remaining") or "—")
    resp_sla = str(row.get("Response SLA") or "—")
    res_sla = str(row.get("Resolution SLA") or "—")
    resp_min = int(row.get("Response Target Min") or 60)
    res_min = int(row.get("Resolution Target Min") or 480)

    created_txt = format_short_date(row.get("Created At"))
    first_resp_txt = format_short_date(row.get("First Response At")) if row.get("First Response At") else "Pending"
    resolved_txt = format_short_date(row.get("Resolved At")) if row.get("Resolved At") else "Unresolved"

    if overall in ("Overdue", "Breached"):
        banner_cls = "sla-banner sla-banner-overdue"
        headline = f"SLA {overall}: {rem_label}"
    elif overall == "Approaching":
        banner_cls = "sla-banner sla-banner-warn"
        headline = f"Approaching SLA Deadline ({rem_label})"
    elif overall == "Met":
        banner_cls = "sla-banner sla-banner-ok"
        headline = f"SLA Targets Met ({rem_label})"
    else:
        banner_cls = "sla-banner"
        headline = f"SLA On Track ({rem_label})"

    if role in ("admin", "agent") and needs_esc:
        banner_body = (
            f"<strong>Escalation Required ({html.escape(str(row.get('Priority') or ''))} Priority):</strong> "
            f"{html.escape(headline)}. Please prioritize response or escalate immediately."
        )
    elif overall == "Overdue" and role == "customer":
        banner_body = "<strong>Response Delay Notice:</strong> This ticket has exceeded its target SLA window and is prioritized for team attention."
    else:
        banner_body = f"<strong>{html.escape(headline)}</strong>"

    target_summary = (
        f"Targets ({html.escape(str(row.get('Priority') or 'Medium'))}): "
        f"Response {format_duration_compact(resp_min * 60)} &middot; "
        f"Resolution {format_duration_compact(res_min * 60)}"
    )
    timeline_html = (
        f'<div class="sla-meta-row">'
        f'<span><strong>Created:</strong> {html.escape(created_txt)} UTC</span>'
        f'<span><strong>First Response:</strong> {html.escape(first_resp_txt)} ({html.escape(resp_sla)})</span>'
        f'<span><strong>Resolution:</strong> {html.escape(resolved_txt)} ({html.escape(res_sla)})</span>'
        f'<span>{target_summary}</span>'
        f'</div>'
    )
    st.markdown(
        f'<div class="{banner_cls}"><div>{banner_body}</div>{timeline_html}</div>',
        unsafe_allow_html=True,
    )


def render_kpi_card(label: str, icon_svg: str, value: int, sub_html: str):
    st.markdown(
        f"""
        <div class="kpi-outer">
            <div class="kpi-head">
                {icon_svg}
                <span>{html.escape(label)}</span>
            </div>
            <div class="kpi-inner">
                <div class="kpi-value">{value}</div>
                <div class="kpi-sub">{sub_html}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_row(df: pd.DataFrame):
    total = len(df)
    open_count = int((df["Status"] == "Open").sum()) if total else 0
    progress_count = int((df["Status"] == "In Progress").sum()) if total else 0
    resolved_count = int((df["Status"] == "Resolved").sum()) if total else 0
    urgent_prio = int(df["Priority"].isin(["Critical", "High"]).sum()) if total else 0
    neg_count = int((df["Sentiment"] == "Negative").sum()) if total else 0

    pct_open = round((open_count / total) * 100) if total else 0
    pct_prog = round((progress_count / total) * 100) if total else 0
    pct_res = round((resolved_count / total) * 100) if total else 0

    icon_total = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 8h10M7 12h10M7 16h6"/></svg>'
    icon_open = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>'
    icon_prog = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 8v4l2.5 2.5"/></svg>'
    icon_res = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 6L9 17l-5-5"/></svg>'

    c1, c2, c3, c4 = st.columns(4, gap="medium")
    with c1:
        sub = (
            f'<span class="kpi-trend-danger">{urgent_prio} critical/high</span> across workspace'
            if urgent_prio else '<span class="kpi-trend-neutral">No critical or high priority tickets</span>'
        )
        render_kpi_card("TOTAL TICKETS", icon_total, total, sub)
    with c2:
        sub = (
            f'<span class="kpi-trend-warn">{pct_open}%</span> of total · {neg_count} negative'
            if total else '<span class="kpi-trend-neutral">0% of total</span>'
        )
        render_kpi_card("OPEN", icon_open, open_count, sub)
    with c3:
        sub = f'<span class="kpi-trend-neutral">{pct_prog}%</span> actively being worked'
        render_kpi_card("IN PROGRESS", icon_prog, progress_count, sub)
    with c4:
        sub = f'<span class="kpi-trend-up">{pct_res}%</span> resolution rate'
        render_kpi_card("RESOLVED", icon_res, resolved_count, sub)


@st.cache_resource
def get_clickable_tickets_component():
    """Register the bidirectional component for clicking/tapping complaint rows and cards."""
    return st.components.v2.component(
        "resolveai_clickable_tickets",
        js="""
        export default function(component) {
            const { data, setTriggerValue, parentElement } = component;
            let host = parentElement.querySelector('.resolveai-click-host');
            if (!host) {
                host = document.createElement('div');
                host.className = 'resolveai-click-host';
                parentElement.appendChild(host);
            }
            host.innerHTML = data || '';
            host.onclick = (e) => {
                const target = e.target.closest('[data-ticket-id]');
                if (!target) return;
                const tid = Number(target.getAttribute('data-ticket-id'));
                if (!Number.isNaN(tid)) {
                    setTriggerValue('ticket_id', tid);
                }
            };
        }
        """,
        isolate_styles=False,
    )


def render_tickets_table(
    df_rows: pd.DataFrame,
    selected_id=None,
    include_meta: bool = True,
    interactive: bool = False,
):
    """Render tickets as a styled SaaS table."""
    rows_html = []
    for _, row in df_rows.iterrows():
        tid = int(row["ID"])
        row_cls = "row-selected" if (selected_id is not None and tid == selected_id) else ""
        row_attr = f' data-ticket-id="{tid}"' if interactive else ""
        subject_raw = str(row["Summary"] or row["Complaint"] or "")
        subject_esc = html.escape(subject_raw)
        initial, av_bg, av_fg = avatar_style(str(row["Customer"]))
        cust_esc = html.escape(str(row["Customer"]))
        meta_cells = ""
        if include_meta:
            cat_esc = html.escape(str(row["Category"]))
            date_esc = html.escape(format_short_date(row["Created At"]))
            meta_cells = (
                f'<td><span class="cat-cell">{cat_esc}</span></td>'
                f'<td class="date-cell">{date_esc}</td>'
            )

        rows_html.append(
            f'<tr class="{row_cls}"{row_attr}>'
            f'<td class="td-id">{format_ticket_id(tid)}</td>'
            f'<td><div class="td-subject" title="{subject_esc}">{subject_esc}</div></td>'
            f'<td>{status_pill_html(row["Status"])}</td>'
            f'<td>{priority_html(row["Priority"])}</td>'
            f'<td>{sla_pill_html(row.get("SLA Status", "On Track"), row.get("SLA Remaining", ""), bool(row.get("Needs Escalation", False)))}</td>'
            f'<td><span class="avatar-cell"><span class="avatar-circle" style="background:{av_bg};color:{av_fg};">{initial}</span><span>{cust_esc}</span></span></td>'
            f'{meta_cells}'
            f'<td>{sentiment_pill_html(row["Sentiment"])}</td>'
            f'</tr>'
        )

    meta_headers = "<th>Category</th><th>Created</th>" if include_meta else ""
    table_html = (
        '<div class="tickets-table-wrap">'
        '<table class="tickets-table">'
        '<thead><tr>'
        '<th># ID</th>'
        '<th>Subject</th>'
        '<th>Status</th>'
        '<th>Priority</th>'
        '<th>SLA</th>'
        '<th>Customer</th>'
        f'{meta_headers}'
        '<th>Sentiment</th>'
        '</tr></thead>'
        f'<tbody>{"".join(rows_html)}</tbody>'
        '</table>'
        '</div>'
    )
    if interactive:
        clickable = get_clickable_tickets_component()
        res = clickable(
            data=table_html,
            key="tickets_table_picker",
            on_ticket_id_change=lambda: None,
        )
        picked = getattr(res, "ticket_id", None) if res else None
        if picked is not None and int(picked) != selected_id:
            st.session_state["selected_ticket_id"] = int(picked)
            st.rerun()
    else:
        st.markdown(table_html, unsafe_allow_html=True)


def render_summary_table(df_rows: pd.DataFrame):
    """Render a compact summary DataFrame using theme-aware HTML table styles."""
    if df_rows is None or df_rows.empty:
        return
    headers_html = "".join(f"<th>{html.escape(str(col))}</th>" for col in df_rows.columns)
    body_rows = []
    for _, r in df_rows.iterrows():
        cells = "".join(f"<td>{html.escape(str(r[col]))}</td>" for col in df_rows.columns)
        body_rows.append(f"<tr>{cells}</tr>")
    st.markdown(
        '<div class="tickets-table-wrap">'
        '<table class="tickets-table">'
        f'<thead><tr>{headers_html}</tr></thead>'
        f'<tbody>{"".join(body_rows)}</tbody>'
        '</table>'
        '</div>',
        unsafe_allow_html=True,
    )


def render_themed_bar_chart(df_chart: pd.DataFrame, x_col: str, y_col: str, bar_color: str, height: int = 230):
    """Render an Altair SVG bar chart whose axes, gridlines, and tooltips respect the active theme."""
    if df_chart is None or df_chart.empty:
        st.caption("No chart data available.")
        return
    is_dark = active_theme == "Dark Mode"
    label_color = "#E5E7EB" if is_dark else "#374151"
    title_color = "#FFFFFF" if is_dark else "#111827"
    grid_color = "#334155" if is_dark else "#EAECEF"
    domain_color = "#475569" if is_dark else "#D1D5DB"

    chart = (
        alt.Chart(df_chart, usermeta={"embedOptions": {"renderer": "svg"}})
        .mark_bar(color=bar_color, cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
        .encode(
            x=alt.X(
                f"{x_col}:N",
                sort=None,
                axis=alt.Axis(labelAngle=-25, labelLimit=140, title=x_col),
            ),
            y=alt.Y(f"{y_col}:Q", axis=alt.Axis(tickMinStep=1, title=y_col)),
            tooltip=[alt.Tooltip(f"{x_col}:N", title=x_col), alt.Tooltip(f"{y_col}:Q", title=y_col)],
        )
        .properties(height=height, background="transparent")
        .configure_view(strokeOpacity=0, fill="transparent")
        .configure_axis(
            labelColor=label_color,
            titleColor=title_color,
            gridColor=grid_color,
            domainColor=domain_color,
            tickColor=domain_color,
            labelFontSize=11,
            titleFontSize=12,
        )
        .configure_legend(labelColor=label_color, titleColor=title_color)
    )
    st.altair_chart(chart, width="stretch", theme=None)


def _parse_stored_recommendations(raw_val) -> dict | None:
    if not raw_val or not isinstance(raw_val, str):
        return None
    try:
        data = json.loads(raw_val)
    except Exception:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("suggestions"), list):
        return None
    return data


def render_resolution_recommendations_panel(
    row: pd.Series,
    current_user: dict,
    key_prefix: str,
    allow_generate: bool = True,
):
    """Render AI-generated internal resolution suggestions for support agents and admins."""
    if current_user.get("role") not in ("admin", "agent"):
        return

    tid = int(row["ID"])
    recs = _parse_stored_recommendations(row.get("Resolution Recommendations"))

    st.write("")
    hdr_c1, hdr_c2 = st.columns([8.5, 3.5], vertical_alignment="center")
    with hdr_c1:
        st.markdown(
            '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">'
            '<span style="font-size:13px;font-weight:700;color:var(--text-primary);">AI Resolution Suggestions</span>'
            '<span class="pill pill-health-neu">AI-Generated &middot; Staff Review Required</span>'
            '</div>',
            unsafe_allow_html=True,
        )
    with hdr_c2:
        if allow_generate:
            btn_label = "Refresh Suggestions" if recs else "Generate Suggestions"
            if st.button(
                btn_label,
                icon=":material/auto_awesome:",
                key=f"{key_prefix}_gen_recs_btn",
                use_container_width=True,
            ):
                try:
                    with st.spinner("Generating AI resolution recommendations..."):
                        new_recs = generate_resolution_recommendations(
                            str(row["Complaint"]),
                            str(row["Category"]),
                            str(row["Priority"]),
                            str(row["Sentiment"]),
                            summary=str(row.get("Summary") or ""),
                            department=str(row.get("Department") or ""),
                        )
                        save_resolution_recommendations_for_user(
                            current_user,
                            tid,
                            json.dumps(new_recs),
                        )
                    st.toast(f"Resolution suggestions updated for {format_ticket_id(tid)}.", icon="✨")
                    st.rerun()
                except Exception as err:
                    st.error(f"Unable to generate suggestions: {err}")

    if not recs:
        st.caption("No AI resolution suggestions generated for this ticket yet. Click **Generate Suggestions** to analyze.")
        return

    if recs.get("escalation_required"):
        esc_reason = str(recs.get("escalation_reason") or "Human intervention or specialist escalation is recommended.")
        st.warning(f"**Escalation Recommended:** {esc_reason}")

    next_action = html.escape(str(recs.get("recommended_next_action") or ""))
    next_box_html = (
        '<div class="inspector-box" style="margin-top:6px;margin-bottom:8px;border-left:3px solid var(--accent-yellow);">'
        '<div class="inspector-box-title">Recommended Next Action (AI Suggestion)</div>'
        f'<div style="font-weight:600;color:var(--text-primary);">{next_action}</div>'
        '</div>'
    )
    st.markdown(next_box_html, unsafe_allow_html=True)

    sug_items = recs.get("suggestions") or []
    cards_html = []
    for idx, item in enumerate(sug_items[:3], start=1):
        action_esc = html.escape(str(item.get("action") or ""))
        expl_esc = html.escape(str(item.get("explanation") or ""))
        cards_html.append(
            '<div class="inspector-box" style="margin-bottom:6px;">'
            f'<div style="font-weight:600;color:var(--text-primary);margin-bottom:2px;">{idx}. {action_esc}</div>'
            f'<div style="font-size:12.5px;color:var(--text-secondary);">{expl_esc}</div>'
            '</div>'
        )
    if cards_html:
        st.markdown("".join(cards_html), unsafe_allow_html=True)


def render_complaint_boxes(
    complaint_text: str,
    reply_text: str,
    category: str = None,
    department: str = None,
    reply_title: str = "AI-Generated Suggested Reply",
):
    """Render side-by-side complaint and reply cards."""
    parts = [html.escape(p) for p in (category, department) if p]
    title_suffix = f" &middot; {' &middot; '.join(parts)}" if parts else ""
    d1, d2 = st.columns(2, gap="medium")
    with d1:
        st.markdown(
            f"""
            <div class="inspector-box">
                <div class="inspector-box-title">Original Complaint{title_suffix}</div>
                <div>{html.escape(complaint_text)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with d2:
        st.markdown(
            f"""
            <div class="inspector-box inspector-box-reply">
                <div class="inspector-box-title">{html.escape(reply_title)}</div>
                <div>{html.escape(reply_text)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def check_complaint_duplicates(actor: dict, customer_name: str, complaint: str):
    """Validate input, classify category, and check unresolved tickets for semantic duplicates."""
    if actor.get("role") == "admin":
        return None, None, None, [], "Administrators manage existing tickets and do not create new complaints."

    clean_name = actor["full_name"] if actor["role"] == "customer" else customer_name.strip()
    clean_complaint = complaint.strip()

    if not clean_name:
        return None, None, None, [], "Please enter the customer name."
    if not clean_complaint:
        return None, None, None, [], "Please enter the complaint description."

    with st.spinner("Checking for similar unresolved tickets..."):
        category = classify_category(clean_complaint)
        candidates = get_unresolved_tickets_for_duplicate_check(actor, clean_name)
        matches = detect_duplicate_complaints(
            clean_complaint,
            category,
            clean_name,
            candidates,
        )
    return clean_name, clean_complaint, category, matches, None


def finalize_ticket_creation(actor: dict, customer_name: str, complaint: str, precomputed_category: str = None):
    """Run full complaint analysis and persist the ticket."""
    with st.spinner("Analyzing complaint and generating reply..."):
        analysis = analyze_complaint(complaint, precomputed_category=precomputed_category)
        ticket_id = create_ticket_for_user(actor, customer_name, complaint, analysis)
    return ticket_id, analysis


def render_duplicate_warning_panel(current_user: dict, pending_key: str, key_prefix: str, in_dialog: bool = False):
    """Render Possible Duplicate Found warning with options to review existing ticket or proceed."""
    pending = st.session_state.get(pending_key)
    if not pending or not pending.get("matches"):
        return

    matches = pending["matches"]
    st.warning(
        "**Possible Duplicate Found** — One or more unresolved tickets look similar to your complaint. "
        "You can review an existing ticket or continue creating a new ticket if this is a separate issue."
    )

    for m in matches:
        tid_label = format_ticket_id(m["id"])
        summary_esc = html.escape(str(m.get("summary") or ""))
        cat_esc = html.escape(str(m.get("category") or ""))
        reason_esc = html.escape(str(m.get("reason") or ""))
        sim_pct = int(m.get("similarity_pct", 0))
        card_html = (
            '<div class="inspector-box" style="margin-bottom:8px;">'
            '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:4px;">'
            '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">'
            f'<span class="td-id" style="font-size:13px;">{tid_label}</span>'
            f'{status_pill_html(m.get("status", "Open"))}'
            f'<span class="pill pill-health-neu">{cat_esc}</span>'
            '</div>'
            f'<span class="pill pill-status-progress">{sim_pct}% similar</span>'
            '</div>'
            f'<div style="font-weight:600;color:var(--text-primary);margin-bottom:2px;">{summary_esc}</div>'
            f'<div style="font-size:12px;color:var(--text-secondary);">{reason_esc}</div>'
            '</div>'
        )
        st.markdown(card_html, unsafe_allow_html=True)

    review_target = matches[0]
    if len(matches) > 1:
        review_id = st.selectbox(
            "Select matching ticket to review",
            options=[m["id"] for m in matches],
            format_func=lambda tid: next(
                f"{format_ticket_id(x['id'])} · {x['similarity_pct']}% similar — {x['summary'][:55]}"
                for x in matches if x["id"] == tid
            ),
            key=f"{key_prefix}_review_select",
        )
        review_target = next(m for m in matches if m["id"] == review_id)

    b1, b2, b3 = st.columns([3.5, 4.0, 2.5], gap="small")
    with b1:
        if st.button(
            f"Review {format_ticket_id(review_target['id'])}",
            icon=":material/visibility:",
            key=f"{key_prefix}_review_btn",
            use_container_width=True,
        ):
            st.session_state["selected_ticket_id"] = int(review_target["id"])
            st.session_state["nav_page"] = "Tickets"
            st.session_state.pop(pending_key, None)
            st.rerun()

    with b2:
        if st.button(
            "Continue & Create Ticket",
            icon=":material/add_task:",
            type="primary",
            key=f"{key_prefix}_proceed_btn",
            use_container_width=True,
        ):
            try:
                ticket_id, analysis = finalize_ticket_creation(
                    current_user,
                    pending["customer_name"],
                    pending["complaint"],
                    precomputed_category=pending.get("category"),
                )
                st.session_state["selected_ticket_id"] = ticket_id
                if in_dialog:
                    st.session_state["last_created_toast"] = format_ticket_id(ticket_id)
                else:
                    st.session_state["last_ticket_id"] = ticket_id
                    st.session_state["last_analysis"] = analysis
                    st.session_state["last_complaint"] = pending["complaint"]
                st.session_state.pop(pending_key, None)
                st.rerun()
            except Exception as err:
                st.error(f"Unable to create ticket: {err}")

    with b3:
        if st.button(
            "Dismiss",
            key=f"{key_prefix}_dismiss_btn",
            use_container_width=True,
        ):
            st.session_state.pop(pending_key, None)
            st.rerun()


def render_topbar(breadcrumb_label: str, total_tickets: int, current_user: dict):
    role_labels = {"admin": "Admin", "agent": "Support Agent", "customer": "Customer"}
    role_text = role_labels.get(current_user["role"], current_user["role"])
    if current_user["role"] == "agent" and current_user.get("department"):
        role_text = f"{role_text} · {current_user['department']}"
    initial = html.escape((current_user.get("full_name") or "U")[0].upper())
    user_name = html.escape(current_user.get("full_name") or "")
    is_open = st.session_state.get("sidebar_open", True)

    bar_left, bar_right = st.columns([6.5, 5.5], vertical_alignment="center")
    with bar_left:
        st.markdown(
            f"""
            <div class="topbar-left" style="padding:4px 0;">
                <span class="topbar-crumb-muted">Workspace</span>
                <span class="topbar-crumb-sep">&rsaquo;</span>
                <span class="topbar-crumb-active">{html.escape(breadcrumb_label)}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with bar_right:
        st.markdown(
            f"""
            <div class="topbar-right" style="justify-content:flex-end;">
                <span class="topbar-pill">
                    <span class="topbar-dot"></span>
                    {html.escape(role_text)} &middot; {total_tickets} tickets
                </span>
                <span class="topbar-avatar" title="{user_name}">{initial}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )
    st.markdown('<div class="topbar-divider"></div>', unsafe_allow_html=True)


# ==========================================
# NEW TICKET MODAL DIALOG
# ==========================================

@st.dialog("New Support Ticket", width="large")
def new_ticket_dialog(current_user: dict):
    if current_user.get("role") == "admin":
        st.error("Administrators manage existing tickets and do not create new complaints.")
        return
    st.caption("Capture a customer complaint and let ResolveAI route and prioritize the ticket.")

    with st.form("dialog_complaint_form", clear_on_submit=False):
        if current_user["role"] == "customer":
            st.text_input("Customer name", value=current_user["full_name"], disabled=True)
            customer_name = current_user["full_name"]
        else:
            customer_name = st.text_input(
                "Customer name",
                placeholder="e.g., Annie Nguyen",
            )
        complaint = st.text_area(
            "Complaint description",
            placeholder="Describe the issue, order reference, or billing detail...",
            height=150,
        )
        submitted = st.form_submit_button(
            "Analyze and create ticket",
            use_container_width=True,
        )

    if submitted:
        try:
            clean_name, clean_complaint, category, matches, err_msg = check_complaint_duplicates(
                current_user, customer_name, complaint
            )
            if err_msg:
                st.error(err_msg)
            elif matches:
                st.session_state["pending_duplicate_dialog"] = {
                    "customer_name": clean_name,
                    "complaint": clean_complaint,
                    "category": category,
                    "matches": matches,
                }
            else:
                ticket_id, _ = finalize_ticket_creation(
                    current_user, clean_name, clean_complaint, precomputed_category=category
                )
                st.session_state.pop("pending_duplicate_dialog", None)
                st.session_state["selected_ticket_id"] = ticket_id
                st.session_state["last_created_toast"] = format_ticket_id(ticket_id)
                st.rerun()
        except Exception as err:
            st.error(f"Unable to create ticket: {err}")

    render_duplicate_warning_panel(
        current_user,
        "pending_duplicate_dialog",
        "dialog_dup",
        in_dialog=True,
    )


@st.dialog("Ticket Details", width="large")
def ticket_detail_dialog(row: pd.Series, current_user: dict):
    tid = int(row["ID"])
    is_staff = current_user["role"] in ("admin", "agent")
    st.markdown(
        f"""
        <div class="inspector-header">
            <div>
                <span class="td-id" style="font-size:13px;">{format_ticket_id(tid)}</span>
                <span style="margin-left:8px;font-weight:700;font-size:16px;color:var(--text-primary);">{html.escape(str(row['Customer']))}</span>
                <span style="margin-left:8px;color:var(--text-secondary);font-size:12px;">{format_short_date(row['Created At'])}</span>
            </div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                {status_pill_html(row['Status'])}
                {sla_pill_html(row.get('SLA Status', 'On Track'), row.get('SLA Remaining', ''), bool(row.get('Needs Escalation', False)))}
                {sentiment_pill_html(row['Sentiment'])}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Category", row["Category"])
    m2.metric("Department", row["Department"] or "General Support")
    m3.metric("Priority", row["Priority"])
    m4.metric("Assigned Agent" if is_staff else "Status", (row.get("Assigned Agent") or "Unassigned") if is_staff else row["Status"])

    render_ticket_sla_panel(row, role=current_user["role"])

    if is_staff:
        reason = str(row.get("Priority Reason") or "").strip()
        if reason:
            st.caption(f"**Priority rationale:** {reason}")

    st.markdown(
        f"""
        <div class="inspector-box" style="margin-top:8px;">
            <div class="inspector-box-title">Original Complaint</div>
            <div>{html.escape(str(row['Complaint']))}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    support_resp = str(row.get("Support Response") or "").strip()
    if support_resp:
        st.markdown(
            f"""
            <div class="inspector-box inspector-box-official" style="margin-top:10px;">
                <div class="inspector-box-title">Official Support Response</div>
                <div>{html.escape(support_resp)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    elif not is_staff:
        st.info("No official support response has been posted yet.")

    if is_staff:
        st.markdown(
            f"""
            <div class="inspector-box inspector-box-reply" style="margin-top:10px;">
                <div class="inspector-box-title">AI-Generated Suggested Reply (Internal)</div>
                <div>{html.escape(str(row['Suggested Reply']))}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        render_resolution_recommendations_panel(
            row,
            current_user,
            f"dlg_{tid}",
            allow_generate=False,
        )


# ==========================================
# AUTHENTICATION GATE
# ==========================================

current_user = _preloaded_user
if not current_user:
    if st.session_state.get("auth_user_id") is not None:
        logout_current_user()
    if _hydrate_session_from_browser_cookie():
        st.stop()
    render_auth_screen()
    st.stop()

sync_pending_session_cookie()

role = current_user["role"]
if role == "admin":
    allowed_pages = ["Tickets", "Overview", "Intelligence", "Users & Team", "Profile"]
elif role == "agent":
    allowed_pages = ["Tickets", "Profile"]
else:
    allowed_pages = ["Tickets", "Submit Complaint", "Profile"]

if st.session_state["nav_page"] not in allowed_pages:
    st.session_state["nav_page"] = "Tickets"


# ==========================================
# SHELL: TWO-STATE CHATGPT-STYLE SIDEBAR
# ==========================================

sidebar_is_open = st.session_state.get("sidebar_open", True)

tickets_label = "My Tickets" if role == "customer" else "Tickets"
workspace_nav_items = [
    ("Tickets", tickets_label, ":material/confirmation_number:", "nav_tickets_btn"),
]
if "Overview" in allowed_pages:
    workspace_nav_items.append(("Overview", "Overview", ":material/dashboard:", "nav_overview_btn"))
if "Intelligence" in allowed_pages:
    workspace_nav_items.append(("Intelligence", "Complaint Intelligence", ":material/psychology:", "nav_intelligence_btn"))
if "Submit Complaint" in allowed_pages:
    workspace_nav_items.append(("Submit Complaint", "New Complaint", ":material/add_box:", "nav_submit_btn"))
if "Users & Team" in allowed_pages:
    workspace_nav_items.append(("Users & Team", "Users & Team", ":material/group:", "nav_users_btn"))

if sidebar_is_open:
    rail_col, main_col = st.columns([2.15, 9.85], gap="medium")
    with rail_col:
        with st.container(key="left_rail"):
            # Top-left toggle button + ResolveAI brand header
            with st.container(horizontal=True, vertical_alignment="center", gap="small"):
                with st.container(key="sidebar_collapse_btn"):
                    if st.button(
                        "☰",
                        key="collapse_sidebar_btn",
                        help="Collapse sidebar",
                    ):
                        st.session_state["sidebar_open"] = False
                        st.rerun()
                st.markdown(
                    """
                    <div style="display:flex;align-items:center;gap:8px;padding-left:2px;">
                        <div class="rail-logo" title="ResolveAI">
                            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#111827" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
                                <path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/>
                            </svg>
                        </div>
                        <div>
                            <div class="sidebar-brand-title">ResolveAI</div>
                            <div class="sidebar-brand-sub">Support Desk</div>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            st.markdown('<div class="rail-divider"></div>', unsafe_allow_html=True)
            st.markdown('<div class="sidebar-section-label">Workspace</div>', unsafe_allow_html=True)

            for page_key, label, icon_name, btn_key in workspace_nav_items:
                if st.button(
                    label,
                    icon=icon_name,
                    key=btn_key,
                    type="primary" if st.session_state["nav_page"] == page_key else "secondary",
                    use_container_width=True,
                ):
                    st.session_state["nav_page"] = page_key
                    st.rerun()

            st.markdown('<div class="rail-divider"></div>', unsafe_allow_html=True)
            st.markdown('<div class="sidebar-section-label">Account</div>', unsafe_allow_html=True)

            if st.button(
                "Profile",
                icon=":material/person:",
                key="nav_profile_btn",
                type="primary" if st.session_state["nav_page"] == "Profile" else "secondary",
                use_container_width=True,
            ):
                st.session_state["nav_page"] = "Profile"
                st.rerun()

            u_init, u_bg, u_fg = avatar_style(current_user["full_name"])
            role_label = {"admin": "Administrator", "agent": "Support Agent", "customer": "Customer"}.get(
                role, role.title()
            )
            st.markdown(
                f"""
                <div class="sidebar-user-chip" style="margin-top:8px;">
                    <span class="avatar-circle" style="width:28px;height:28px;font-size:11.5px;background:{u_bg};color:{u_fg};">{u_init}</span>
                    <div style="min-width:0;">
                        <div class="sidebar-user-name">{html.escape(current_user['full_name'])}</div>
                        <div class="sidebar-user-role">{html.escape(role_label)}</div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            if st.button(
                "Sign Out",
                icon=":material/logout:",
                key="nav_logout_btn",
                type="secondary",
                use_container_width=True,
            ):
                logout_current_user()
                st.rerun()
else:
    rail_col, main_col = st.columns([0.58, 11.42], gap="small")
    with rail_col:
        with st.container(key="left_rail_collapsed"):
            with st.container(key="sidebar_toggle_btn"):
                if st.button(
                    "☰",
                    key="expand_sidebar_btn",
                    help="Expand sidebar",
                ):
                    st.session_state["sidebar_open"] = True
                    st.rerun()

            st.markdown(
                """
                <div class="rail-logo" title="ResolveAI">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#111827" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/>
                    </svg>
                </div>
                <div class="rail-divider"></div>
                """,
                unsafe_allow_html=True,
            )

            for page_key, label, icon_name, btn_key in workspace_nav_items:
                if st.button(
                    "",
                    icon=icon_name,
                    key=btn_key,
                    type="primary" if st.session_state["nav_page"] == page_key else "secondary",
                    help=label,
                ):
                    st.session_state["nav_page"] = page_key
                    st.rerun()

            st.markdown('<div class="rail-divider"></div>', unsafe_allow_html=True)

            if st.button(
                "",
                icon=":material/person:",
                key="nav_profile_btn",
                type="primary" if st.session_state["nav_page"] == "Profile" else "secondary",
                help="Profile",
            ):
                st.session_state["nav_page"] = "Profile"
                st.rerun()

            if st.button(
                "",
                icon=":material/logout:",
                key="nav_logout_btn",
                type="secondary",
                help=f"Sign Out ({current_user['full_name']})",
            ):
                logout_current_user()
                st.rerun()


# ==========================================
# MAIN CONTENT AREA
# ==========================================

with main_col:
    df_all = load_dataframe(current_user)
    active_page = st.session_state["nav_page"]
    if active_page == "Tickets" and role == "customer":
        breadcrumb_name = "My Tickets"
    elif active_page == "Intelligence":
        breadcrumb_name = "Complaint Intelligence"
    else:
        breadcrumb_name = active_page

    render_topbar(breadcrumb_name, len(df_all), current_user)

    if "last_created_toast" in st.session_state:
        created_code = st.session_state.pop("last_created_toast")
        st.toast(f"Ticket {created_code} created.", icon="✅")

    # ------------------------------------------
    # PAGE: TICKETS (ROLE-SCOPED WORKSPACE)
    # ------------------------------------------
    if active_page == "Tickets":
        hdr_left, hdr_right = st.columns([6.5, 5.5], vertical_alignment="center")
        with hdr_left:
            title_text = "My Tickets" if role == "customer" else "Tickets"
            st.markdown(f'<h1 class="page-title">{title_text}</h1>', unsafe_allow_html=True)

        with hdr_right:
            with st.container(horizontal=True, horizontal_alignment="right", gap="small"):
                if can_delete_ticket(current_user):
                    dup_count = count_duplicate_tickets_for_user(current_user, by_complaint_only=True)
                    if dup_count > 0:
                        if st.button(
                            f"Remove Duplicates ({dup_count})",
                            icon=":material/cleaning_services:",
                            key="dedupe_btn",
                            help="Remove duplicate complaints, keeping the latest ticket per complaint",
                        ):
                            removed = remove_duplicate_tickets_for_user(current_user, by_complaint_only=True)
                            st.session_state["selected_ticket_id"] = None
                            st.toast(f"Removed {removed} duplicate ticket(s).", icon="🧹")
                            st.rerun()
                if role in ("admin", "agent"):
                    csv_bytes = df_all.to_csv(index=False).encode("utf-8")
                    st.download_button(
                        "Export",
                        data=csv_bytes,
                        file_name="resolveai_tickets.csv",
                        mime="text/csv",
                        icon=":material/download:",
                        key="export_btn",
                    )
                if role == "customer":
                    with st.container(key="new_ticket_btn"):
                        if st.button("New Ticket", icon=":material/add:", type="primary"):
                            new_ticket_dialog(current_user)
                collapse_icon = (
                    ":material/keyboard_arrow_up:"
                    if st.session_state["show_kpis"]
                    else ":material/keyboard_arrow_down:"
                )
                if st.button("", icon=collapse_icon, key="collapse_kpi_btn", help="Toggle KPI cards"):
                    st.session_state["show_kpis"] = not st.session_state["show_kpis"]
                    st.rerun()

        # KPI Cards Row
        if st.session_state["show_kpis"]:
            render_kpi_row(df_all)

        if df_all.empty:
            with st.container(border=True):
                if role == "customer":
                    st.info("No support tickets found yet. Click **+ New Ticket** to create your first ticket.")
                else:
                    st.info("No support tickets found yet.")
        else:
            if role in ("admin", "agent"):
                overdue_cnt = int((df_all["SLA Status"] == "Overdue").sum())
                approaching_cnt = int((df_all["SLA Status"] == "Approaching").sum())
                escalated_cnt = int(df_all["Needs Escalation"].sum())
                if escalated_cnt or overdue_cnt or approaching_cnt:
                    alert_parts = []
                    if escalated_cnt:
                        alert_parts.append(f"<strong>{escalated_cnt} escalated</strong> (overdue Critical/High)")
                    if overdue_cnt:
                        alert_parts.append(f"<strong>{overdue_cnt} overdue</strong>")
                    if approaching_cnt:
                        alert_parts.append(f"<strong>{approaching_cnt} approaching deadline</strong>")
                    banner_cls = "sla-banner sla-banner-overdue" if (escalated_cnt or overdue_cnt) else "sla-banner sla-banner-warn"
                    st.markdown(
                        f'<div class="{banner_cls}" style="margin-top:0;margin-bottom:10px;">'
                        f'<strong>SLA Watchlist:</strong> {" &middot; ".join(alert_parts)}'
                        f'</div>',
                        unsafe_allow_html=True,
                    )

            # Toolbar Row: Search + Sort + Category + Priority + Status + SLA + View Toggle
            t_search, t_sort, t_cat, t_prio, t_stat, t_sla, t_view = st.columns(
                [3.1, 1.35, 1.4, 1.25, 1.35, 1.35, 1.3],
                gap="small",
                vertical_alignment="center",
            )

            with t_search:
                search_query = st.text_input(
                    "Search",
                    placeholder="Search tickets by subject, customer, or ID...",
                    label_visibility="collapsed",
                )

            with t_sort:
                sort_option = st.selectbox(
                    "Sort",
                    ["Newest first", "Oldest first", "Priority", "SLA urgency"],
                    label_visibility="collapsed",
                )

            with t_cat:
                cat_options = ["All Categories"] + sorted(df_all["Category"].dropna().unique().tolist())
                category_filter = st.selectbox(
                    "Category",
                    cat_options,
                    label_visibility="collapsed",
                )

            with t_prio:
                priority_filter = st.selectbox(
                    "Priority",
                    ["All Priorities", "Critical", "High", "Medium", "Low"],
                    label_visibility="collapsed",
                )

            with t_stat:
                status_filter = st.selectbox(
                    "Status",
                    ["All Statuses", "Open", "In Progress", "Resolved"],
                    label_visibility="collapsed",
                )

            with t_sla:
                sla_filter = st.selectbox(
                    "SLA",
                    ["All SLA", "Escalated", "Overdue", "Approaching", "On Track", "Met", "Breached"],
                    label_visibility="collapsed",
                )

            with t_view:
                view_mode = st.segmented_control(
                    "View",
                    ["Table", "Board"],
                    default=st.session_state["ticket_view_mode"],
                    label_visibility="collapsed",
                )
                if view_mode and view_mode != st.session_state["ticket_view_mode"]:
                    st.session_state["ticket_view_mode"] = view_mode

            # Apply filters
            filtered = df_all.copy()

            if search_query.strip():
                term = search_query.strip().lower()
                mask = (
                    filtered["ID"].astype(str).str.contains(term, case=False, na=False)
                    | filtered["ID"].apply(format_ticket_id).str.contains(term, case=False, na=False)
                    | filtered["Customer"].astype(str).str.contains(term, case=False, na=False)
                    | filtered["Summary"].astype(str).str.contains(term, case=False, na=False)
                    | filtered["Complaint"].astype(str).str.contains(term, case=False, na=False)
                )
                filtered = filtered[mask]

            if category_filter != "All Categories":
                filtered = filtered[filtered["Category"] == category_filter]

            if priority_filter != "All Priorities":
                filtered = filtered[filtered["Priority"] == priority_filter]

            if status_filter != "All Statuses":
                filtered = filtered[filtered["Status"] == status_filter]

            if sla_filter == "Escalated":
                filtered = filtered[filtered["Needs Escalation"] == True]
            elif sla_filter != "All SLA":
                filtered = filtered[filtered["SLA Status"] == sla_filter]

            if sort_option == "Oldest first":
                filtered = filtered.sort_values("ID", ascending=True)
            elif sort_option == "Priority":
                prio_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
                filtered = filtered.assign(_rank=filtered["Priority"].map(prio_rank).fillna(4))
                filtered = filtered.sort_values(["_rank", "ID"], ascending=[True, False]).drop(columns=["_rank"])
            elif sort_option == "SLA urgency":
                sla_rank = {"Overdue": 0, "Approaching": 1, "On Track": 2, "Breached": 3, "Met": 4}
                filtered = filtered.assign(_srank=filtered["SLA Status"].map(sla_rank).fillna(5))
                filtered = filtered.sort_values(["_srank", "Needs Escalation", "ID"], ascending=[True, False, False]).drop(columns=["_srank"])
            else:
                filtered = filtered.sort_values("ID", ascending=False)

            if filtered.empty:
                st.info("No tickets match the current search or filter criteria.")
            else:
                # Ensure selected ticket stays valid within filtered results
                valid_ids = filtered["ID"].tolist()
                if st.session_state["selected_ticket_id"] not in valid_ids:
                    st.session_state["selected_ticket_id"] = valid_ids[0]

                active_view = st.session_state["ticket_view_mode"] or "Table"

                # VIEW 1: TABLE VIEW (Reference Image Match)
                if active_view == "Table":
                    render_tickets_table(
                        filtered,
                        selected_id=st.session_state["selected_ticket_id"],
                        include_meta=True,
                        interactive=True,
                    )

                # VIEW 2: BOARD VIEW (Kanban)
                else:
                    b_cols = st.columns(3, gap="medium")
                    clickable = get_clickable_tickets_component()
                    for idx, col_status in enumerate(["Open", "In Progress", "Resolved"]):
                        subset = filtered[filtered["Status"] == col_status]
                        with b_cols[idx]:
                            st.markdown(
                                f'<div class="board-col-header"><span>{col_status}</span><span class="board-count">{len(subset)}</span></div>',
                                unsafe_allow_html=True,
                            )
                            if subset.empty:
                                st.caption("No tickets in this stage.")
                            else:
                                cards_html = []
                                for _, row in subset.iterrows():
                                    tid = int(row["ID"])
                                    card_cls = "board-card card-selected" if tid == st.session_state["selected_ticket_id"] else "board-card"
                                    subject_esc = html.escape(str(row["Summary"] or row["Complaint"] or ""))
                                    initial, av_bg, av_fg = avatar_style(str(row["Customer"]))
                                    cust_esc = html.escape(str(row["Customer"]))
                                    cards_html.append(
                                        f'<div class="{card_cls}" data-ticket-id="{tid}">'
                                        f'<div class="board-card-top">'
                                        f'<span class="td-id">{format_ticket_id(tid)}</span>'
                                        f'{priority_html(row["Priority"])}'
                                        f'</div>'
                                        f'<div class="board-card-title">{subject_esc}</div>'
                                        f'<div style="margin-bottom:8px;">{sla_pill_html(row.get("SLA Status", "On Track"), row.get("SLA Remaining", ""), bool(row.get("Needs Escalation", False)))}</div>'
                                        f'<div class="board-card-foot">'
                                        f'<span class="avatar-cell">'
                                        f'<span class="avatar-circle" style="background:{av_bg};color:{av_fg};">{initial}</span>'
                                        f'<span>{cust_esc}</span>'
                                        f'</span>'
                                        f'{sentiment_pill_html(row["Sentiment"])}'
                                        f'</div>'
                                        f'</div>'
                                    )
                                res_b = clickable(
                                    data="".join(cards_html),
                                    key=f"board_col_picker_{col_status}",
                                    on_ticket_id_change=lambda: None,
                                )
                                picked_b = getattr(res_b, "ticket_id", None) if res_b else None
                                if picked_b is not None and int(picked_b) != st.session_state["selected_ticket_id"]:
                                    st.session_state["selected_ticket_id"] = int(picked_b)
                                    st.rerun()

                # TICKET INSPECTOR & STATUS WORKSPACE
                st.write("")
                with st.container(border=True):
                    selected_id = st.session_state["selected_ticket_id"]
                    selected_row = filtered[filtered["ID"] == selected_id].iloc[0]
                    is_admin = can_assign_ticket(current_user)
                    can_edit_status = can_update_status(current_user, selected_row.to_dict() if False else {
                        "customer_id": None if pd.isna(selected_row["Customer ID"]) else int(selected_row["Customer ID"]),
                        "assigned_agent_id": None if pd.isna(selected_row["Assigned Agent ID"]) else int(selected_row["Assigned Agent ID"]),
                        "department": selected_row["Department"],
                    })

                    sel_col1, sel_col2, sel_col3, sel_col4 = st.columns([4.0, 2.2, 1.8, 2.0], vertical_alignment="bottom")

                    with sel_col1:
                        initial, av_bg, av_fg = avatar_style(str(selected_row["Customer"]))
                        cust_esc = html.escape(str(selected_row["Customer"]))
                        subj_esc = html.escape(str(selected_row["Summary"] or selected_row["Complaint"] or ""))
                        dept_esc = html.escape(str(selected_row["Department"] or "General Support"))
                        agent_esc = html.escape(str(selected_row.get("Assigned Agent") or "Unassigned"))
                        meta_line = (
                            f"Dept: {dept_esc} &middot; Agent: {agent_esc}"
                            if role != "customer"
                            else f"Assigned Department: {dept_esc}"
                        )
                        st.markdown(
                            f"""
                            <div style="padding:2px 0;">
                                <div style="font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.04em;color:var(--text-secondary);margin-bottom:5px;">
                                    Inspecting Ticket &middot; Click any complaint above to switch
                                </div>
                                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                                    <span class="td-id" style="font-size:13px;">{format_ticket_id(selected_id)}</span>
                                    <span class="avatar-cell">
                                        <span class="avatar-circle" style="background:{av_bg};color:{av_fg};">{initial}</span>
                                        <span style="font-weight:600;font-size:13.5px;color:var(--text-primary);">{cust_esc}</span>
                                    </span>
                                    {status_pill_html(selected_row["Status"])}
                                    {sla_pill_html(selected_row.get("SLA Status", "On Track"), selected_row.get("SLA Remaining", ""), bool(selected_row.get("Needs Escalation", False)))}
                                    {sentiment_pill_html(selected_row["Sentiment"])}
                                </div>
                                <div style="font-size:12px;color:var(--text-secondary);margin-top:4px;">{meta_line}</div>
                                <div style="font-size:12.5px;color:var(--text-body);margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;" title="{subj_esc}">
                                    {subj_esc}
                                </div>
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )

                    if is_admin:
                        assignable_agents = list_assignable_agents(current_user)
                        agent_options = [None] + [a["id"] for a in assignable_agents]
                        agent_labels = {None: "Unassigned"}
                        for a in assignable_agents:
                            dept_tag = f" ({a['department']})" if a.get("department") else f" ({a['role'].title()})"
                            agent_labels[a["id"]] = f"{a['full_name']}{dept_tag}"

                        raw_agent_id = selected_row["Assigned Agent ID"]
                        current_agent_id = None if pd.isna(raw_agent_id) else int(raw_agent_id)
                        if current_agent_id not in agent_options:
                            current_agent_id = None

                        with sel_col2:
                            dept_options = list(ALLOWED_DEPARTMENTS)
                            current_dept = selected_row["Department"] if selected_row["Department"] in dept_options else "General Support"
                            new_department = st.selectbox(
                                "Department",
                                dept_options,
                                index=dept_options.index(current_dept),
                                key=f"dept_select_{selected_id}",
                            )
                            new_agent_id = st.selectbox(
                                "Assigned Agent",
                                options=agent_options,
                                index=agent_options.index(current_agent_id),
                                format_func=lambda x: agent_labels.get(x, "Unassigned"),
                                key=f"agent_select_{selected_id}",
                            )

                        with sel_col3:
                            statuses = ["Open", "In Progress", "Resolved"]
                            current_status = selected_row["Status"]
                            new_status = st.selectbox(
                                "Update Status",
                                statuses,
                                index=statuses.index(current_status) if current_status in statuses else 0,
                                key=f"status_select_{selected_id}",
                            )

                        with sel_col4:
                            with st.container(horizontal=True, gap="small"):
                                with st.container(key="save_status_btn"):
                                    if st.button("Save", use_container_width=True):
                                        status_changed = new_status != current_status
                                        assign_changed = (new_department != current_dept) or (new_agent_id != current_agent_id)
                                        if not status_changed and not assign_changed:
                                            st.toast("No changes to save.")
                                        else:
                                            try:
                                                if status_changed:
                                                    update_status_for_user(current_user, selected_id, new_status)
                                                if assign_changed:
                                                    assign_ticket_for_user(
                                                        current_user,
                                                        selected_id,
                                                        new_department,
                                                        new_agent_id,
                                                    )
                                                st.toast(f"Updated {format_ticket_id(selected_id)}.", icon="✅")
                                                st.rerun()
                                            except Exception as err:
                                                st.error(str(err))
                                if st.button("", icon=":material/open_in_full:", key="open_modal_btn", help="Open full detail modal"):
                                    ticket_detail_dialog(selected_row, current_user)
                                if st.button("", icon=":material/delete_outline:", key="delete_ticket_btn", help="Delete this ticket"):
                                    try:
                                        if delete_ticket_for_user(current_user, selected_id):
                                            st.session_state["selected_ticket_id"] = None
                                            st.toast(f"Deleted {format_ticket_id(selected_id)}.", icon="🗑️")
                                            st.rerun()
                                    except Exception as err:
                                        st.error(str(err))

                    elif can_edit_status:
                        with sel_col2:
                            st.caption(f"**Department:** {selected_row['Department'] or 'General Support'}")
                            st.caption(f"**Assigned Agent:** {selected_row.get('Assigned Agent') or 'Unassigned'}")

                        with sel_col3:
                            statuses = ["Open", "In Progress", "Resolved"]
                            current_status = selected_row["Status"]
                            new_status = st.selectbox(
                                "Update Status",
                                statuses,
                                index=statuses.index(current_status) if current_status in statuses else 0,
                                key=f"status_select_{selected_id}",
                            )

                        with sel_col4:
                            with st.container(horizontal=True, gap="small"):
                                with st.container(key="save_status_btn"):
                                    if st.button("Save", use_container_width=True):
                                        if new_status == current_status:
                                            st.toast("No changes to save.")
                                        else:
                                            try:
                                                update_status_for_user(current_user, selected_id, new_status)
                                                st.toast(f"Updated {format_ticket_id(selected_id)}.", icon="✅")
                                                st.rerun()
                                            except Exception as err:
                                                st.error(str(err))
                                if st.button("", icon=":material/open_in_full:", key="open_modal_btn", help="Open full detail modal"):
                                    ticket_detail_dialog(selected_row, current_user)

                    else:
                        with sel_col2:
                            st.caption(f"**Department:** {selected_row['Department'] or 'General Support'}")
                        with sel_col3:
                            st.caption(f"**Status:** {selected_row['Status']}")
                        with sel_col4:
                            if st.button("Full Details", icon=":material/open_in_full:", key="open_modal_btn"):
                                ticket_detail_dialog(selected_row, current_user)

                    render_ticket_sla_panel(selected_row, role=role)

                    if role in ("admin", "agent"):
                        prio_reason = str(selected_row.get("Priority Reason") or "").strip()
                        if prio_reason:
                            st.caption(f"**Priority rationale ({selected_row['Priority']}):** {prio_reason}")

                        render_complaint_boxes(
                            str(selected_row["Complaint"]),
                            str(selected_row["Suggested Reply"]),
                            category=str(selected_row["Category"]),
                            department=str(selected_row["Department"] or "General Support"),
                            reply_title="AI-Generated Suggested Reply (Internal)",
                        )

                        render_resolution_recommendations_panel(
                            selected_row,
                            current_user,
                            f"insp_{selected_id}",
                            allow_generate=True,
                        )

                        st.write("")
                        existing_resp = str(selected_row.get("Support Response") or "")
                        resp_key = f"support_resp_input_{selected_id}"
                        if resp_key not in st.session_state:
                            st.session_state[resp_key] = existing_resp

                        resp_col1, resp_col2 = st.columns([9, 3], vertical_alignment="bottom")
                        with resp_col1:
                            resp_text = st.text_area(
                                "Official Support Response (visible to customer)",
                                key=resp_key,
                                height=100,
                                placeholder="Write or customize the official response to send to the customer...",
                            )
                        with resp_col2:
                            if st.button("Use AI Draft", key=f"use_ai_draft_{selected_id}", use_container_width=True):
                                st.session_state[resp_key] = str(selected_row["Suggested Reply"] or "")
                                st.rerun()
                            with st.container(key=f"send_resp_btn_{selected_id}"):
                                if st.button("Send Response", type="primary", use_container_width=True):
                                    try:
                                        respond_to_ticket_for_user(current_user, selected_id, resp_text)
                                        st.toast(f"Response saved for {format_ticket_id(selected_id)}.", icon="📨")
                                        st.rerun()
                                    except Exception as err:
                                        st.error(str(err))
                    else:
                        support_resp = str(selected_row.get("Support Response") or "").strip()
                        display_resp = (
                            support_resp
                            if support_resp
                            else "Your complaint has been received and routed to the assigned department. No official support response has been posted yet."
                        )
                        render_complaint_boxes(
                            str(selected_row["Complaint"]),
                            display_resp,
                            category=str(selected_row["Category"]),
                            department=str(selected_row["Department"] or "General Support"),
                            reply_title="Support Response",
                        )

    # ------------------------------------------
    # PAGE: OVERVIEW & ANALYTICS (ADMIN ONLY)
    # ------------------------------------------
    elif active_page == "Overview":
        if not can_view_analytics(current_user):
            st.error("Access denied: only administrators can view analytics.")
            st.stop()

        st.markdown('<h1 class="page-title">Overview</h1>', unsafe_allow_html=True)
        st.markdown('<div class="page-subtitle">Support volume, SLA compliance, escalations, and policy targets.</div>', unsafe_allow_html=True)

        st.write("")
        render_kpi_row(df_all)

        policies = get_sla_policies()

        if df_all.empty:
            st.info("No support tickets have been submitted yet.")
        else:
            ticket_dicts = [row_to_ticket_dict(r) for _, r in df_all.iterrows()]
            sla_stats = compute_sla_analytics(ticket_dicts, policies=policies)

            st.write("")
            with st.container(border=True):
                st.markdown("**SLA Compliance & Escalations**")
                sc1, sc2, sc3, sc4 = st.columns(4)
                sc1.metric(
                    "Overall SLA Compliance",
                    f"{sla_stats['compliance_rate']}%",
                    help=f"{sla_stats['compliant_count']} of {sla_stats['total_tickets']} tickets within SLA targets",
                )
                sc2.metric(
                    "First Response SLA",
                    f"{sla_stats['first_response_rate']}%",
                    help=f"{sla_stats['first_response_met']} of {sla_stats['first_response_evaluated']} evaluated responses on time",
                )
                sc3.metric(
                    "Overdue / Approaching",
                    f"{sla_stats['overdue_active']} overdue",
                    delta=f"{sla_stats['approaching_active']} approaching",
                    delta_color="off",
                )
                sc4.metric(
                    "Escalation Queue",
                    sla_stats["escalation_count"],
                    help="Overdue active Critical or High priority tickets",
                )

                esc_rows = df_all[df_all["Needs Escalation"] == True]
                if not esc_rows.empty:
                    esc_ids = ", ".join(format_ticket_id(tid) for tid in esc_rows["ID"].tolist())
                    st.markdown(
                        f'<div class="sla-banner sla-banner-overdue" style="margin-top:10px;margin-bottom:10px;">'
                        f'<strong>Escalation Required:</strong> {len(esc_rows)} overdue Critical/High ticket(s) flagged ({html.escape(esc_ids)}).'
                        f'</div>',
                        unsafe_allow_html=True,
                    )

                render_summary_table(pd.DataFrame(sla_stats["by_priority"]))

            st.write("")
            ch1, ch2, ch3 = st.columns(3, gap="medium")
            with ch1:
                with st.container(border=True):
                    st.markdown("**Tickets by category**")
                    cat_df = (
                        df_all["Category"]
                        .value_counts()
                        .rename_axis("Category")
                        .reset_index(name="Count")
                    )
                    render_themed_bar_chart(cat_df, "Category", "Count", "#FACC15")

            with ch2:
                with st.container(border=True):
                    st.markdown("**Customer sentiment**")
                    sent_df = (
                        df_all["Sentiment"]
                        .value_counts()
                        .rename_axis("Sentiment")
                        .reset_index(name="Count")
                    )
                    sent_color = (
                        "#111827"
                        if active_theme == "Light Mode"
                        else ("#60A5FA" if active_theme == "Dark Mode" else "#3B82F6")
                    )
                    render_themed_bar_chart(sent_df, "Sentiment", "Count", sent_color)

            with ch3:
                with st.container(border=True):
                    st.markdown("**SLA status breakdown**")
                    sla_df = (
                        df_all["SLA Status"]
                        .value_counts()
                        .rename_axis("SLA Status")
                        .reset_index(name="Count")
                    )
                    render_themed_bar_chart(sla_df, "SLA Status", "Count", "#EF4444")

            st.write("")
            st.markdown("**Recent tickets**")
            render_tickets_table(df_all.head(5), include_meta=False)

        st.write("")
        with st.container(border=True):
            st.markdown("**SLA Policy Configuration (Minutes)**")
            st.caption(
                "Configure first-response and resolution deadlines per priority level. "
                "Overdue Critical and High tickets are automatically flagged for escalation."
            )
            with st.form("sla_policy_config_form"):
                edited_targets = {}
                for prio in SLA_PRIORITIES:
                    pol = policies.get(prio, {})
                    cur_resp = int(pol.get("first_response_minutes", DEFAULT_SLA_POLICIES[prio][0]))
                    cur_res = int(pol.get("resolution_minutes", DEFAULT_SLA_POLICIES[prio][1]))
                    p_col, r_col, res_col = st.columns([2.2, 4.9, 4.9], vertical_alignment="center")
                    with p_col:
                        st.markdown(priority_html(prio), unsafe_allow_html=True)
                        st.caption(
                            f"Current: {format_duration_compact(cur_resp * 60)} / {format_duration_compact(cur_res * 60)}"
                        )
                    with r_col:
                        new_resp = st.number_input(
                            f"{prio} First Response (min)",
                            min_value=1,
                            max_value=43200,
                            value=cur_resp,
                            step=5 if prio == "Critical" else 15,
                            key=f"sla_resp_{prio}",
                        )
                    with res_col:
                        new_res = st.number_input(
                            f"{prio} Resolution Target (min)",
                            min_value=1,
                            max_value=43200,
                            value=cur_res,
                            step=30,
                            key=f"sla_res_{prio}",
                        )
                    edited_targets[prio] = (int(new_resp), int(new_res))

                b_save, b_reset = st.columns([3, 2])
                with b_save:
                    save_sla_btn = st.form_submit_button("Save SLA Targets", type="primary", use_container_width=True)
                with b_reset:
                    reset_sla_btn = st.form_submit_button("Restore Defaults", use_container_width=True)

            if save_sla_btn:
                try:
                    for prio, (resp_m, res_m) in edited_targets.items():
                        update_sla_policy_for_user(current_user, prio, resp_m, res_m)
                    st.toast("SLA targets updated.", icon="✅")
                    st.rerun()
                except Exception as err:
                    st.error(str(err))

            if reset_sla_btn:
                try:
                    for prio, (resp_m, res_m) in DEFAULT_SLA_POLICIES.items():
                        update_sla_policy_for_user(current_user, prio, resp_m, res_m)
                    st.toast("Restored default SLA targets.", icon="↩️")
                    st.rerun()
                except Exception as err:
                    st.error(str(err))

    # ------------------------------------------
    # PAGE: COMPLAINT INTELLIGENCE (ADMIN ONLY)
    # ------------------------------------------
    elif active_page == "Intelligence":
        if not can_view_complaint_intelligence(current_user):
            st.error("Access denied: only administrators can access Complaint Intelligence.")
            st.stop()

        ih_left, ih_right = st.columns([8.5, 3.5], vertical_alignment="center")
        with ih_left:
            st.markdown('<h1 class="page-title">Complaint Intelligence</h1>', unsafe_allow_html=True)
            st.markdown(
                '<div class="page-subtitle">Cross-ticket pattern detection, root-cause hypotheses, business impact, and strategic recommendations.</div>',
                unsafe_allow_html=True,
            )
        with ih_right:
            refresh_intel = st.button(
                "Refresh Analysis",
                icon=":material/refresh:",
                key="refresh_intel_btn",
                type="primary",
                use_container_width=True,
            )

        intel_tickets = get_tickets_for_complaint_intelligence(current_user)
        fingerprint = compute_tickets_fingerprint(intel_tickets)

        if not intel_tickets:
            st.write("")
            with st.container(border=True):
                st.info("No complaints exist in the database yet. Complaint Intelligence activates once customer complaints are submitted.")
        else:
            force_fresh_ai = bool(refresh_intel or st.session_state.pop("intel_force_retry", False))
            intel_data = None if force_fresh_ai else get_cached_complaint_intelligence(current_user, fingerprint)
            if intel_data is None and not force_fresh_ai:
                session_fb = st.session_state.get("intel_fallback_cache")
                if isinstance(session_fb, dict) and session_fb.get("fingerprint") == fingerprint:
                    intel_data = session_fb.get("data")

            if intel_data is None:
                with st.spinner("Analyzing complaints collectively for recurring patterns and root causes..."):
                    intel_data = analyze_complaint_intelligence(intel_tickets, use_ai=True)
                    intel_data["cached"] = False
                    if intel_data.get("analysis_mode") == "AI Semantic Clustering":
                        save_complaint_intelligence_cache(
                            current_user,
                            fingerprint,
                            len(intel_tickets),
                            intel_data,
                        )
                        st.session_state.pop("intel_fallback_cache", None)
                        if force_fresh_ai:
                            st.toast("AI Semantic Clustering completed and cached.", icon="🧠")
                    else:
                        if intel_data.get("analysis_mode") == "Local Pattern Clustering":
                            st.session_state["intel_fallback_cache"] = {
                                "fingerprint": fingerprint,
                                "data": intel_data,
                            }
                        if force_fresh_ai:
                            st.toast("AI unavailable; showing Local Pattern Clustering fallback.", icon="⚠️")

            mode_raw = str(intel_data.get("analysis_mode") or "Local Pattern Clustering")
            mode_badge = html.escape(mode_raw)
            if mode_raw == "AI Semantic Clustering":
                mode_pill_cls = "pill-sla-ok"
            elif mode_raw == "Local Pattern Clustering":
                mode_pill_cls = "pill-sla-warn"
            else:
                mode_pill_cls = "pill-health-neu"

            cache_note = (
                f"Cached AI result ({format_short_date(intel_data.get('generated_at'))} UTC)"
                if intel_data.get("cached") and intel_data.get("generated_at")
                else (
                    "Temporary session fallback (not cached permanently)"
                    if mode_raw == "Local Pattern Clustering"
                    else "Freshly analyzed from live ticket data"
                )
            )
            st.markdown(
                f'<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:6px 0 10px 0;">'
                f'<span class="pill {mode_pill_cls}">{mode_badge}</span>'
                f'<span style="font-size:12px;color:var(--text-secondary);">{html.escape(cache_note)} &middot; Read-only over {len(intel_tickets)} ticket(s)</span>'
                f'</div>',
                unsafe_allow_html=True,
            )

            if mode_raw == "Local Pattern Clustering":
                fb_reason = str(intel_data.get("fallback_reason") or "AI semantic clustering was unavailable; showing deterministic local clustering.")
                fb_c1, fb_c2 = st.columns([9.0, 3.0], vertical_alignment="center")
                with fb_c1:
                    st.markdown(
                        f'<div class="sla-banner sla-banner-warn" style="margin-top:0;margin-bottom:10px;">'
                        f'<strong>Fallback Mode Active (Local Pattern Clustering):</strong> {html.escape(fb_reason)}'
                        f'</div>',
                        unsafe_allow_html=True,
                    )
                with fb_c2:
                    if st.button(
                        "Retry AI Analysis",
                        icon=":material/replay:",
                        key="retry_ai_intel_btn",
                        type="primary",
                        use_container_width=True,
                    ):
                        st.session_state.pop("intel_fallback_cache", None)
                        st.session_state["intel_force_retry"] = True
                        st.rerun()

            # Top KPI Summary Row
            k1, k2, k3, k4 = st.columns(4, gap="medium")
            with k1:
                render_kpi_card(
                    "RECURRING ISSUES",
                    '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M9 9h6v6H9z"/></svg>',
                    int(intel_data.get("recurring_issue_count", 0)),
                    f'<span class="kpi-trend-neutral">{int(intel_data.get("unclustered_ticket_count", 0))} isolated ticket(s)</span>',
                )
            with k2:
                render_kpi_card(
                    "CLUSTERED TICKETS",
                    '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9h10M7 13h7"/></svg>',
                    int(intel_data.get("clustered_ticket_count", 0)),
                    f'<span class="kpi-trend-neutral">of {int(intel_data.get("total_tickets", 0))} total complaints</span>',
                )
            with k3:
                hi_cnt = int(intel_data.get("high_impact_cluster_count", 0))
                render_kpi_card(
                    "HIGH-IMPACT ISSUES",
                    '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 9v4m0 4h.01M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/></svg>',
                    hi_cnt,
                    (
                        '<span class="kpi-trend-danger">Priority attention needed</span>'
                        if hi_cnt else '<span class="kpi-trend-neutral">No high-impact clusters</span>'
                    ),
                )
            with k4:
                unres_cnt = int(intel_data.get("unresolved_clustered_count", 0))
                render_kpi_card(
                    "UNRESOLVED IN CLUSTERS",
                    '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
                    unres_cnt,
                    (
                        '<span class="kpi-trend-warn">Open or In Progress</span>'
                        if unres_cnt else '<span class="kpi-trend-up">All clustered tickets resolved</span>'
                    ),
                )

            clusters = intel_data.get("clusters") or []
            if not clusters:
                st.write("")
                with st.container(border=True):
                    st.info(
                        intel_data.get("status_note")
                        or "No recurring multi-ticket complaint patterns were detected across existing tickets."
                    )
            else:
                # Overview Charts & Frequency Table + Executive AI Recommendations
                st.write("")
                ov_left, ov_right = st.columns([6.2, 5.8], gap="medium")
                with ov_left:
                    with st.container(border=True):
                        st.markdown("**Most Frequently Reported Problems**")
                        freq_rows = [
                            {
                                "Cluster": f"{cl['cluster_id']}: {cl['title']}",
                                "Complaints": cl["impact"]["ticket_count"],
                                "Customers": cl["impact"]["unique_customers"],
                                "Unresolved": cl["impact"]["unresolved_count"],
                                "Impact": cl["impact"]["impact_level"],
                            }
                            for cl in clusters
                        ]
                        freq_df = pd.DataFrame(freq_rows)
                        render_themed_bar_chart(freq_df, "Cluster", "Complaints", "#FACC15", height=220)
                        render_summary_table(freq_df)
 
                with ov_right:
                    with st.container(border=True):
                        st.markdown(
                            '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">'
                            '<span style="font-size:14px;font-weight:700;color:var(--text-primary);">AI Business Recommendations</span>'
                            '<span class="pill pill-health-neu">AI-Generated &middot; Admin Review</span>'
                            '</div>',
                            unsafe_allow_html=True,
                        )
                        exec_recs = intel_data.get("executive_recommendations") or []
                        if not exec_recs:
                            st.caption("No cross-cluster executive recommendations generated.")
                        else:
                            for rec in exec_recs:
                                act_esc = html.escape(str(rec.get("action") or ""))
                                exp_esc = html.escape(str(rec.get("explanation") or ""))
                                st.markdown(
                                    f'<div style="padding:8px 10px;border-radius:8px;border:1px solid var(--border-hairline);background:var(--bg-subtle);margin-bottom:8px;">'
                                    f'<div style="font-size:13px;font-weight:600;color:var(--text-primary);">&bull; {act_esc}</div>'
                                    f'<div style="font-size:12px;color:var(--text-secondary);margin-top:3px;">{exp_esc}</div>'
                                    f'</div>',
                                    unsafe_allow_html=True,
                                )

                # Interactive Complaint Cluster Explorer
                st.write("")
                with st.container(border=True):
                    st.markdown("**Complaint Clusters Explorer**")
                    st.caption("Select a recurring issue cluster to inspect verified business impact, AI root-cause hypotheses, recommendations, and the underlying tickets.")

                    cluster_labels = {
                        cl["cluster_id"]: (
                            f"{cl['cluster_id']} · {cl['title']} "
                            f"({cl['impact']['ticket_count']} tickets, {cl['impact']['impact_level']})"
                        )
                        for cl in clusters
                    }
                    cluster_ids = [cl["cluster_id"] for cl in clusters]
                    selected_cid = st.selectbox(
                        "Inspect Complaint Cluster",
                        options=cluster_ids,
                        format_func=lambda cid: cluster_labels.get(cid, cid),
                        key="intel_cluster_select",
                    )
                    selected_cluster = next(
                        (c for c in clusters if c["cluster_id"] == selected_cid),
                        clusters[0],
                    )
                    imp = selected_cluster["impact"]

                    impact_pill_cls = (
                        "pill-sla-overdue"
                        if imp["impact_level"] == "High Impact"
                        else ("pill-sla-warn" if imp["impact_level"] == "Medium Impact" else "pill-sla-ok")
                    )
                    areas = selected_cluster.get("affected_areas") or []
                    areas_html = "".join(
                        f'<span class="pill pill-health-neu">{html.escape(str(a))}</span>'
                        for a in areas
                    )

                    st.markdown(
                        f'<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:6px 0 8px 0;">'
                        f'<span style="font-size:16px;font-weight:700;color:var(--text-primary);">{html.escape(selected_cluster["title"])}</span>'
                        f'<span class="pill {impact_pill_cls}">{html.escape(imp["impact_level"])}</span>'
                        f'<span class="pill pill-status-open">{imp["ticket_count"]} Complaints ({imp["share_pct"]}%)</span>'
                        f'<span class="pill pill-health-neu">{imp["unique_customers"]} Unique Customer(s)</span>'
                        f'{areas_html}'
                        f'</div>'
                        f'<div style="font-size:13px;color:var(--text-body);margin-bottom:10px;">{html.escape(selected_cluster.get("pattern_summary") or "")}</div>',
                        unsafe_allow_html=True,
                    )

                    im1, im2, im3, im4 = st.columns(4)
                    im1.metric("Related Complaints", imp["ticket_count"])
                    im2.metric("Unique Customers", imp["unique_customers"])
                    im3.metric("Unresolved Tickets", imp["unresolved_count"])
                    im4.metric("Critical / High", imp["critical_high_count"])

                    prio_dist_str = " · ".join(
                        f"{p}: {c}" for p, c in imp["priority_distribution"].items() if c > 0
                    ) or "None"
                    sent_dist_str = " · ".join(
                        f"{s}: {c}" for s, c in imp["sentiment_distribution"].items() if c > 0
                    ) or "None"
                    cats_str = ", ".join(imp["categories"]) or "General Enquiry"
                    depts_str = ", ".join(imp["departments"]) or "General Support"

                    det_left, det_right = st.columns(2, gap="medium")
                    with det_left:
                        facts_items = "".join(
                            f'<li style="margin-bottom:4px;">{html.escape(str(f))}</li>'
                            for f in (selected_cluster.get("observed_facts") or [])
                        )
                        st.markdown(
                            f'<div class="inspector-box">'
                            f'<div class="inspector-box-title">Verified Facts &amp; Business Impact (Ticket Data)</div>'
                            f'<div style="font-size:12.5px;margin-bottom:6px;">'
                            f'<strong>Categories:</strong> {html.escape(cats_str)}<br/>'
                            f'<strong>Departments:</strong> {html.escape(depts_str)}<br/>'
                            f'<strong>Priority Distribution:</strong> {html.escape(prio_dist_str)}<br/>'
                            f'<strong>Sentiment Distribution:</strong> {html.escape(sent_dist_str)}<br/>'
                            f'<strong>Impact Summary:</strong> {html.escape(imp["impact_summary"])}'
                            f'</div>'
                            f'<ul style="margin:4px 0 0 18px;padding:0;font-size:12.5px;">{facts_items}</ul>'
                            f'</div>',
                            unsafe_allow_html=True,
                        )

                    with det_right:
                        rca_esc = html.escape(str(selected_cluster.get("root_cause_hypothesis") or ""))
                        source_esc = html.escape(str(selected_cluster.get("analysis_source") or "AI-Generated Hypothesis"))
                        cl_recs_html = "".join(
                            f'<li style="margin-bottom:6px;"><strong>{html.escape(str(r.get("action") or ""))}:</strong> '
                            f'{html.escape(str(r.get("explanation") or ""))}</li>'
                            for r in (selected_cluster.get("recommendations") or [])
                        )
                        st.markdown(
                            f'<div class="inspector-box inspector-box-reply">'
                            f'<div class="inspector-box-title">AI Root Cause Hypothesis &amp; Recommendations ({source_esc} &middot; Unverified)</div>'
                            f'<div style="font-size:12.5px;margin-bottom:8px;"><strong>Possible Root Cause:</strong> {rca_esc}</div>'
                            f'<div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.04em;color:var(--text-secondary);margin-bottom:4px;">Recommended Actions</div>'
                            f'<ul style="margin:0 0 0 18px;padding:0;font-size:12.5px;">{cl_recs_html}</ul>'
                            f'</div>',
                            unsafe_allow_html=True,
                        )

                    st.write("")
                    st.markdown("**Related Tickets in Cluster (Verified Records)**")
                    cluster_tids = set(selected_cluster.get("ticket_ids") or [])
                    cluster_df = df_all[df_all["ID"].isin(cluster_tids)]
                    if cluster_df.empty:
                        st.caption("No matching tickets currently visible.")
                    else:
                        render_tickets_table(cluster_df, include_meta=True, interactive=False)
                        st.write("")
                        insp_c1, insp_c2 = st.columns([6.5, 3.5], vertical_alignment="center")
                        with insp_c1:
                            inspect_tid = st.selectbox(
                                "Inspect ticket from cluster",
                                options=cluster_df["ID"].tolist(),
                                format_func=lambda tid: (
                                    f"{format_ticket_id(tid)} · "
                                    f"{str(cluster_df[cluster_df['ID'] == tid].iloc[0]['Customer'])} — "
                                    f"{str(cluster_df[cluster_df['ID'] == tid].iloc[0]['Summary'] or '')[:70]}"
                                ),
                                key=f"intel_inspect_sel_{selected_cid}",
                                label_visibility="collapsed",
                            )
                        with insp_c2:
                            if st.button(
                                "Inspect Ticket Details",
                                icon=":material/open_in_full:",
                                key=f"intel_open_dlg_{selected_cid}",
                                use_container_width=True,
                            ):
                                t_match = cluster_df[cluster_df["ID"] == inspect_tid]
                                if not t_match.empty:
                                    ticket_detail_dialog(t_match.iloc[0], current_user)

    # ------------------------------------------
    # PAGE: SUBMIT COMPLAINT
    # ------------------------------------------
    elif active_page == "Submit Complaint":
        if role == "admin":
            st.error("Administrators manage existing tickets and do not create new complaints.")
            st.stop()

        st.markdown('<h1 class="page-title">New Ticket</h1>', unsafe_allow_html=True)
        st.markdown(
            '<div class="page-subtitle">Submit a complaint and let ResolveAI classify, prioritize, and route it.</div>',
            unsafe_allow_html=True,
        )
        st.write("")

        with st.container(border=True):
            with st.form("complaint_form"):
                if role == "customer":
                    st.text_input("Customer name", value=current_user["full_name"], disabled=True)
                    customer_name = current_user["full_name"]
                else:
                    customer_name = st.text_input(
                        "Customer name",
                        placeholder="Enter customer name",
                    )
                complaint = st.text_area(
                    "Complaint description",
                    placeholder="Tell us what happened. Include relevant order or payment details without sharing sensitive information.",
                    height=170,
                )
                submitted = st.form_submit_button(
                    "Analyze and create ticket",
                    use_container_width=True,
                )

                if submitted:
                    try:
                        clean_name, clean_complaint, category, matches, err_msg = check_complaint_duplicates(
                            current_user, customer_name, complaint
                        )
                        if err_msg:
                            st.error(err_msg)
                        elif matches:
                            st.session_state.pop("last_ticket_id", None)
                            st.session_state["pending_duplicate_page"] = {
                                "customer_name": clean_name,
                                "complaint": clean_complaint,
                                "category": category,
                                "matches": matches,
                            }
                        else:
                            st.session_state.pop("pending_duplicate_page", None)
                            ticket_id, analysis = finalize_ticket_creation(
                                current_user, clean_name, clean_complaint, precomputed_category=category
                            )
                            st.session_state["last_ticket_id"] = ticket_id
                            st.session_state["last_analysis"] = analysis
                            st.session_state["last_complaint"] = clean_complaint
                            st.session_state["selected_ticket_id"] = ticket_id
                    except Exception as error:
                        st.error(f"Unable to create ticket: {error}")

        render_duplicate_warning_panel(
            current_user,
            "pending_duplicate_page",
            "page_dup",
            in_dialog=False,
        )

        if "last_ticket_id" in st.session_state:
            st.write("")
            st.success(f"Ticket {format_ticket_id(st.session_state['last_ticket_id'])} created successfully.")
            analysis = st.session_state["last_analysis"]

            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Category", analysis["category"])
            c2.metric("Department", analysis["department"])
            c3.metric("Priority", analysis["priority"])
            c4.metric("Status", "Open")

            if role in ("admin", "agent") and analysis.get("priority_reason"):
                st.caption(f"**Priority rationale ({analysis['priority']}):** {analysis['priority_reason']}")

            if role in ("admin", "agent"):
                render_complaint_boxes(
                    st.session_state["last_complaint"],
                    analysis["reply"],
                    category=analysis["category"],
                    department=analysis["department"],
                    reply_title="AI-Generated Suggested Reply (Internal)",
                )
            else:
                render_complaint_boxes(
                    st.session_state["last_complaint"],
                    "Your ticket has been routed to the assigned department. Track updates and support responses under My Tickets.",
                    category=analysis["category"],
                    department=analysis["department"],
                    reply_title="Ticket Status",
                )

    # ------------------------------------------
    # PAGE: USERS & TEAM (ADMIN ONLY)
    # ------------------------------------------
    elif active_page == "Users & Team":
        if not can_manage_users(current_user):
            st.error("Access denied: only administrators can manage users.")
            st.stop()

        st.markdown('<h1 class="page-title">Users & Team</h1>', unsafe_allow_html=True)
        st.markdown(
            '<div class="page-subtitle">Manage support agents, department assignments, and customer accounts.</div>',
            unsafe_allow_html=True,
        )
        st.write("")

        users_list = list_users_for_admin(current_user)
        user_rows_html = []
        for u in users_list:
            initial, av_bg, av_fg = avatar_style(u["full_name"])
            role_badge_cls = (
                "pill-status-progress" if u["role"] == "admin"
                else ("pill-status-open" if u["role"] == "agent" else "pill-health-neu")
            )
            status_badge = (
                '<span class="pill pill-health-pos">● Active</span>'
                if u["is_active"]
                else '<span class="pill pill-health-neg">● Disabled</span>'
            )
            user_rows_html.append(
                f"<tr>"
                f'<td class="td-id">#{u["id"]}</td>'
                f'<td><span class="avatar-cell"><span class="avatar-circle" style="background:{av_bg};color:{av_fg};">{initial}</span><span>{html.escape(u["full_name"])}</span></span></td>'
                f'<td>{html.escape(u["email"])}</td>'
                f'<td><span class="pill {role_badge_cls}">{html.escape(u["role"].title())}</span></td>'
                f'<td>{html.escape(u["department"] or "—")}</td>'
                f'<td>{status_badge}</td>'
                f'<td class="date-cell">{html.escape(format_short_date(u["created_at"]))}</td>'
                f"</tr>"
            )

        st.markdown(
            '<div class="tickets-table-wrap"><table class="tickets-table">'
            '<thead><tr><th>ID</th><th>Name</th><th>Email</th><th>Role</th><th>Department</th><th>Status</th><th>Created</th></tr></thead>'
            f'<tbody>{"".join(user_rows_html)}</tbody></table></div>',
            unsafe_allow_html=True,
        )

        st.write("")
        ucol1, ucol2 = st.columns(2, gap="medium")

        with ucol1:
            with st.container(border=True):
                st.markdown("**Add User / Support Agent**")
                with st.form("admin_create_user_form"):
                    new_u_name = st.text_input("Full name", placeholder="e.g., Jason Duong")
                    new_u_email = st.text_input("Email", placeholder="jason@company.com")
                    new_u_pw = st.text_input("Temporary password", type="password", placeholder="Min 8 chars, letter & digit")
                    new_u_role = st.selectbox("Role", ["agent", "customer", "admin"], format_func=lambda r: r.title())
                    new_u_dept = st.selectbox(
                        "Department (required for Support Agents)",
                        list(ALLOWED_DEPARTMENTS),
                    )
                    create_u_sub = st.form_submit_button("Create Account", use_container_width=True)

                if create_u_sub:
                    try:
                        dept_val = new_u_dept if new_u_role == "agent" else ""
                        create_user_by_admin(
                            current_user,
                            new_u_name,
                            new_u_email,
                            new_u_pw,
                            new_u_role,
                            dept_val,
                        )
                        st.toast(f"Created {new_u_role} account for {new_u_name.strip()}.", icon="✅")
                        st.rerun()
                    except Exception as err:
                        st.error(str(err))

        with ucol2:
            with st.container(border=True):
                st.markdown("**Update Role, Department & Status**")
                user_options = {u["id"]: f"#{u['id']} · {u['full_name']} ({u['email']})" for u in users_list}
                target_uid = st.selectbox(
                    "Select user",
                    options=list(user_options.keys()),
                    format_func=lambda uid: user_options[uid],
                    key="admin_edit_user_select",
                )
                target_u = next(u for u in users_list if u["id"] == target_uid)
                st.caption(
                    f"**Profile:** {target_u['full_name']} · "
                    f"Phone: {target_u.get('phone') or '—'} · "
                    f"Title: {target_u.get('job_title') or '—'} · "
                    f"Theme: {target_u.get('theme_preference', 'System Default')}"
                )
                edit_role = st.selectbox(
                    "Role",
                    list(VALID_ROLES),
                    index=list(VALID_ROLES).index(target_u["role"]),
                    format_func=lambda r: r.title(),
                    key=f"edit_role_{target_uid}",
                )
                dept_choices = list(ALLOWED_DEPARTMENTS)
                cur_u_dept = target_u["department"] if target_u["department"] in dept_choices else "General Support"
                edit_dept = st.selectbox(
                    "Department (for Support Agents)",
                    dept_choices,
                    index=dept_choices.index(cur_u_dept),
                    disabled=(edit_role != "agent"),
                    key=f"edit_dept_{target_uid}",
                )
                edit_active = st.checkbox(
                    "Account active",
                    value=target_u["is_active"],
                    key=f"edit_active_{target_uid}",
                )
                if st.button("Update User", type="primary", use_container_width=True, key="admin_update_user_btn"):
                    try:
                        update_user_by_admin(
                            current_user,
                            target_uid,
                            edit_role,
                            edit_dept if edit_role == "agent" else "",
                            edit_active,
                        )
                        st.toast(f"Updated {target_u['full_name']}.", icon="✅")
                        st.rerun()
                    except Exception as err:
                        st.error(str(err))

    # ------------------------------------------
    # PAGE: PROFILE & APPEARANCE (ALL ROLES)
    # ------------------------------------------
    elif active_page == "Profile":
        st.markdown('<h1 class="page-title">Profile & Appearance</h1>', unsafe_allow_html=True)
        st.markdown(
            '<div class="page-subtitle">Manage your personal details, password, and workspace theme preference.</div>',
            unsafe_allow_html=True,
        )
        st.write("")

        role_display = {"admin": "Administrator", "agent": "Support Agent", "customer": "Customer"}.get(
            current_user["role"], current_user["role"].title()
        )
        p_initial, p_bg, p_fg = avatar_style(current_user["full_name"])
        dept_badge = (
            f'<span class="pill pill-status-open">{html.escape(current_user["department"])}</span>'
            if current_user.get("department")
            else ""
        )

        with st.container(border=True):
            badges_html = (
                f'<span class="pill pill-status-progress">{html.escape(role_display)}</span>'
                f'{dept_badge}'
                f'<span class="pill pill-health-neu">Theme: {html.escape(active_theme)}</span>'
            )
            profile_card_html = (
                '<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">'
                '<div style="display:flex;align-items:center;gap:12px;">'
                f'<span class="avatar-circle" style="width:44px;height:44px;font-size:17px;background:{p_bg};color:{p_fg};">{p_initial}</span>'
                '<div>'
                f'<div style="font-size:17px;font-weight:700;color:var(--text-primary);">{html.escape(current_user["full_name"])}</div>'
                f'<div style="font-size:13px;color:var(--text-secondary);">{html.escape(current_user["email"])}</div>'
                '</div>'
                '</div>'
                f'<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">{badges_html}</div>'
                '</div>'
            )
            st.markdown(profile_card_html, unsafe_allow_html=True)

        st.write("")
        p_col1, p_col2 = st.columns(2, gap="medium")

        with p_col1:
            with st.container(border=True):
                st.markdown("**Personal Details**")
                with st.form("profile_details_form"):
                    edit_full_name = st.text_input(
                        "Full name",
                        value=current_user["full_name"],
                    )
                    st.text_input(
                        "Email address",
                        value=current_user["email"],
                        disabled=True,
                    )
                    st.text_input(
                        "Role",
                        value=role_display + (f" · {current_user['department']}" if current_user.get("department") else ""),
                        disabled=True,
                    )
                    edit_phone = st.text_input(
                        "Phone (optional)",
                        value=current_user.get("phone", ""),
                        placeholder="e.g., +1 555 234 5678",
                    )
                    edit_title = st.text_input(
                        "Title / Bio note (optional)",
                        value=current_user.get("job_title", ""),
                        placeholder="e.g., Senior Billing Specialist" if role != "customer" else "e.g., Preferred contact window",
                    )
                    save_prof = st.form_submit_button("Save Profile", use_container_width=True)

                if save_prof:
                    try:
                        update_own_profile(
                            current_user,
                            edit_full_name,
                            phone=edit_phone,
                            job_title=edit_title,
                        )
                        st.toast("Profile updated.", icon="✅")
                        st.rerun()
                    except Exception as err:
                        st.error(str(err))

        with p_col2:
            with st.container(border=True):
                st.markdown("**Appearance & Theme**")
                st.caption("Choose your preferred workspace appearance. Saved to your account across sessions.")
                selected_theme = st.radio(
                    "Theme",
                    list(ALLOWED_THEMES),
                    index=list(ALLOWED_THEMES).index(active_theme),
                    key="profile_theme_radio",
                    label_visibility="collapsed",
                )
                if st.button("Apply & Save Theme", type="primary", use_container_width=True, key="save_theme_btn"):
                    try:
                        update_own_theme(current_user, selected_theme)
                        st.toast(f"Theme set to {selected_theme}.", icon="🎨")
                        st.rerun()
                    except Exception as err:
                        st.error(str(err))

            st.write("")
            with st.container(border=True):
                st.markdown("**Change Password**")
                with st.form("change_password_form", clear_on_submit=True):
                    cur_pw = st.text_input("Current password", type="password")
                    new_pw = st.text_input(
                        "New password",
                        type="password",
                        placeholder="Min 8 chars, include letter & number",
                    )
                    conf_pw = st.text_input("Confirm new password", type="password")
                    pw_submit = st.form_submit_button("Update Password", use_container_width=True)

                if pw_submit:
                    if new_pw != conf_pw:
                        st.error("New passwords do not match.")
                    else:
                        try:
                            change_own_password(current_user, cur_pw, new_pw)
                            new_token = create_user_session(current_user["id"], ttl_hours=SESSION_TTL_HOURS)
                            st.session_state["auth_session_token"] = new_token
                            st.session_state["pending_cookie_sync"] = {
                                "action": "set",
                                "token": new_token,
                                "max_age": SESSION_TTL_HOURS * 3600,
                            }
                            st.success("Password updated successfully.")
                            st.rerun()
                        except Exception as err:
                            st.error(str(err))
