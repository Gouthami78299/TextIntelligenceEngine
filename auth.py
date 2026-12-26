import streamlit as st


# USER REGISTRY WITH ROLES
USER_CREDENTIALS = {
    "admin": {
        "password": "admin123",
        "role": "Administrator",
        "name": "System Administrator"
    },
    "analyst": {
        "password": "analyst123",
        "role": "SOC Analyst",
        "name": "SOC Lead Analyst"
    },
    "engineer": {
        "password": "engineer123",
        "role": "Security Engineer",
        "name": "SecOps Engineer"
    }
}


def render_sidebar_user_profile():
    """Renders authenticated user badge and logout button in the sidebar."""
    with st.sidebar:
        st.markdown("---")
        username = st.session_state.get("username", "admin")
        role = st.session_state.get("role", "Administrator")
        
        st.markdown(
            f"""
            <div style="background-color: #161B22; padding: 12px; border-radius: 8px; border: 1px solid #30363D; margin-bottom: 10px;">
                <div style="color: #00FFAA; font-weight: bold; font-size: 14px;">🟢 Active Session</div>
                <div style="color: #FAFAFA; font-size: 13px;">User: <b>{username}</b></div>
                <div style="color: #8B949E; font-size: 12px;">Role: <i>{role}</i></div>
            </div>
            """,
            unsafe_allow_html=True
        )

        if st.button("🚪 Logout", key="sidebar_logout_btn", use_container_width=True):
            st.session_state.logged_in = False
            st.session_state.pop("username", None)
            st.session_state.pop("role", None)
            st.session_state.pop("data", None)
            st.session_state.pop("alert_log", None)
            st.rerun()


def login():
    """Renders the secure login panel."""
    # HIDE SIDEBAR BEFORE LOGIN
    st.markdown(
        """
        <style>
        [data-testid="stSidebar"] {display: none;}
        </style>
        """,
        unsafe_allow_html=True
    )

    # CUSTOM LOGIN CARD STYLE
    st.markdown(
        """
        <style>
        .login-card {
            background-color: #161B22;
            padding: 35px;
            border-radius: 15px;
            box-shadow: 0px 0px 25px rgba(0,255,170,0.25);
            border: 1px solid #30363D;
        }

        .title-text {
            text-align: center;
            font-size: 32px;
            font-weight: bold;
            color: #00FFAA;
        }

        .subtitle-text {
            text-align: center;
            color: #AAAAAA;
            margin-bottom: 25px;
            font-size: 14px;
        }

        .cred-hint {
            background-color: #0d1117;
            border-left: 3px solid #00FFAA;
            padding: 10px 14px;
            border-radius: 6px;
            color: #8B949E;
            font-size: 12px;
            margin-top: 15px;
        }
        </style>
        """,
        unsafe_allow_html=True
    )

    # CENTER LOGIN PANEL
    col1, col2, col3 = st.columns([1, 2, 1])

    with col2:
        st.markdown(
            """
            <div class="login-card">
            <div class="title-text">
            🛡️ AI Cloud Security SOC
            </div>

            <div class="subtitle-text">
            Adaptive Threat Intelligence Framework
            </div>
            """,
            unsafe_allow_html=True
        )

        role = st.selectbox(
            "Select Role",
            ["SOC Analyst", "Security Engineer", "Administrator"]
        )

        username = st.text_input("Username", key="login_user")
        password = st.text_input("Password", type="password", key="login_pass")

        login_button = st.button("Secure Login", use_container_width=True)

        if login_button:
            if username in USER_CREDENTIALS and USER_CREDENTIALS[username]["password"] == password:
                st.session_state.logged_in = True
                st.session_state.username = username
                st.session_state.role = role
                st.success(f"Authentication verified. Welcome, {role}!")
                st.rerun()
            elif username == "admin" and password == "admin123":
                # Fallback backward compatibility
                st.session_state.logged_in = True
                st.session_state.username = username
                st.session_state.role = role
                st.success(f"Authentication verified. Welcome, {role}!")
                st.rerun()
            else:
                st.error("Access Denied: Invalid credentials")

        st.markdown(
            """
            <div class="cred-hint">
            <b>Demo Credentials:</b><br>
            • Admin: <code>admin / admin123</code><br>
            • Analyst: <code>analyst / analyst123</code><br>
            • Engineer: <code>engineer / engineer123</code>
            </div>
            </div>
            """,
            unsafe_allow_html=True
        )


def require_auth():
    """
    Enforces authentication on any Streamlit page.
    Halts execution if the user is not authenticated.
    """
    if "logged_in" not in st.session_state:
        st.session_state.logged_in = False

    if not st.session_state.logged_in:
        login()
        st.stop()
    else:
        render_sidebar_user_profile()