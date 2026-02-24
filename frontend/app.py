import streamlit as st
import requests
import json
import os

API_BASE_URL = "http://localhost:8000/api/v1"

# Load Custom CSS
def load_css():
    css_file = os.path.join(os.path.dirname(__file__), "style.css")
    if os.path.exists(css_file):
        with open(css_file, "r") as f:
            st.markdown(f"<style>{f.read()}</style>", unsafe_allow_html=True)

st.set_page_config(
    page_title="MCPGuard Control Panel",
    layout="wide",
    initial_sidebar_state="expanded"
)

load_css()

# --- Sidebar Navigation ---
st.sidebar.title("MCPGuard")
st.sidebar.markdown("---")
page = st.sidebar.radio("Navigation", ["Scanner", "Tool Registry", "Verify Simulation", "Audit Log"])


# --- Helpers ---
def render_badge(text, status):
    status_class = "badge-info"
    if status == "PASS" or status == "ALLOWED" or status == "SUCCESS" or status == "LOW":
        status_class = "badge-pass"
    elif status == "FAIL" or status == "BLOCKED" or status == "HIGH":
        status_class = "badge-fail"
    elif status == "WARNING" or status == "MEDIUM":
        status_class = "badge-warning"
        
    st.markdown(f'<span class="badge {status_class}">{text}</span>', unsafe_allow_html=True)

# --- Pages ---

if page == "Scanner":
    st.title("Static Analysis Scanner")
    st.markdown("Upload or paste an `mcp.json` file to identify security risks before deployment.")
    
    config_name = st.text_input("Configuration Name", placeholder="e.g., prod-filesystem-tool")
    
    # Input options
    input_method = st.radio("Input Method", ["Paste JSON", "Upload File"], horizontal=True)
    
    json_data = None
    if input_method == "Paste JSON":
        raw_json = st.text_area("Paste mcp.json content", height=300)
        if raw_json:
            try:
                json_data = json.loads(raw_json)
            except json.JSONDecodeError:
                st.error("Invalid JSON format.")
    else:
        uploaded_file = st.file_uploader("Upload mcp.json", type=["json"])
        if uploaded_file is not None:
             try:
                 json_data = json.load(uploaded_file)
             except json.JSONDecodeError:
                 st.error("Invalid JSON file.")

    if st.button("Run Security Scan", key="scan_btn") and json_data and config_name:
        with st.spinner("Analyzing rules..."):
            try:
                res = requests.post(f"{API_BASE_URL}/scan", json=json_data)
                res.raise_for_status()
                report = res.json()
                
                st.markdown("---")
                st.subheader("Scan Results")
                
                col1, col2 = st.columns([1, 3])
                with col1:
                    st.metric("Status", report["status"])
                    render_badge(report["status"], report["status"])
                with col2:
                    st.text("Computed SHA-256 Hash:")
                    st.code(report["config_hash"])
                
                if report["findings"]:
                    st.markdown("### Security Findings")
                    for finding in report["findings"]:
                        with st.expander(f"{finding['severity']} Risk: {finding['rule_id']} - {finding['description'].split(':')[0]}"):
                            render_badge(finding["severity"], finding["severity"])
                            st.markdown(f"**Description:** {finding['description']}")
                            st.markdown(f"**Remediation:** {finding['remediation']}")
                else:
                    st.success("No security issues detected. Configuration conforms to baseline rules.")
                
                if report["status"] != "FAIL":
                    if st.button("Approve & Store Hash"):
                        try:
                            approval_req = {
                                "config_name": config_name,
                                "config_data": json_data
                            }
                            app_res = requests.post(f"{API_BASE_URL}/approve", json=approval_req)
                            app_res.raise_for_status()
                            st.success(f"Configuration '{config_name}' approved successfully!")
                        except Exception as e:
                            st.error(f"Failed to approve: {e}")
                else:
                    st.error("Cannot approve configuration with HIGH severity risks. Remediation required.")
                        
            except requests.exceptions.RequestException as e:
                st.error(f"Error connecting to scanner API: {e}")

elif page == "Tool Registry":
    st.title("Tool Registry")
    st.markdown("View approved tool configurations and their known-good hashes.")
    
    try:
        res = requests.get(f"{API_BASE_URL}/configs")
        res.raise_for_status()
        configs = res.json()
        
        if not configs:
            st.info("No configurations have been approved yet.")
        else:
            for c in configs:
                with st.container():
                    col1, col2, col3 = st.columns([2, 5, 2])
                    with col1:
                        st.markdown(f"**{c['config_name']}**")
                    with col2:
                        st.code(c['config_hash'])
                    with col3:
                        status = "ACTIVE" if c['is_active'] else "INACTIVE"
                        render_badge(status, "PASS" if c['is_active'] else "FAIL")
                    st.markdown("---")
    except requests.exceptions.RequestException as e:
        st.error("Failed to load registry.")

elif page == "Verify Simulation":
    st.title("Integrity Verification (Simulation point)")
    st.markdown("Simulate an AI agent attempting to load an MCP tool configuration.")
    st.info("System verifies the structure and recomputes the hash to ensure no tampering occurred post-approval.")
    
    try:
        res = requests.get(f"{API_BASE_URL}/configs")
        if res.status_code == 200:
            configs = [c['config_name'] for c in res.json()]
        else:
            configs = []
    except:
        configs = []
    
    if not configs:
        st.warning("Please approve a configuration in the Scanner first.")
    else:
        target_config = st.selectbox("Target Configuration Name", configs)
        
        st.markdown(f"Provide the exact JSON payload for `{target_config}` to verify against its approved hash.")
        raw_json = st.text_area("mcp.json payload at runtime", height=200)
        
        if st.button("Verify Before Use") and raw_json:
            try:
                json_data = json.loads(raw_json)
                req_data = {
                    "config_name": target_config,
                    "config_data": json_data
                }
                
                with st.spinner("Verifying integrity..."):
                    v_res = requests.post(f"{API_BASE_URL}/verify", json=req_data)
                    v_res.raise_for_status()
                    result = v_res.json()
                    
                    st.markdown("---")
                    st.subheader("Enforcement Decision")
                    
                    if result["decision"] == "ALLOW":
                        render_badge(result["decision"], result["decision"])
                        st.success(result["reason"])
                    else:
                        render_badge(result["decision"], result["decision"])
                        st.error(result["reason"])
                        
                    st.markdown("**Computed Hash during verification:**")
                    st.code(result["computed_hash"])
                    
            except json.JSONDecodeError:
                st.error("Invalid JSON.")
            except Exception as e:
                st.error(f"Verification call failed: {e}")

elif page == "Audit Log":
    st.title("Audit Log")
    st.markdown("Immutable record of all scanning, approval, and verification events.")
    
    try:
        res = requests.get(f"{API_BASE_URL}/audit?limit=100")
        res.raise_for_status()
        logs = res.json()
        
        if not logs:
            st.info("No events logged yet.")
        else:
            # Render as a simple table using markdown
            st.markdown("| Timestamp | Action | Target | Decision | Reason |")
            st.markdown("|---|---|---|---|---|")
            for log in logs:
                ts = log['timestamp'].split('T')[0] + " " + log['timestamp'].split('T')[1][:8] if log['timestamp'] else "N/A"
                st.markdown(f"| {ts} | `{log['action']}` | {log['config_name']} | **{log['result']}** | {log['reason']} |")
                
    except requests.exceptions.RequestException as e:
        st.error("Failed to load audit logs.")
