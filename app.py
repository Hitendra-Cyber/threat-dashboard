import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from database import init_db, fetch_dataframe, insert_security_log
from utils import process_threat_telemetry, register_simulated_login
st.set_page_config(
    page_title="SOC Cyber Threat Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

init_db()
st.markdown("""
    <style>
    /* Styling enhancements for metric cards */
    [data-testid="stMetricValue"] {
        font-family: 'Courier New', monospace;
        font-weight: bold;
        color: #00E5FF;
    }
    /* Severity Badges styles */
    .badge {
        padding: 4px 8px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 12px;
    }
    .badge-critical { background-color: #FF0055; color: white; }
    .badge-high { background-color: #FF6600; color: white; }
    .badge-medium { background-color: #FFCC00; color: black; }
    .badge-low { background-color: #00CC66; color: white; }
    </style>
""", unsafe_allow_html=True)
with st.sidebar:
    st.markdown("<h2 style='color:#00E5FF; text-align:center;'>🛡️ CYBER SOC</h2>", unsafe_allow_html=True)
    st.markdown("<p style='text-align:center; font-size:12px; color:#8A99AD;'>Command & Telemetry Center</p>", unsafe_allow_html=True)
    st.sidebar.markdown("---")
    app_mode = st.radio(
        "Navigation Matrix",
        ["Dashboard Overview", "Threat Alerts", "Login Monitoring", "IP Tracking", "Security Logs"]
    )
    st.sidebar.markdown("---")
    st.markdown("### 🛠️ Incident Simulator")
    with st.form("quick_simulator", clear_on_submit=True):
        sim_type = st.selectbox("Vector Type", ["Exploit Attempt", "Brute Force", "Port Sweep", "Malware Ingress"])
        sim_ip = st.text_input("Target Attacking IP", value="45.227.254.12")
        sim_user = st.text_input("Target User Entity", value="root")
        sim_sev = st.selectbox("Assigned Base Severity", ["Low", "Medium", "High", "Critical"])
        submit_sim = st.form_submit_button("Fire Attack Simulation Vector")
        if submit_sim:
            escalated_sev, risk = process_threat_telemetry(sim_ip, sim_user, sim_type, sim_sev)
            st.sidebar.success(f"Dispatched. Final Sev: {escalated_sev} (Score: {risk})")
if app_mode == "Dashboard Overview":
    st.markdown("<h1 style='color:#E2E8F0;'>📊 Security Operations Dashboard Overview</h1>", unsafe_allow_html=True)
    logs_df = fetch_dataframe("SELECT * FROM security_logs")
    login_df = fetch_dataframe("SELECT * FROM login_attempts")
    total_threats = len(logs_df)
    critical_threats = len(logs_df[logs_df['severity'] == 'Critical'])
    blocked_ips = logs_df[logs_df['status'] == 'Blocked']['source_ip'].nunique()
    failed_logins = len(login_df[login_df['login_status'] == 'FAILED'])
    m1, m2, m3, m4 = st.columns(4)
    m1.metric(label="TOTAL SECURITY THREATS", value=total_threats, delta=f"+{len(logs_df[logs_df['timestamp'] >= (pd.Timestamp.now() - pd.Timedelta(hours=1)).strftime('%Y-%m-%d %H:%M:%S')])} new /hr")
    m2.metric(label="CRITICAL INCIDENTS", value=critical_threats, delta="Action Required", delta_color="inverse")
    m3.metric(label="ACTIVE BLOCKED IPS", value=blocked_ips, delta="Firewall Active")
    m4.metric(label="FAILED AUTH ATTEMPTS", value=failed_logins, delta="Audit Log Active")
    st.markdown("---")
    col1, col2 = st.columns(2)
    with col1:
        st.markdown("### 📈 Threat Activity Timeline Tracking")
        logs_df['dt'] = pd.to_datetime(logs_df['timestamp'])
        timeline = logs_df.set_index('dt').resample('h').size().reset_index(name='Threat Volume')
        fig_line = px.line(timeline, x='dt', y='Threat Volume', template="plotly_dark")
        fig_line.update_traces(line_color="#00E5FF", line_width=2)
        fig_line.update_layout(plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)")
        st.plotly_chart(fig_line, use_container_width=True)
    with col2:
        st.markdown("### 🍩 Incident Severity Metrics Classification")
        sev_counts = logs_df['severity'].value_counts().reset_index()
        sev_counts.columns = ['Severity', 'Count']
        fig_pie = px.pie(
            sev_counts, values='Count', names='Severity', 
            color='Severity',
            color_discrete_map={'Critical':'#FF0055', 'High':'#FF6600', 'Medium':'#FFCC00', 'Low':'#00CC66'},
            hole=0.4, template="plotly_dark"
        )
        fig_pie.update_layout(plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)")
        st.plotly_chart(fig_pie, use_container_width=True)
    st.markdown("### 🚨 Top Queue Immediate Action Response Log Triage")
    latest_alerts = logs_df.sort_values(by='timestamp', ascending=False).head(5)
    st.table(latest_alerts[['timestamp', 'source_ip', 'event_type', 'severity', 'risk_score', 'status']])
elif app_mode == "Threat Alerts":
    st.markdown("<h1 style='color:#E2E8F0;'>🚨 Operational Threat Intelligence Matrix</h1>", unsafe_allow_html=True)
    alerts_df = fetch_dataframe("SELECT * FROM security_logs ORDER BY timestamp DESC")
    col_f1, col_f2, col_f3 = st.columns(3)
    with col_f1:
        severity_filter = st.multiselect("Filter Severity", options=["Low", "Medium", "High", "Critical"], default=["High", "Critical"])
    with col_f2:
        event_filter = st.multiselect("Filter Attack Vector Type", options=list(alerts_df['event_type'].unique()), default=list(alerts_df['event_type'].unique()))
    with col_f3:
        search_query = st.text_input("Deep String Regex Lookup (IP/User)", value="")
        
    # Execute Boolean Filter Masks
    filtered_alerts = alerts_df[
        (alerts_df['severity'].isin(severity_filter)) & 
        (alerts_df['event_type'].isin(event_filter))
    ]
    
    if search_query:
        filtered_alerts = filtered_alerts[
            (filtered_alerts['source_ip'].str.contains(search_query, case=False)) |
            (filtered_alerts['username'].str.contains(search_query, case=False))
        ]
        
    st.markdown(f"**Discovered Matches Pipeline Count:** `{len(filtered_alerts)}` historical alerts")
    
    # Visual grid view render
    for idx, row in filtered_alerts.head(25).iterrows():
        sev = row['severity']
        color_map = {"Critical": "red", "High": "orange", "Medium": "yellow", "Low": "green"}
        color = color_map.get(sev, "blue")
        
        with st.expander(f"🔴 [{sev.upper()} RISK SCORE: {row['risk_score']}] - {row['event_type']} vector intercepted from {row['source_ip']}"):
            st.markdown(f"""
            **Event Details Assessment Dashboard Matrix Summary:**
            * **Intercept Timestamp:** `{row['timestamp']}`
            * **Malicious Network Origin (IP):** `{row['source_ip']}`
            * **Target System Persona Account:** `{row['username']}`
            * **Active Lifecycle Operational Resolution Status:** `{row['status']}`
            ---
            *Remediation recommendation:* Threat telemetry requires validation profiling context parameters before lifecycle clearance override.
            """)

# -------------------------------------------------------------------
# VIEW PAGE 3: LOGIN MONITORING
# -------------------------------------------------------------------
elif app_mode == "Login Monitoring":
    st.markdown("<h1 style='color:#E2E8F0;'>🔐 Identity Verification Security Center</h1>", unsafe_allow_html=True)
    
    # Interactive simulation matrix hook inside page context
    with st.expander("🧪 Fire Simulated Live Identity Attack Sequence Grid", expanded=False):
        c1, c2, c3 = st.columns(3)
        with c1: user_target = st.text_input("Simulated Account Identity Context", "root")
        with c2: ip_target = st.text_input("Network Node Origin (IP Address String)", "198.51.100.99")
        with c3: trigger_outcome = st.selectbox("Execution Strategy Simulation Output Type", ["FAILED", "SUCCESS"])
        
        if st.button("Inject Authentication Frame Event Packet"):
            triggered, info_msg = register_simulated_login(user_target, ip_target, trigger_outcome)
            if triggered: st.error(info_msg)
            else: st.info(info_msg)
            
    # Fetch data registers
    logins = fetch_dataframe("SELECT * FROM login_attempts ORDER BY timestamp DESC")
    
    col_g1, col_g2 = st.columns([2, 1])
    
    with col_g2:
        st.markdown("### 📊 Metrics Audit Proportion Ratio")
        counts = logins['login_status'].value_counts().reset_index()
        counts.columns = ['Status', 'Total Count']
        fig_ratio = px.pie(counts, values='Total Count', names='Status', color='Status',
                           color_discrete_map={'SUCCESS': '#00CC66', 'FAILED': '#FF0055'}, template="plotly_dark")
        st.plotly_chart(fig_ratio, use_container_width=True)
        
    with col_g1:
        st.markdown("### 🚪 Historical Authentication Telemetry Logging Register")
        st.dataframe(logins.head(15), use_container_width=True)

# -------------------------------------------------------------------
# VIEW PAGE 4: IP TRACKING
# -------------------------------------------------------------------
elif app_mode == "IP Tracking":
    st.markdown("<h1 style='color:#E2E8F0;'>🌐 Suspicious Vector IP Tracking Intelligence</h1>", unsafe_allow_html=True)
    
    ip_analysis_df = fetch_dataframe("""
        SELECT source_ip, 
               COUNT(*) as attack_count, 
               MAX(risk_score) as highest_risk,
               GROUP_CONCAT(DISTINCT event_type) as attack_vectors
        FROM security_logs 
        GROUP BY source_ip 
        ORDER BY attack_count DESC
    """)
    
    # Map Risk levels dynamically
    def categorize_ip_risk(row):
        if row['highest_risk'] >= 85 or row['attack_count'] >= 10: return "Critical High Risk"
        if row['highest_risk'] >= 70: return "Elevated High Risk"
        return "Standard Baseline Monitoring"
        
    ip_analysis_df['Risk Profile Tier Classification'] = ip_analysis_df.apply(categorize_ip_risk, axis=1)
    
    st.markdown("### 📊 Top Malicious Volumetric Vector Transmissions by IP Address")
    fig_bar = px.bar(
        ip_analysis_df.head(10), x='source_ip', y='attack_count',
        color='highest_risk', color_continuous_scale=px.colors.sequential.Reds,
        labels={'source_ip': 'Origin Network Node IP', 'attack_count': 'Total Malicious Volumes Transmitted'},
        template="plotly_dark"
    )
    st.plotly_chart(fig_bar, use_container_width=True)
    
    st.markdown("### 🔍 Risk Categorization Matrix Profiling")
    st.dataframe(ip_analysis_df, use_container_width=True)

# -------------------------------------------------------------------
# VIEW PAGE 5: SECURITY LOGS
# -------------------------------------------------------------------
elif app_mode == "Security Logs":
    st.markdown("<h1 style='color:#E2E8F0;'>🗄️ Raw Audit Security Logs Ledger Archive</h1>", unsafe_allow_html=True)
    
    # Complete raw security database read operation pipeline
    master_logs = fetch_dataframe("SELECT * FROM security_logs ORDER BY timestamp DESC")
    
    # Filter Controls row
    sc1, sc2 = st.columns([3, 1])
    with sc1:
        search_filter = st.text_input("Refine Ledger Audit Records using IP / Vector Search Keyphrase matches", "")
    with sc2:
        # Export tool feature pipeline
        csv_data = master_logs.to_csv(index=False).encode('utf-8')
        st.download_button(
            label="📥 Download Dataset Archive as CSV File",
            data=csv_data,
            file_name="soc_security_logs_export.csv",
            mime="text/csv"
        )
        
    if search_filter:
        master_logs = master_logs[
            master_logs['source_ip'].str.contains(search_filter, case=False) |
            master_logs['event_type'].str.contains(search_filter, case=False) |
            master_logs['status'].str.contains(search_filter, case=False)
        ]
        
    # Implement simple programmatic dataframe pagination window view parameters
    records_per_page = 15
    total_records = len(master_logs)
    total_pages = max(1, (total_records // records_per_page) + (1 if total_records % records_per_page > 0 else 0))
    
    page_num = st.number_input(f"Pagination Selector Control Matrix (1 to {total_pages})", min_value=1, max_value=total_pages, value=1)
    start_idx = (page_num - 1) * records_per_page
    end_idx = start_idx + records_per_page
    
    st.markdown(f"Displaying indices block range `{start_idx}` through `{min(end_idx, total_records)}` out of `{total_records}` complete dataset rows matching subset conditions parameters.")
    st.dataframe(master_logs.iloc[start_idx:end_idx], use_container_width=True)