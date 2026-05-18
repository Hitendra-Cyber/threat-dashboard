import streamlit as st
from database import insert_login_attempt, insert_security_log, fetch_dataframe
import random

def calculate_risk_score(severity, repeat_count):
    base_scores = {"Low": 20, "Medium": 50, "High": 75, "Critical": 95}
    score = base_scores.get(severity, 10) + (repeat_count * 3)
    return min(score, 100) 

def process_threat_telemetry(ip_address, username, event_type, severity, status_override=None):
    history_df = fetch_dataframe(
        "SELECT COUNT(*) as activity_count FROM security_logs WHERE source_ip = ?", 
        (ip_address,)
    )
    historical_count = int(history_df.iloc[0]['activity_count']) if not history_df.empty else 0
    if historical_count >= 5 and severity in ["Low", "Medium"]:
        severity = "High"
    calculated_risk = calculate_risk_score(severity, historical_count)
    status = status_override if status_override else ("Blocked" if severity in ["High", "Critical"] else "Investigating")
    insert_security_log(ip_address, username, event_type, severity, status, calculated_risk)
    return severity, calculated_risk

def register_simulated_login(username, ip_address, outcome):
    insert_login_attempt(username, ip_address, outcome)
    if outcome == "FAILED":
        fail_check_df = fetch_dataframe('''
            SELECT COUNT(*) as failed_runs 
            FROM login_attempts 
            WHERE ip_address = ? AND login_status = 'FAILED'
        ''', (ip_address,))
        
        failed_count = int(fail_check_df.iloc[0]['failed_runs']) if not fail_check_df.empty else 0
        
        if failed_count >= 5:
            # Automatic Critical escalation sequence
            process_threat_telemetry(
                ip_address=ip_address,
                username=username,
                event_type="Brute Force",
                severity="Critical",
                status_override="Blocked"
            )
            return True, f"Brute Force threshold breached! Automated block enforced on IP: {ip_address}"
    return False, "Login entry committed to operational registers."