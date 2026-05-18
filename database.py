import sqlite3
import pandas as pd
from datetime import datetime, timedelta
import random

DB_NAME = "cyber_security_soc.db"

def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            username TEXT,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            risk_score INTEGER NOT NULL
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            login_status TEXT NOT NULL,
            timestamp TEXT NOT NULL
        )
    ''')
    
    conn.commit()
    
    # Check if data already exists to prevent duplicate seeding
    cursor.execute("SELECT COUNT(*) FROM security_logs")
    if cursor.fetchone()[0] == 0:
        seed_mock_data(conn)
        
    conn.close()

def seed_mock_data(conn):
    """Generates realistic historical cyber metrics."""
    ips = ["192.168.1.50", "10.0.0.12", "185.220.101.5", "45.132.22.11", "198.51.100.42", "82.102.23.4"]
    users = ["admin", "root", "jdoe", "db_user", "api_service", "guest"]
    event_types = ["Brute Force", "SQL Injection", "Port Scan", "Phishing Link Clicked", "Unauthorized Access"]
    severities = ["Low", "Medium", "High", "Critical"]
    now = datetime.now()
    for _ in range(150):
        ts = (now - timedelta(minutes=random.randint(1, 1440))).strftime('%Y-%m-%d %H:%M:%S')
        ip = random.choice(ips)
        user = random.choice(users) if random.random() > 0.3 else "N/A"
        evt = random.choice(event_types)
        sev = random.choices(severities, weights=[40, 35, 18, 7], k=1)[0]
        if sev == "Critical":
            risk = random.randint(85, 100)
            status = "Blocked"
        elif sev == "High":
            risk = random.randint(70, 84)
            status = "Flagged"
        elif sev == "Medium":
            risk = random.randint(40, 69)
            status = "Investigating"
        else:
            risk = random.randint(10, 39)
            status = "Resolved"
            
        conn.execute('''
            INSERT INTO security_logs (timestamp, source_ip, username, event_type, severity, status, risk_score)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (ts, ip, user, evt, sev, status, risk))
        
    # Seed login monitoring specific historical sequences
    for _ in range(100):
        ts = (now - timedelta(minutes=random.randint(1, 1440))).strftime('%Y-%m-%d %H:%M:%S')
        ip = random.choice(ips)
        user = random.choice(users)
        status = random.choices(["SUCCESS", "FAILED"], weights=[75, 25], k=1)[0]
        
        conn.execute('''
            INSERT INTO login_attempts (username, ip_address, login_status, timestamp)
            VALUES (?, ?, ?, ?)
        ''', (user, ip, status, ts))
        
    conn.commit()

# --- Query Engine Functions ---

def fetch_dataframe(query, params=()):
    conn = get_db_connection()
    df = pd.read_sql_query(query, conn, params=params)
    conn.close()
    return df

def insert_security_log(ip, username, event_type, severity, status, risk_score):
    conn = get_db_connection()
    ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    conn.execute('''
        INSERT INTO security_logs (timestamp, source_ip, username, event_type, severity, status, risk_score)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', (ts, ip, username, event_type, severity, status, risk_score))
    conn.commit()
    conn.close()

def insert_login_attempt(username, ip_address, status):
    conn = get_db_connection()
    ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    conn.execute('''
        INSERT INTO login_attempts (username, ip_address, login_status, timestamp)
        VALUES (?, ?, ?, ?)
    ''', (username, ip_address, status, ts))
    conn.commit()
    conn.close()