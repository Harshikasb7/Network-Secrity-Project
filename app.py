
import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import sqlite3
import hashlib
import json
import ipaddress
from datetime import datetime

# --------------------------------------------------
# 1. PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="NetLedger | Network Security Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# --------------------------------------------------
# 2. PROFESSIONAL DARK THEME - VISIBLE TEXT
# --------------------------------------------------

st.markdown("""
<style>
.stApp {
    background-color: #08111F;
    color: #FFFFFF;
}

.stApp p, .stApp label, .stApp li, .stApp span,
.stApp h1, .stApp h2, .stApp h3, .stApp h4 {
    color: #FFFFFF !important;
}

[data-testid="stSidebar"] {
    background-color: #101E30 !important;
}

[data-testid="stSidebar"] * {
    color: #FFFFFF !important;
}

.main-title {
    background: linear-gradient(110deg, #102B43, #102238);
    border: 1px solid #20CFC3;
    border-radius: 15px;
    padding: 24px;
    margin-bottom: 24px;
}

.main-title h1 {
    color: #4DE1D0 !important;
    font-size: 36px;
    font-weight: 800;
    margin-bottom: 5px;
}

.main-title p {
    color: #FFFFFF !important;
    font-size: 15px;
}

div[data-testid="stMetric"] {
    background: #14283D;
    border: 1px solid #20AFA9;
    border-radius: 12px;
    padding: 17px;
}

div[data-testid="stMetricLabel"],
div[data-testid="stMetricValue"],
div[data-testid="stMetricDelta"] {
    color: #FFFFFF !important;
}

.stButton > button,
.stDownloadButton > button {
    background-color: #087E8B !important;
    color: #FFFFFF !important;
    border: 1px solid #4DE1D0 !important;
    border-radius: 8px !important;
    font-weight: bold !important;
    min-height: 42px;
}

.stButton > button:hover,
.stDownloadButton > button:hover {
    background-color: #10A6A6 !important;
    color: #FFFFFF !important;
}

.stTextInput input,
.stTextArea textarea,
.stNumberInput input {
    background-color: #172B40 !important;
    color: #FFFFFF !important;
    border: 1px solid #4DE1D0 !important;
}

.stSelectbox div[data-baseweb="select"] > div {
    background-color: #172B40 !important;
    color: #FFFFFF !important;
}

.stSelectbox div[data-baseweb="select"] * {
    color: #FFFFFF !important;
}

[data-testid="stFileUploader"] {
    background-color: #14283D;
    border: 1px dashed #4DE1D0;
    border-radius: 10px;
    padding: 10px;
}

[data-testid="stFileUploader"] * {
    color: #FFFFFF !important;
}

[data-testid="stAlert"] * {
    color: #FFFFFF !important;
}

[data-testid="stDataFrame"] {
    border: 1px solid #24465E;
}

hr {
    border-color: #24465E;
}

a {
    color: #4DE1D0 !important;
}

footer {
    visibility: hidden;
}
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------
# 3. DATABASE CONNECTION
# --------------------------------------------------

DB_NAME = "netledger.db"

def get_connection():
    return sqlite3.connect(DB_NAME, check_same_thread=False)

def initialize_database():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT,
            source_ip TEXT,
            severity TEXT,
            description TEXT,
            status TEXT,
            created_at TEXT,
            updated_at TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            record_type TEXT,
            record_json TEXT,
            previous_hash TEXT,
            record_hash TEXT
        )
    """)

    conn.commit()
    conn.close()

initialize_database()


# --------------------------------------------------
# 4. SAMPLE NETWORK DATA GENERATOR
# --------------------------------------------------

def generate_sample_data(rows=600):
    rng = np.random.default_rng(42)

    internal_ips = [
        f"192.168.1.{i}" for i in range(10, 80)
    ]

    external_ips = [
        "8.8.8.8",
        "1.1.1.1",
        "203.0.113.25",
        "198.51.100.77",
        "45.33.32.156",
        "91.121.87.12"
    ]

    protocols = ["TCP", "UDP", "HTTP", "HTTPS", "DNS", "ICMP"]
    actions = ["ALLOW", "ALLOW", "ALLOW", "BLOCK"]

    suspicious_ports = [23, 445, 3389, 4444, 6667, 1337]
    normal_ports = [53, 80, 443, 8080, 22, 25, 110, 143]

    data = []

    for _ in range(rows):
        src_ip = rng.choice(internal_ips + external_ips)
        dst_ip = rng.choice(internal_ips + external_ips)

        if rng.random() < 0.12:
            src_port = int(rng.choice(suspicious_ports))
        else:
            src_port = int(rng.choice(normal_ports))

        dst_port = int(rng.choice(normal_ports + suspicious_ports))

        if rng.random() < 0.08:
            byte_count = int(rng.integers(5_000_001, 12_000_000))
        else:
            byte_count = int(rng.integers(100, 2_000_000))

        data.append({
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": str(rng.choice(protocols)),
            "bytes": byte_count,
            "action": str(rng.choice(actions))
        })

    return pd.DataFrame(data)


# --------------------------------------------------
# 5. DATA VALIDATION AND CSV UPLOAD
# --------------------------------------------------

def normalize_dataset(uploaded_df):
    df = uploaded_df.copy()

    df.columns = [
        str(column).strip().lower().replace(" ", "_")
        for column in df.columns
    ]

    aliases = {
        "source_ip": "src_ip",
        "src": "src_ip",
        "destination_ip": "dst_ip",
        "dest_ip": "dst_ip",
        "destination": "dst_ip",
        "source_port": "src_port",
        "destination_port": "dst_port",
        "data_bytes": "bytes",
        "packet_size": "bytes",
        "time": "timestamp"
    }

    df = df.rename(columns=aliases)

    required = ["src_ip", "dst_ip", "protocol", "bytes"]
    missing = [col for col in required if col not in df.columns]

    if missing:
        raise ValueError(
            "Missing required columns: " + ", ".join(missing)
        )

    if "timestamp" not in df.columns:
        df["timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if "src_port" not in df.columns:
        df["src_port"] = 0

    if "dst_port" not in df.columns:
        df["dst_port"] = 0

    if "action" not in df.columns:
        df["action"] = "ALLOW"

    df["src_ip"] = df["src_ip"].astype(str).str.strip()
    df["dst_ip"] = df["dst_ip"].astype(str).str.strip()
    df["protocol"] = df["protocol"].astype(str).str.upper()
    df["action"] = df["action"].astype(str).str.upper()

    for column in ["bytes", "src_port", "dst_port"]:
        df[column] = pd.to_numeric(df[column], errors="coerce")

    if df[["bytes", "src_port", "dst_port"]].isna().any().any():
        raise ValueError("Bytes and port columns must contain valid numbers.")

    if (df["bytes"] < 0).any():
        raise ValueError("Bytes cannot be negative.")

    if not df["src_port"].between(0, 65535).all():
        raise ValueError("Source ports must be between 0 and 65535.")

    if not df["dst_port"].between(0, 65535).all():
        raise ValueError("Destination ports must be between 0 and 65535.")

    for column in ["src_ip", "dst_ip"]:
        invalid = [
            ip for ip in df[column]
            if not is_valid_ip(ip)
        ]
        if invalid:
            raise ValueError(
                f"Invalid IP address found in {column}: {invalid[0]}"
            )

    df["bytes"] = df["bytes"].astype(int)
    df["src_port"] = df["src_port"].astype(int)
    df["dst_port"] = df["dst_port"].astype(int)

    return df[
        ["timestamp", "src_ip", "dst_ip", "src_port",
         "dst_port", "protocol", "bytes", "action"]
    ]


def is_valid_ip(value):
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


# --------------------------------------------------
# 6. THREAT DETECTION RULES
# --------------------------------------------------

SUSPICIOUS_PORTS = {23, 445, 3389, 4444, 6667, 1337}
KNOWN_EXTERNAL_IPS = {"8.8.8.8", "1.1.1.1"}

def detect_threats(df):
    results = []

    for _, row in df.iterrows():
        reasons = []

        if row["bytes"] > 5_000_000:
            reasons.append("Unusually high data transfer")

        if (
            int(row["src_port"]) in SUSPICIOUS_PORTS
            or int(row["dst_port"]) in SUSPICIOUS_PORTS
        ):
            reasons.append("Suspicious network port")

        try:
            source_is_global = ipaddress.ip_address(
                row["src_ip"]
            ).is_global

            if (
                source_is_global
                and row["src_ip"] not in KNOWN_EXTERNAL_IPS
            ):
                reasons.append("Unrecognized external source IP")
        except ValueError:
            pass

        if row["action"] == "BLOCK":
            reasons.append("Blocked network connection")

        if reasons:
            result = row.to_dict()
            result["threat_reason"] = "; ".join(reasons)

            if len(reasons) >= 3:
                result["severity"] = "CRITICAL"
            elif len(reasons) == 2:
                result["severity"] = "HIGH"
            else:
                result["severity"] = "MEDIUM"

            results.append(result)

    return pd.DataFrame(results)


# --------------------------------------------------
# 7. BLOCKCHAIN-STYLE SHA-256 AUDIT CHAIN
# --------------------------------------------------

def add_audit_record(record_type, record_data):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT record_hash
        FROM audit_records
        ORDER BY id DESC
        LIMIT 1
    """)

    previous = cursor.fetchone()
    previous_hash = previous[0] if previous else "GENESIS"

    timestamp = datetime.now().isoformat(timespec="seconds")

    record_json = json.dumps(
        record_data,
        sort_keys=True,
        default=str
    )

    content = (
        timestamp
        + record_type
        + record_json
        + previous_hash
    )

    record_hash = hashlib.sha256(
        content.encode("utf-8")
    ).hexdigest()

    cursor.execute("""
        INSERT INTO audit_records
        (timestamp, record_type, record_json, previous_hash, record_hash)
        VALUES (?, ?, ?, ?, ?)
    """, (
        timestamp,
        record_type,
        record_json,
        previous_hash,
        record_hash
    ))

    conn.commit()
    conn.close()


def verify_audit_chain():
    conn = get_connection()

    rows = conn.execute("""
        SELECT timestamp, record_type, record_json,
               previous_hash, record_hash
        FROM audit_records
        ORDER BY id
    """).fetchall()

    conn.close()

    expected_previous = "GENESIS"

    for row in rows:
        timestamp, record_type, record_json, previous_hash, saved_hash = row

        if previous_hash != expected_previous:
            return False, "Previous hash does not match."

        content = (
            timestamp
            + record_type
            + record_json
            + previous_hash
        )

        calculated_hash = hashlib.sha256(
            content.encode("utf-8")
        ).hexdigest()

        if calculated_hash != saved_hash:
            return False, "Record hash verification failed."

        expected_previous = saved_hash

    return True, "All audit records passed hash verification."


def load_incidents():
    conn = get_connection()
    df = pd.read_sql_query("""
        SELECT * FROM incidents
        ORDER BY id DESC
    """, conn)
    conn.close()
    return df


# --------------------------------------------------
# 8. SESSION STATE AND INITIAL DATA
# --------------------------------------------------

if "network_data" not in st.session_state:
    st.session_state.network_data = generate_sample_data()

if "threat_data" not in st.session_state:
    st.session_state.threat_data = detect_threats(
        st.session_state.network_data
    )


# --------------------------------------------------
# 9. HEADER AND SIDEBAR NAVIGATION
# --------------------------------------------------

st.markdown("""
<div class="main-title">
    <h1>🛡️ NETLEDGER</h1>
    <p>Network Security Analytics and Blockchain Audit Platform</p>
    <p>Monitor network activity • Detect threats • Verify audit integrity</p>
</div>
""", unsafe_allow_html=True)

st.sidebar.title("🛡️ NETLEDGER")
st.sidebar.caption("Cybersecurity Management Platform")
st.sidebar.markdown("---")

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Dashboard",
        "Network Analytics",
        "Threat Detection",
        "Blockchain Audit",
        "Reports"
    ]
)

st.sidebar.markdown("---")
st.sidebar.info(
    "NetLedger uses sample or uploaded network traffic data "
    "for demonstration and analysis."
)

# CSV upload available from every page
with st.sidebar.expander("Upload Network CSV"):
    uploaded_file = st.file_uploader(
        "Choose a CSV file",
        type=["csv"],
        key="network_csv"
    )

    if uploaded_file is not None:
        if st.button("Import CSV", use_container_width=True):
            try:
                uploaded_df = pd.read_csv(uploaded_file)
                cleaned_df = normalize_dataset(uploaded_df)

                st.session_state.network_data = cleaned_df
                st.session_state.threat_data = detect_threats(cleaned_df)

                st.success(
                    f"Successfully imported {len(cleaned_df)} records."
                )

                add_audit_record("CSV_IMPORTED", {
                    "rows": len(cleaned_df),
                    "columns": list(cleaned_df.columns)
                })

            except Exception as error:
                st.error(f"CSV import failed: {error}")


df = st.session_state.network_data
threats = st.session_state.threat_data


# --------------------------------------------------
# 10. DASHBOARD
# --------------------------------------------------

if page == "Dashboard":

    st.title("📊 Security Dashboard")
    st.write("Overview of network traffic and security activity.")

    total_traffic = len(df)
    total_threats = len(threats)
    blocked = int((df["action"] == "BLOCK").sum())
    allowed = int((df["action"] == "ALLOW").sum())

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Network Records", f"{total_traffic:,}")
    c2.metric("Detected Threats", f"{total_threats:,}")
    c3.metric("Blocked Connections", f"{blocked:,}")
    c4.metric("Allowed Connections", f"{allowed:,}")

    st.markdown("---")

    left, right = st.columns(2)

    with left:
        st.subheader("Network Protocol Distribution")

        protocol_data = (
            df["protocol"].value_counts().reset_index()
        )
        protocol_data.columns = ["Protocol", "Count"]

        fig = px.pie(
            protocol_data,
            names="Protocol",
            values="Count",
            hole=0.45,
            title="Traffic by Protocol"
        )

        fig.update_layout(
            template="plotly_dark",
            paper_bgcolor="#08111F",
            plot_bgcolor="#08111F",
            font_color="white"
        )

        st.plotly_chart(fig, use_container_width=True)

    with right:
        st.subheader("Network Connection Status")

        action_data = df["action"].value_counts().reset_index()
        action_data.columns = ["Action", "Count"]

        fig = px.bar(
            action_data,
            x="Action",
            y="Count",
            color="Action",
            title="Allowed vs Blocked Connections"
        )

        fig.update_layout(
            template="plotly_dark",
            paper_bgcolor="#08111F",
            plot_bgcolor="#08111F",
            font_color="white"
        )

        st.plotly_chart(fig, use_container_width=True)

    st.subheader("Recent Network Activity")
    st.dataframe(df.tail(10), use_container_width=True, hide_index=True)

    st.subheader("Recent Threat Alerts")

    if not threats.empty:
        st.dataframe(
            threats.head(10),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.success("No threats detected in the current dataset.")


# --------------------------------------------------
# 11. NETWORK ANALYTICS
# --------------------------------------------------

elif page == "Network Analytics":

    st.title("🌐 Network Analytics")
    st.write("Explore traffic patterns, protocols, IP addresses and data usage.")

    c1, c2 = st.columns(2)

    with c1:
        protocol_filter = st.selectbox(
            "Select Protocol",
            ["All"] + sorted(df["protocol"].unique().tolist())
        )

    with c2:
        action_filter = st.selectbox(
            "Select Connection Status",
            ["All", "ALLOW", "BLOCK"]
        )

    filtered = df.copy()

    if protocol_filter != "All":
        filtered = filtered[
            filtered["protocol"] == protocol_filter
        ]

    if action_filter != "All":
        filtered = filtered[
            filtered["action"] == action_filter
        ]

    st.metric("Filtered Network Records", len(filtered))

    st.subheader("Traffic by Protocol")

    protocol_counts = (
        filtered["protocol"].value_counts().reset_index()
    )
    protocol_counts.columns = ["Protocol", "Count"]

    fig = px.bar(
        protocol_counts,
        x="Protocol",
        y="Count",
        color="Protocol",
        title="Protocol Usage"
    )

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#08111F",
        plot_bgcolor="#08111F",
        font_color="white"
    )

    st.plotly_chart(fig, use_container_width=True)

    left, right = st.columns(2)

    with left:
        st.subheader("Top Source IP Addresses")

        source_counts = (
            filtered["src_ip"].value_counts()
            .head(10).reset_index()
        )
        source_counts.columns = ["Source IP", "Connections"]

        fig = px.bar(
            source_counts,
            x="Connections",
            y="Source IP",
            orientation="h",
            title="Top 10 Source IPs"
        )

        fig.update_layout(
            template="plotly_dark",
            paper_bgcolor="#08111F",
            plot_bgcolor="#08111F",
            font_color="white"
        )

        st.plotly_chart(fig, use_container_width=True)

    with right:
        st.subheader("Traffic Volume")

        fig = px.histogram(
            filtered,
            x="bytes",
            nbins=30,
            title="Distribution of Data Transfer"
        )

        fig.update_layout(
            template="plotly_dark",
            paper_bgcolor="#08111F",
            plot_bgcolor="#08111F",
            font_color="white"
        )

        st.plotly_chart(fig, use_container_width=True)

    st.subheader("Filtered Network Records")
    st.dataframe(filtered, use_container_width=True, hide_index=True)


# --------------------------------------------------
# 12. THREAT DETECTION
# --------------------------------------------------

elif page == "Threat Detection":

    st.title("🚨 Threat Detection Center")

    st.write(
        "Rule-based detection identifies suspicious network activity. "
        "This demonstration does not use AI or machine learning."
    )

    if st.button("Run Threat Detection", use_container_width=True):
        st.session_state.threat_data = detect_threats(
            st.session_state.network_data
        )
        st.success("Threat detection completed.")

    threats = st.session_state.threat_data

    t1, t2, t3 = st.columns(3)

    t1.metric("Total Threats", len(threats))

    if not threats.empty:
        critical_count = int(
            (threats["severity"] == "CRITICAL").sum()
        )
        high_count = int(
            (threats["severity"] == "HIGH").sum()
        )
    else:
        critical_count = 0
        high_count = 0

    t2.metric("Critical Threats", critical_count)
    t3.metric("High Threats", high_count)

    st.markdown("---")
    st.subheader("Detection Rules")

    st.markdown("""
    1. **Large Data Transfer:** Detects records exceeding 5 MB.
    2. **Suspicious Ports:** Identifies activity involving selected ports.
    3. **Unknown External Source:** Flags unrecognized globally routable source IPs.
    4. **Blocked Connections:** Identifies network connections marked BLOCK.
    """)

    st.subheader("Detected Threat Records")

    if threats.empty:
        st.success("No suspicious activity found.")
    else:
        st.dataframe(
            threats,
            use_container_width=True,
            hide_index=True
        )

        csv_data = threats.to_csv(index=False).encode("utf-8")

        st.download_button(
            "Download Threat Report",
            data=csv_data,
            file_name="netledger_threat_report.csv",
            mime="text/csv"
        )

        st.subheader("Threat Severity Distribution")

        severity_data = (
            threats["severity"].value_counts().reset_index()
        )
        severity_data.columns = ["Severity", "Count"]

        fig = px.pie(
            severity_data,
            names="Severity",
            values="Count",
            hole=0.4,
            title="Threats by Severity"
        )

        fig.update_layout(
            template="plotly_dark",
            paper_bgcolor="#08111F",
            font_color="white"
        )

        st.plotly_chart(fig, use_container_width=True)


# --------------------------------------------------
# 13. BLOCKCHAIN AUDIT
# --------------------------------------------------

elif page == "Blockchain Audit":

    st.title("⛓️ Blockchain Audit Ledger")

    st.write(
        "This module demonstrates a local, hash-linked audit chain "
        "using SHA-256. It is not a decentralized public blockchain."
    )

    conn = get_connection()

    audit_df = pd.read_sql_query("""
        SELECT * FROM audit_records
        ORDER BY id DESC
    """, conn)

    conn.close()

    st.metric("Total Audit Records", len(audit_df))

    st.markdown("---")

    st.subheader("Create Audit Snapshot")

    if st.button("Record Current Network Snapshot"):
        snapshot = {
            "total_records": len(df),
            "total_threats": len(threats),
            "blocked_connections": int(
                (df["action"] == "BLOCK").sum()
            ),
            "recorded_at": datetime.now().isoformat(
                timespec="seconds"
            )
        }

        add_audit_record("NETWORK_SNAPSHOT", snapshot)
        st.success("Network snapshot added to the audit chain.")
        st.rerun()

    st.subheader("Verify Audit Chain")

    if st.button("Verify SHA-256 Integrity"):
        valid, message = verify_audit_chain()

        if valid:
            st.success("INTEGRITY VERIFIED: " + message)
        else:
            st.error("INTEGRITY WARNING: " + message)

    st.markdown("---")
    st.subheader("Audit Ledger Records")

    if audit_df.empty:
        st.info("No audit records yet. Create a snapshot.")
    else:
        st.dataframe(
            audit_df,
            use_container_width=True,
            hide_index=True
        )

        st.caption(
            "Each record stores its own hash and the previous record's hash."
        )


# --------------------------------------------------
# 14. REPORTS
# --------------------------------------------------

elif page == "Reports":

    st.title("📑 Security Reports")

    st.write(
        "Generate downloadable reports from the current network dataset."
    )

    threats = st.session_state.threat_data

    total_records = len(df)
    total_threats = len(threats)
    total_blocked = int((df["action"] == "BLOCK").sum())

    report_summary = pd.DataFrame({
        "Metric": [
            "Total Network Records",
            "Detected Threats",
            "Blocked Connections",
            "Allowed Connections"
        ],
        "Value": [
            total_records,
            total_threats,
            total_blocked,
            int((df["action"] == "ALLOW").sum())
        ]
    })

    st.subheader("Report Summary")
    st.dataframe(
        report_summary,
        use_container_width=True,
        hide_index=True
    )

    st.subheader("Download Reports")

    network_csv = df.to_csv(index=False).encode("utf-8")

    st.download_button(
        "Download Network Traffic CSV",
        data=network_csv,
        file_name="netledger_network_report.csv",
        mime="text/csv"
    )

    threat_csv = threats.to_csv(index=False).encode("utf-8")

    st.download_button(
        "Download Threat Analysis CSV",
        data=threat_csv,
        file_name="netledger_threat_report.csv",
        mime="text/csv"
    )

    incident_df = load_incidents()
    incident_csv = incident_df.to_csv(index=False).encode("utf-8")

    st.download_button(
        "Download Incident Report CSV",
        data=incident_csv,
        file_name="netledger_incident_report.csv",
        mime="text/csv"
    )

    st.markdown("---")
    st.caption(
        "NetLedger | Network Security Analytics and Blockchain Audit Platform"
    )
