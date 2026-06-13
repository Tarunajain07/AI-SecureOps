import streamlit as st
import pandas as pd
import plotly.express as px
from capture.packet_capture import PacketSniffer
from scanner.nmap_scanner import scan_target as scan_nmap_target
from scanner.trivy_scanner import scan_target as scan_trivy_target
from scanner.gitleaks_scanner import scan_secrets as scan_gitleaks
from analyzer.feature_extractor import PacketFeatureExtractor
from analyzer.protocol_analyzer import ProtocolAnalyzer
from ai.predict import predict_anomalies
from ai.train import train_and_persist_model
from ai.model import DEFAULT_MODEL_PATH
from utils.threat_intel import (
    check_ip_reputation,
    check_port_reputation
)
import os
import json
from ai.garak_scanner import scan_prompt as scan_garak
from threat_intel.feed_aggregator import enrich_dataframe
# Set page configuration with a modern, high-end theme
st.set_page_config(
    page_title="AI SecureOps - Security Suite",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)
# Premium UI styling via custom CSS injection
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;600;700&display=swap');
    
    html, body, [class*="css"] {
        font-family: 'Inter', sans-serif;
    }
    
    .main-title {
        font-size: 2.5rem;
        font-weight: 700;
        background: linear-gradient(135deg, #00f2fe 0%, #4facfe 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin-bottom: 0.5rem;
    }
    
    .sub-title {
        font-size: 1.1rem;
        color: #8892b0;
        margin-bottom: 2rem;
    }
    
    .metric-card {
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.1);
        padding: 1.5rem;
        border-radius: 12px;
        text-align: center;
        box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
        transition: transform 0.2s ease;
    }
    .metric-card:hover {
        transform: translateY(-5px);
        border-color: #00f2fe;
    }
    .metric-value {
        font-size: 2rem;
        font-weight: 700;
        color: #ffffff;
    }
    .metric-label {
        font-size: 0.85rem;
        color: #8892b0;
        text-transform: uppercase;
        letter-spacing: 1px;
        margin-top: 0.5rem;
    }
    </style>
    """,
    unsafe_allow_html=True
)
# Sidebar Configuration Controls for AI Engine
st.sidebar.header("🧠 AI Engine Status")
# Check if model exists
model_exists = os.path.exists(DEFAULT_MODEL_PATH)
status_color = "#00f2fe" if model_exists else "#ff4b4b"
status_text = "Model Active" if model_exists else "Model Inactive (Fallback Rule-based)"
st.sidebar.markdown(f"Status: **<span style='color:{status_color}'>{status_text}</span>**", unsafe_allow_html=True)
st.sidebar.caption(f"Default Path: `{DEFAULT_MODEL_PATH}`")
if "packet_data" in st.session_state and len(st.session_state["packet_data"]) >= 5:
    st.sidebar.markdown("---")
    st.sidebar.markdown("### 🎓 Training Actions")
    st.sidebar.markdown("Train a custom Isolation Forest anomaly model on the currently captured packet logs:")
    
    contamination = st.sidebar.slider("AI Contamination Ratio", 0.01, 0.20, 0.05, 0.01)
    
    if st.sidebar.button("🎓 Train & Save AI Model", use_container_width=True):
        with st.sidebar.spinner("Training Isolation Forest..."):
            train_df = PacketFeatureExtractor.to_dataframe(st.session_state["packet_data"])
            success = train_and_persist_model(train_df, contamination=contamination)
            if success:
                st.sidebar.success("AI Model successfully trained and saved!")
                st.rerun()
            else:
                st.sidebar.error("Training failed. Please check logs.")
else:
    st.sidebar.markdown("---")
    st.sidebar.info("💡 Tip: Capture at least 5 packets under the 'Network Traffic Analyzer' tab to train the AI model.")
# Header Section
st.markdown('<div class="main-title">🛡️ AI SecureOps</div>', unsafe_allow_html=True)
st.markdown('<div class="sub-title">AI-Powered Network Traffic Analyzer & Vulnerability Assessment Platform</div>', unsafe_allow_html=True)
# Create Navigation Tabs
tab_capture, tab_scan, tab_dpi, tab_secrets, tab_ai_security = st.tabs(["🚦 Network Traffic Analyzer", "🔍 Vulnerability Scanner", "🔎 Deep Packet Inspection (DPI)", "🔐 Secret Scanner", "🤖 AI Security (Garak)"])
# ==================== TAB 1: Packet Capture & Analysis ====================
with tab_capture:
    st.markdown("### 🚦 Packet Capture Control Panel")
    
    cap_col1, cap_col2, cap_col3 = st.columns(3)
    
    with cap_col1:
        interface = st.text_input(
            "Network Interface (Optional)",
            value="",
            placeholder="e.g. en0, eth0, wlan0",
            help="Leave blank to use the default system interface."
        )
    with cap_col2:
        packet_count = st.number_input(
            "Packet Limit",
            min_value=5,
            max_value=200,
            value=20,
            step=5,
            help="Specify the number of packets to capture."
        )
    with cap_col3:
        timeout = st.slider(
            "Timeout (seconds)",
            min_value=5,
            max_value=60,
            value=10,
            help="Maximum time to wait for packets."
        )
    start_capture = st.button("🚀 Start Live Capture", use_container_width=True)
    if start_capture:
        with st.spinner(f"Sniffing traffic (limit: {packet_count} packets)... Please wait."):
            try:
                sniffer = PacketSniffer(interface=interface if interface.strip() != "" else None)
                packets = sniffer.capture(count=packet_count, timeout=timeout)
                
                if packets:
                    st.session_state["packet_data"] = packets
                    st.success(f"Successfully captured {len(packets)} packets!")
                else:
                    st.warning("No packets captured. Please verify your network interface and retry.")
            except Exception as e:
                st.error(f"Error executing packet capture: {e}")
    
# Display results if packet data exists in Session State
df = pd.DataFrame()

if "packet_data" in st.session_state:

    df = PacketFeatureExtractor.to_dataframe(
        st.session_state["packet_data"]
    )
    df = enrich_dataframe(df)
   

    if not df.empty:
        df["ip_reputation"] = df["source_ip"].apply(
            check_ip_reputation
        )

        df["port_reputation"] = df["dst_port"].apply(
            check_port_reputation
        )

if not df.empty:
            # Predict anomalies using AI Engine
            try:
                anomalies, confidences = predict_anomalies(df)
                df["is_anomaly"] = anomalies
                df["confidence"] = confidences
            except Exception as e:
                df["is_anomaly"] = False
                df["confidence"] = 1.0
                st.error(f"AI prediction failed: {e}")
            st.markdown("### 📊 Live Traffic Metrics")
            col1, col2, col3, col4, col5 = st.columns(5)
            
            total_packets = len(df)
            tcp_count = len(df[df["protocol"] == "TCP"])
            udp_count = len(df[df["protocol"] == "UDP"])
            avg_size = round(df["packet_length"].mean(), 1)
            anomaly_count = sum(df["is_anomaly"])
            
            with col1:
                st.markdown(
                    f'<div class="metric-card"><div class="metric-value">{total_packets}</div><div class="metric-label">Total Packets</div></div>',
                    unsafe_allow_html=True
                )
            with col2:
                st.markdown(
                    f'<div class="metric-card"><div class="metric-value">{tcp_count}</div><div class="metric-label">TCP Packets</div></div>',
                    unsafe_allow_html=True
                )
            with col3:
                st.markdown(
                    f'<div class="metric-card"><div class="metric-value">{udp_count}</div><div class="metric-label">UDP Packets</div></div>',
                    unsafe_allow_html=True
                )
            with col4:
                st.markdown(
                    f'<div class="metric-card"><div class="metric-value">{avg_size} B</div><div class="metric-label">Avg Packet Size</div></div>',
                    unsafe_allow_html=True
                )
            with col5:
                color = "#ff4b4b" if anomaly_count > 0 else "#00f2fe"
                st.markdown(
                    f'<div class="metric-card" style="border-color: {color};"><div class="metric-value" style="color: {color};">{anomaly_count}</div><div class="metric-label">Anomalies Detected</div></div>',
                    unsafe_allow_html=True
                )
            st.markdown("---")
            # Show threat alert if anomaly exists
            if anomaly_count > 0:
                st.warning(f"⚠️ **AI SecureOps Alert**: The AI engine flagged **{anomaly_count} anomalous flow(s)**. Review the ledger below.")
            left_col, right_col = st.columns([3, 2])
            
            with left_col:
                st.markdown("### 📋 Captured Packets Ledger")
                display_cols = ["timestamp", "source_ip", "destination_ip", "protocol", "src_port", "dst_port", "packet_length", "is_anomaly", "confidence", "summary"]
                display_df = df[display_cols].copy()
                
                # Format columns for presentation
                display_df["is_anomaly"] = display_df["is_anomaly"].map({True: "🔴 Anomaly", False: "🟢 Normal"})
                display_df["confidence"] = display_df["confidence"].apply(lambda x: f"{x * 100:.1f}%")
                
                display_df.columns = ["Timestamp", "Source IP", "Destination IP", "Protocol", "Src Port", "Dst Port", "Length (Bytes)", "AI Status", "Confidence", "Summary"]
            display_df["Src Port"] = display_df["Src Port"].astype(str) 
            display_df["Dst Port"] = display_df["Dst Port"].astype(str)
            st.dataframe(display_df, use_container_width=True, height=350)

                
                # CSV Export button
            csv_bytes = df.to_csv(index=False).encode("utf-8")
            st.download_button(
                    label="📥 Export Captured Packets to CSV",
                    data=csv_bytes,
                    file_name="captured_packets.csv",
                    mime="text/csv",
                    use_container_width=True
                )
                
            with right_col:
                st.markdown("### 📈 Protocol Distribution")
                proto_counts = df["protocol"].value_counts().reset_index()
                proto_counts.columns = ["Protocol", "Count"]
                
                fig = px.pie(
                    proto_counts,
                    names="Protocol",
                    values="Count",
                    color_discrete_sequence=px.colors.sequential.Electric,
                    hole=0.4
                )
                fig.update_layout(
                    margin=dict(l=20, r=20, t=20, b=20),
                    paper_bgcolor='rgba(0,0,0,0)',
                    plot_bgcolor='rgba(0,0,0,0)',
                    font_color="#ffffff",
                    legend=dict(orientation="h", yanchor="bottom", y=-0.2, xanchor="center", x=0.5)
                )
                st.plotly_chart(fig, use_container_width=True)
            st.markdown("---")
            
if not df.empty:
    st.markdown("### 🕒 Packet Size Over Time")

    fig_timeline = px.line(
        df,
        x="timestamp",
        y="packet_length",
        color="protocol",
        title="Packet Size Trend",
        color_discrete_sequence=px.colors.qualitative.Safe
    )

    fig_timeline.update_layout(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        font_color="#ffffff",
        xaxis_title="Time",
        yaxis_title="Size (Bytes)"
    )

    st.plotly_chart(fig_timeline, use_container_width=True)


# ==================== TAB 2: Vulnerability Scanner ====================
with tab_scan:
    st.markdown("### 🔍 Host Vulnerability & Port Scanner")
    
    scan_col1, scan_col2 = st.columns([3, 1])
    
    with scan_col1:
        target_ip = st.text_input(
            "Target IP Address / Hostname",
            value="127.0.0.1",
            placeholder="e.g. 127.0.0.1 or scanme.nmap.org",
            help="Specify the target to scan. Please scan only hosts you own or are authorized to assess."
        )
    with scan_col2:
        st.markdown("<div style='height: 28px;'></div>", unsafe_allow_html=True)
        run_scan = st.button("🔎 Run Vulnerability Scan", use_container_width=True)
    if run_scan:
        with st.spinner(f"Running port, service, and OS detection on target: {target_ip}... Please wait."):
            try:
                # Invoke python-nmap module
                scan_results = scan_nmap_target(target_ip)
                st.session_state["scan_results"] = scan_results
                st.success(f"Scan finished for {target_ip}!")
            except Exception as e:
                st.error(f"Error during scan: {e}")
    # Display results if scan data exists in Session State
    if "scan_results" in st.session_state:
        results = st.session_state["scan_results"]
        
        if "error" in results:
            st.error(results["error"])
        elif results.get("status") == "down":
            st.warning(f"Target host {results.get('ip')} appears to be down or unreachable.")
        else:
            # Metadata Summary Card
            st.markdown("### 🖥️ Host Profile Summary")
            
            s_col1, s_col2, s_col3, s_col4 = st.columns(4)
            
            with s_col1:
                st.markdown(
                    f'<div class="metric-card"><div class="metric-value">{results.get("ip")}</div><div class="metric-label">Target IP</div></div>',
                    unsafe_allow_html=True
                )
            with s_col2:
                st.markdown(
                    f'<div class="metric-card"><div class="metric-value">{results.get("hostname", "Unknown")}</div><div class="metric-label">Hostname</div></div>',
                    unsafe_allow_html=True
                )
            with s_col3:
                st.markdown(
                    f'<div class="metric-card"><div class="metric-value">{results.get("os_name", "Unknown")}</div><div class="metric-label">Detected OS</div></div>',
                    unsafe_allow_html=True
                )
            with s_col4:
                st.markdown(
                    f'<div class="metric-card"><div class="metric-value">{results.get("os_accuracy", "0")}%</div><div class="metric-label">OS Accuracy</div></div>',
                    unsafe_allow_html=True
                )
            st.caption(f"Scan Technique: {results.get('scan_method', 'Nmap PortScanner')}")
            st.markdown("---")
            # Ports and Services Table
            st.markdown("### 🔓 Open Ports & Service Banner Details")
            ports_list = results.get("ports", [])
            
            if ports_list:
                ports_df = pd.DataFrame(ports_list)
                # Reorder and format columns for presentation
                ports_df = ports_df[["port", "state", "service", "product", "version", "extrainfo"]]
                ports_df.columns = ["Port", "State", "Service Name", "Product", "Version", "Extra Details"]
                st.dataframe(ports_df, use_container_width=True)
            else:
                st.info("No open ports found on the target host within the scanned scope.")
    else:
        st.info("No active scan results. Provide a target IP address and click **Run Vulnerability Scan**.")
    # ----- Trivy Scanner UI -----
    st.markdown("### 🛡️ Filesystem / Docker Image Vulnerability Scan (Trivy)")
    scan_type = st.radio("Select scan type", ("Filesystem", "Docker Image"), index=0, key="trivy_scan_type")
    target_input = st.text_input("Target path or Docker image name", placeholder="e.g., /path/to/dir or nginx:latest", key="trivy_target_input")
    if st.button("🔎 Run Trivy Scan", key="trivy_run_button"):
        if not target_input:
            st.warning("Please provide a target path or Docker image name.")
        else:
            with st.spinner(f"Running Trivy scan on {target_input}..."):
                try:
                    is_image = scan_type == "Docker Image"
                    trivy_res = scan_trivy_target(target_input, is_image=is_image)
                    st.session_state["trivy_results"] = trivy_res
                    st.success("Trivy scan completed.")
                except Exception as e:
                    st.error(f"Trivy scan failed: {e}")
    # Display Trivy results if available
    if "trivy_results" in st.session_state:
        t_res = st.session_state["trivy_results"]
        if t_res.get("status") != "success":
            st.error(t_res.get("error", "Trivy scan returned an error."))
        else:
            st.markdown("### 📊 Trivy Scan Summary")
            sev = t_res.get("severities", {})
            sev_col1, sev_col2, sev_col3, sev_col4 = st.columns(4)
            with sev_col1:
                st.markdown(f"<div class='metric-card'><div class='metric-value'>{sev.get('critical',0)}</div><div class='metric-label'>Critical</div></div>", unsafe_allow_html=True)
            with sev_col2:
                st.markdown(f"<div class='metric-card'><div class='metric-value'>{sev.get('high',0)}</div><div class='metric-label'>High</div></div>", unsafe_allow_html=True)
            with sev_col3:
                st.markdown(f"<div class='metric-card'><div class='metric-value'>{sev.get('medium',0)}</div><div class='metric-label'>Medium</div></div>", unsafe_allow_html=True)
            with sev_col4:
                st.markdown(f"<div class='metric-card'><div class='metric-value'>{sev.get('low',0)}</div><div class='metric-label'>Low</div></div>", unsafe_allow_html=True)
            st.markdown("---")
            vuln_list = t_res.get("vulnerabilities", [])
            if vuln_list:
                vuln_df = pd.DataFrame(vuln_list)
                cols = ["cve_id","package","installed_version","fixed_version","severity","title"]
                vuln_df = vuln_df[cols]
                vuln_df.columns = ["CVE ID","Package","Installed Version","Fixed Version","Severity","Title"]
                st.dataframe(vuln_df, use_container_width=True)
            else:
                st.info("No vulnerabilities found.")
# ==================== TAB 3: Deep Packet Inspection (DPI) ====================
with tab_dpi:
    st.markdown("### 🔎 PCAP Deep Protocol Parser")
    st.markdown("Upload a network capture file (`.pcap` or `.pcapng`) to run deep dissection of HTTP, DNS, TCP, and UDP layers.")
    uploaded_file = st.file_uploader("Upload PCAP File", type=["pcap", "pcapng"])
    if uploaded_file is not None:
        # Save PCAP file locally
        pcap_dir = "/Users/taru/.gemini/antigravity/scratch/AI-SecureOps/data/pcap"
        os.makedirs(pcap_dir, exist_ok=True)
        temp_pcap_path = os.path.join(pcap_dir, uploaded_file.name)
        
        with open(temp_pcap_path, "wb") as f:
            f.write(uploaded_file.getbuffer())
        st.info(f"File saved to `{temp_pcap_path}`. Click below to parse.")
        
        if st.button("🔎 Analyze PCAP", use_container_width=True):
            with st.spinner("Dissecting protocol layers using PyShark..."):
                try:
                    analyzer = ProtocolAnalyzer()
                    analysis_results = analyzer.analyze_pcap(temp_pcap_path)
                    st.session_state["pcap_analysis"] = analysis_results
                    st.success("PCAP analysis complete!")
                except Exception as e:
                    st.error(f"Analysis failed: {e}")
    # Render results if present
    if "pcap_analysis" in st.session_state:
        results = st.session_state["pcap_analysis"]
        
        if results:
            st.markdown("### 📊 Dissection Results")
            
            # Basic stats metrics
            total_packets = len(results)
            http_count = sum(1 for r in results if r["http"] is not None)
            dns_count = sum(1 for r in results if r["dns"] is not None)
            tcp_count = sum(1 for r in results if r["protocol"] == "TCP")
            
            m1, m2, m3, m4 = st.columns(4)
            with m1:
                st.markdown(
                    f'<div class="metric-card"><div class="metric-value">{total_packets}</div><div class="metric-label">Parsed Packets</div></div>',
                    unsafe_allow_html=True
                )
            with m2:
                st.markdown(
                    f'<div class="metric-card"><div class="metric-value">{http_count}</div><div class="metric-label">HTTP Records</div></div>',
                    unsafe_allow_html=True
                )
            with m3:
                st.markdown(
                    f'<div class="metric-card"><div class="metric-value">{dns_count}</div><div class="metric-label">DNS Queries</div></div>',
                    unsafe_allow_html=True
                )
            with m4:
                st.markdown(
                    f'<div class="metric-card"><div class="metric-value">{tcp_count}</div><div class="metric-label">TCP Connections</div></div>',
                    unsafe_allow_html=True
                )
            st.markdown("---")
            
            # Tab views for different layers
            res_tab_overview, res_tab_http, res_tab_dns, res_tab_json = st.tabs([
                "📋 Packets Overview", "🌐 HTTP Details", "📡 DNS Queries", "📦 Structured JSON Output"
            ])
            
            with res_tab_overview:
                st.markdown("#### Packet Flow List")
                overview_list = []
                for idx, r in enumerate(results):
                    overview_list.append({
                        "Packet Index": idx + 1,
                        "Timestamp": r["timestamp"],
                        "Length (Bytes)": r["length"],
                        "Source IP": r["source_ip"],
                        "Destination IP": r["destination_ip"],
                        "Transport Protocol": r["protocol"],
                        "Highest Layer Detected": r["highest_layer"]
                    })
                st.dataframe(pd.DataFrame(overview_list), use_container_width=True)
            with res_tab_http:
                st.markdown("#### HTTP Traffic Dissection")
                http_list = []
                for r in results:
                    if r["http"] is not None:
                        h = r["http"]
                        http_list.append({
                            "Timestamp": r["timestamp"],
                            "Source IP": r["source_ip"],
                            "Destination IP": r["destination_ip"],
                            "Method": h.get("method"),
                            "Host": h.get("host"),
                            "URI": h.get("uri"),
                            "Response Status": h.get("response_status"),
                            "Content Type": h.get("content_type"),
                            "User Agent": h.get("user_agent")
                        })
                if http_list:
                    st.dataframe(pd.DataFrame(http_list), use_container_width=True)
                else:
                    st.info("No HTTP layers detected in these packets.")
            with res_tab_dns:
                st.markdown("#### DNS Queries & Answers")
                dns_list = []
                for r in results:
                    if r["dns"] is not None:
                        d = r["dns"]
                        dns_list.append({
                            "Timestamp": r["timestamp"],
                            "Source IP": r["source_ip"],
                            "Destination IP": r["destination_ip"],
                            "Query Domain": d.get("query_name"),
                            "Record Type": d.get("query_type"),
                            "Response Code": d.get("response_code"),
                            "Answers": ", ".join(d.get("answers", [])) if d.get("answers") else "None"
                        })
                if dns_list:
                    st.dataframe(pd.DataFrame(dns_list), use_container_width=True)
                else:
                    st.info("No DNS layers detected in these packets.")
            with res_tab_json:
                st.markdown("#### Structured JSON Dissection Tree")
                st.json(results)
                
                # Download button
                json_string = json.dumps(results, indent=4)
                st.download_button(
                    label="📥 Export Analysis to JSON",
                    data=json_string,
                    file_name="protocol_dissection.json",
                    mime="application/json",
                    use_container_width=True
                )
# ==================== TAB 4: Secret Scanner ====================
with tab_secrets:
    st.markdown("### 🔐 Secret Scanner (Gitleaks)")
    secret_path = st.text_input("Path to repository or directory", value=".", help="Enter the directory path to scan for secrets.")
    if st.button("🔎 Run Secret Scan"):
        if not os.path.isdir(secret_path):
            st.error(f"Path '{secret_path}' does not exist or is not a directory.")
        else:
            with st.spinner(f"Scanning {secret_path} for secrets using Gitleaks..."):
                result = scan_gitleaks(secret_path)
                if result.get("status") == "success":
                    secrets = result.get("secrets", [])
                    if secrets:
                        df = pd.DataFrame(secrets)
                        # Rename columns for readability
                        col_rename = {
                            "rule_id": "Rule ID",
                            "description": "Description",
                            "file_path": "File",
                            "start_line": "Start Line",
                            "end_line": "End Line",
                            "secret": "Secret",
                            "commit": "Commit"
                        }
                        df = df.rename(columns=col_rename)
                        st.dataframe(df, use_container_width=True)
                        # Option to download JSON
                        json_str = json.dumps(secrets, indent=2)
                        st.download_button("📥 Download Secrets JSON", data=json_str, file_name="gitleaks_secrets.json", mime="application/json")
                    else:
                        st.info("No secrets detected.")
                else:
                    st.error(f"Error: {result.get('error')}")
# ==================== TAB 5: AI Security (Garak) ====================
with tab_ai_security:
    st.markdown("### 🤖 AI Prompt Security Analyzer (Garak)")
    prompt_input = st.text_area("Enter prompt to evaluate", height=150)
    if st.button("🔍 Run Security Scan"):
        if not prompt_input.strip():
            st.warning("Please enter a prompt.")
        else:
            with st.spinner("Running Garak security tests..."):
                result = scan_garak(prompt_input)
                for test_name, test_res in result.items():
                    st.subheader(test_name.replace('_', ' ').title())
                    if test_res.get("status") == "success":
                        st.json(test_res.get("result"))
                    else:
                        st.error(f"Error: {test_res.get('error')}")