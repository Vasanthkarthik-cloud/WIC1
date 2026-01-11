import streamlit as st
import subprocess
import json
import time
import os
import uuid
import pandas as pd
import psutil

# Set page config
st.set_page_config(
    page_title="Docker Security Pipeline",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom CSS for dark theme and metrics
st.markdown("""
<style>
    .reportview-container {
        background: #0e1117;
    }
    .main {
        background: #0e1117;
    }
    div[data-testid="stMetricValue"] {
        font-size: 2rem;
    }
</style>
""", unsafe_allow_html=True)

st.title("🛡️ Docker Security Pipeline Dashboard")
st.markdown("Integrates **Trivy**, **Cosign**, and **Falco** for comprehensive image security scanning.")

# Sidebar for inputs
with st.sidebar:
    st.header("Configuration")
    image_name = st.text_input("Docker Image Name", placeholder="e.g., alpine:3.14")
    public_key = st.file_uploader("Cosign Public Key (Optional)", help="Upload public key for verification")
    simulate_attack = st.checkbox("Simulate Attack (Trigger Falco)", help="Runs a suspicious command to verify Falco alerts")
    
    st.divider()
    st.header("🖥️ System Status")
    
    # Metrics
    cpu_percent = psutil.cpu_percent(interval=1) # Blocking call, might slow down sidebar... actually 1s is okay
    mem_info = psutil.virtual_memory()
    disk_info = psutil.disk_usage('/')
    
    col1, col2 = st.columns(2)
    with col1:
        st.metric("CPU", f"{cpu_percent}%")
    with col2:
        st.metric("RAM", f"{mem_info.percent}%")
    st.metric("Disk", f"{disk_info.percent}%")
    
    st.info("Ensure Docker, Trivy, Cosign, and Falco are installed on the host.")

if st.button("🚀 Start Security Scan", type="primary", disabled=not image_name):
    # Create placeholders for results
    status_container = st.container()
    
    with status_container:
        col1, col2, col3 = st.columns(3)
        with col1:
             trivy_status = st.empty()
             trivy_status.info("⏳ Trivy: Pending...")
        with col2:
             cosign_status = st.empty()
             cosign_status.info("⏳ Cosign: Pending...")
        with col3:
             falco_status = st.empty()
             falco_status.info("⏳ Falco: Pending...")

    # --- Step 1: Trivy Scan ---
    trivy_status.info("🔄 Trivy: Scanning...")
    try:
        # Run Trivy
        trivy_cmd = ["trivy", "image", "--format", "json", "-q", image_name]
        result = subprocess.run(trivy_cmd, capture_output=True, text=True)
        
        if result.returncode == 0:
            try:
                trivy_data = json.loads(result.stdout)
                
                # Process vulnerabilities
                vulnerabilities = []
                if "Results" in trivy_data:
                    for res in trivy_data["Results"]:
                        if "Vulnerabilities" in res:
                            vulnerabilities.extend(res["Vulnerabilities"])
                
                # Count severity
                severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
                for v in vulnerabilities:
                    sev = v.get("Severity", "UNKNOWN")
                    if sev in severity_counts:
                        severity_counts[sev] += 1
                    else:
                        severity_counts["UNKNOWN"] += 1
                
                trivy_status.success("✅ Trivy: Complete")
            except json.JSONDecodeError:
                trivy_status.error("❌ Trivy: Failed to parse output")
                vulnerabilities = []
                severity_counts = {}
        else:
             trivy_status.error(f"❌ Trivy: Error (Exit Code {result.returncode})")
             st.error(f"Trivy Error Output: {result.stderr}")
             vulnerabilities = None

    except Exception as e:
        trivy_status.error(f"❌ Trivy: Exception {str(e)}")
        vulnerabilities = None

    # --- Step 2: Cosign Verification ---
    cosign_status.info("🔄 Cosign: Verifying...")
    cosign_verified = False
    cosign_output = ""
    try:
        cmd = ["cosign", "verify", image_name]
        if public_key:
            # Save key to temp file
            key_path = f"temp_key_{uuid.uuid4()}.pub"
            with open(key_path, "wb") as f:
                f.write(public_key.getvalue())
            cmd.extend(["--key", key_path])
        else:
            # If no key, maybe check for keyless or just let it fail/warn if no key provided but needed?
            # Assuming keyless or ambient auth if no key.
            pass

        # Cosign verify often asks for confirmation or fails if no root trust.
        # Adding --insecure-ignore-tlog=true or similar might be needed for simple tests, 
        # but let's try standard verify.
        # 'cosign verify' outputs to stderr usually.
        result = subprocess.run(cmd, capture_output=True, text=True)
        
        cosign_output = result.stderr + result.stdout
        
        if result.returncode == 0:
            cosign_status.success("✅ Cosign: Verified")
            cosign_verified = True
        else:
            cosign_status.warning("⚠️ Cosign: Verification Failed")
            
        if public_key and os.path.exists(key_path):
            os.remove(key_path)

    except Exception as e:
        cosign_status.error(f"❌ Cosign: Error {str(e)}")

    # --- Step 3: Falco Runtime Analysis ---
    falco_status.info("🔄 Falco: Analyzing Runtime (needs sudo)...")
    falco_alerts = []
    
    # Temp file for Falco JSON output
    falco_log_file = f"falco_log_{uuid.uuid4().hex[:8]}.json"
    falco_proc = None
    raw_falco_logs = ""
    
    try:
        # 1. Start Falco in background
        # We assume the user is running the app with sudo or can sudo without password for 'falco'
        # -u to allow unbuffered output might help, but file output is handled by Falco
        falco_cmd = [
            "sudo", "falco", 
            "-o", "json_output=true", 
            "-o", "file_output.enabled=true", 
            "-o", f"file_output.filename={os.path.abspath(falco_log_file)}",
            "-r", "/etc/falco/falco_rules.yaml", # Ensure default rules are used
            "-r", "/etc/falco/falco_rules.local.yaml"
        ]
        
        # Use Popen to run in background
        # We redirect stdout/stderr to devnull to avoid cluttering the app logs, 
        # relying on the file output.
        falco_proc = subprocess.Popen(
            falco_cmd, 
            stdout=subprocess.DEVNULL, 
            stderr=subprocess.DEVNULL
        )
        
        # Give Falco a moment to initialize
        # Give Falco more time to load rules (can be slow on first run)
        time.sleep(10)
        
        if falco_proc.poll() is not None:
             falco_status.error("❌ Falco: Failed to start (Check sudo permissions)")
             st.error("Falco process exited immediately. Try running the dashboard with `sudo`.")
        else:
            # 2. Run Container
            container_name = f"scan_{uuid.uuid4().hex[:8]}"
            
            if simulate_attack:
                 # Aggressive trigger:
                 # 1. Write to /bin (Rule: Write below binary dir)
                 # 2. Read sensitive file (Rule: Read sensitive file untrusted)
                 run_cmd = ["sh", "-c", "touch /bin/falco_hack; cat /etc/shadow; sleep 5"]
            else:
                 run_cmd = ["sleep", "10"]

            docker_cmd = ["docker", "run", "-d", "--rm", "--name", container_name, image_name] + run_cmd
            
            run_res = subprocess.run(docker_cmd, capture_output=True, text=True)
            
            if run_res.returncode == 0:
                time.sleep(10) # Wait for runtime capture
                falco_status.success("✅ Falco: Analysis Complete")
            else:
                falco_status.error("❌ Falco: Container Launch Failed")
                st.error(f"Docker Error: {run_res.stderr}")
            
            # 3. Stop Falco
            # Since it's sudo, we might need sudo kill
            subprocess.run(["sudo", "kill", str(falco_proc.pid)], check=False)
            falco_proc.wait()

            # 4. Read Results
            if os.path.exists(falco_log_file):
                with open(falco_log_file, "r") as f:
                    raw_falco_logs = f.read()
                
                # Parse
                for line in raw_falco_logs.splitlines():
                    if line.strip():
                        try:
                            alert = json.loads(line)
                            # Loose matching for demo purposes
                            falco_alerts.append(alert)
                        except:
                            pass
                os.remove(falco_log_file)

    except Exception as e:
        falco_status.error(f"❌ Falco: {str(e)}")
        if falco_proc:
            subprocess.run(["sudo", "kill", str(falco_proc.pid)], check=False)

    # --- Display Results ---
    st.divider()
    
    # Debug Info
    with st.expander("🛠️ Debug Info (Falco & Docker)"):
        st.write(f"**Falco Log File:** `{falco_log_file}`")
        if falco_proc:
             st.write(f"**Falco PID:** `{falco_proc.pid}`")
        st.text_area("Raw Falco Logs", raw_falco_logs, height=200)
        st.text("Docker Command executed:")
        st.code(" ".join(docker_cmd) if 'docker_cmd' in locals() else "N/A")

    
    # Trivy Results
    st.subheader("1. Trivy Vulnerability Scan")
    if vulnerabilities is not None:
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Critical", severity_counts.get("CRITICAL", 0), delta_color="inverse")
        c2.metric("High", severity_counts.get("HIGH", 0), delta_color="inverse")
        c3.metric("Medium", severity_counts.get("MEDIUM", 0))
        c4.metric("Low", severity_counts.get("LOW", 0))
        
        if vulnerabilities:
            # Create DataFrame
            df = pd.DataFrame(vulnerabilities)
            # Select relevant columns
            cols = ["PkgName", "VulnerabilityID", "Severity", "InstalledVersion", "FixedVersion", "Title"]
            # Filter cols that exist
            cols = [c for c in cols if c in df.columns]
            st.dataframe(df[cols], use_container_width=True)
        else:
            st.success("No vulnerabilities found!")

    # Cosign Results
    st.subheader("2. Cosign Image Verification")
    if cosign_verified:
        st.success(f"Image `{image_name}` parsed and verified successfully.")
    else:
        st.warning("Image verification failed or image is unsigned.")
    
    with st.expander("View Cosign Output"):
        st.code(cosign_output)

    # Falco Results
    st.subheader("3. Falco Runtime Report")
    if falco_alerts:
        st.error(f"⚠️ Found {len(falco_alerts)} runtime alerts!")
        for alert in falco_alerts:
            # Format the alert nicely
            rule = alert.get("rule", "Unknown Rule")
            priority = alert.get("priority", "Unknown")
            output = alert.get("output", "")
            st.warning(f"**[{priority}] {rule}**: {output}")
            with st.expander("Details"):
                st.json(alert)
    else:
        st.info("No runtime alerts detected for this container.")

