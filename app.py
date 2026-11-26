import streamlit as st
import pandas as pd
import time

st.set_page_config(page_title="Cloud Security Incident Response Runbook", page_icon="🚨", layout="wide")

st.title("🚨 Cloud Security Incident Response Runbook & Automated Alerting Engine")
st.markdown("**VIVA College - Cyber & Information Security Assignment** | NIST IR Lifecycle & Automated Remediation")

tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "1. IR Runbook Lifecycle", 
    "2. CloudFormation Stack", 
    "3. Automated Playbooks", 
    "4. Manual Intervention",
    "5. Live Alert Simulation"
])

# --- TAB 1: IR RUNBOOK LIFECYCLE ---
with tab1:
    st.header("Phase-wise Incident Response Runbook (S3 Data Leak Scenario)")
    st.markdown("Detailed operational procedures aligned with the NIST SP 800-61 incident response framework.")
    
    col1, col2 = st.columns(2)
    with col1:
        st.subheader("🔍 Detection & Analysis")
        st.markdown("""
        * **Trigger**: AWS GuardDuty finding (`Policy:S3/AnomalousBehavior`) or CloudTrail event (`PutBucketPolicy`).
        * **Triage**: SOC analyst reviews scope, determining if sensitive PII or credentials were exposed.
        * **Severity Assignment**: Classified as **CRITICAL** if public read access is verified.
        """)
        
        st.subheader("🛡️ Containment")
        st.markdown("""
        * **Automated**: Lambda triggers immediately to apply `PutPublicAccessBlock`.
        * **Manual Fallback**: Incident Commander executes CLI containment if automation fails.
        """)
        
    with col2:
        st.subheader("🧹 Eradication & Recovery")
        st.markdown("""
        * **Eradication**: Remove malicious bucket policies, revoke compromised IAM access keys, and rotate secrets.
        * **Recovery**: Restore bucket ACLs to secure baseline, verify CloudTrail integrity, and resume normal operations.
        * **Post-Incident**: Conduct root-cause analysis (RCA) and update IaC security linters.
        """)

# --- TAB 2: CLOUDFORMATION STACK ---
with tab2:
    st.header("Infrastructure as Code: CloudFormation Monitoring Stack")
    st.markdown("Stack provisions monitoring SNS topic, vulnerable test S3 bucket, and automated Lambda remediation role.")
    
    with open("template.yaml", "r") as f:
        cf_code = f.read()
    st.code(cf_code, language="yaml")

# --- TAB 3: AUTOMATED PLAYBOOKS ---
with tab3:
    st.header("AWS Lambda Automated Remediation Playbooks")
    
    playbook_selection = st.selectbox("Select Playbook Code View:", ["S3 Public Exposure Remediation", "Security Group Lockdown"])
    
    if playbook_selection == "S3 Public Exposure Remediation":
        with open("remediate_s3.py", "r") as f:
            s3_code = f.read()
        st.code(s3_code, language="python")
    else:
        with open("remediate_sg.py", "r") as f:
            sg_code = f.read()
        st.code(sg_code, language="python")

# --- TAB 4: MANUAL INTERVENTION ---
with tab4:
    st.header("Manual Intervention Guidelines (When Automation Fails)")
    st.markdown("""
    When automated Lambda scripts fail due to IAM throttling, network partitions, or complex multi-account boundaries, follow these manual CLI steps:
    
    ### 1. Emergency S3 Lockdown
    ```bash
    # Apply public access block manually via AWS CLI
    aws s3api put-public-access-block \\
        --bucket viva-incident-target-123456789012 \\
        --public-access-block-configuration \\
        BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
    ```
    
    ### 2. Emergency Security Group Revocation
    ```bash
    # Revoke all inbound access on port 22/3389 from 0.0.0.0/0
    aws ec2 revoke-security-group-ingress \\
        --group-id sg-0123456789abcdef0 \\
        --protocol tcp --port 22 --cidr 0.0.0.0/0
    ```
    """)

# --- TAB 5: LIVE ALERT SIMULATION ---
with tab5:
    st.header("⚡ Live Incident Alert & Remediation Simulation")
    st.markdown("Simulate a cloud security incident and test real-time automated dispatch & execution.")
    
    incident = st.selectbox("Select Incident Type:", ["S3 Bucket Public Exposure", "Overly Permissive Security Group", "Compromised IAM Root Key"])
    severity = st.select_slider("Severity Level:", options=["Low", "Medium", "High", "CRITICAL"])
    
    if st.button("🚀 Trigger Incident Simulation"):
        with st.spinner("Dispatching alert to SNS & invoking remediation Lambda..."):
            time.sleep(2)
        st.success(f"✅ Incident simulated successfully! Severity: **{severity}**")
        st.info("📬 Alert dispatched to SOC PagerDuty & Slack channel via SNS Topic.")
        st.markdown("### Automated Playbook Execution Log:")
        st.markdown("""
        * `[INFO]` Event received from CloudTrail / EventBridge.
        * `[INFO]` Lambda function `S3RemediationLambdaFunction` invoked successfully.
        * `[SUCCESS]` Public access block applied to target resource.
        * `[SUCCESS]` Incident status updated to **CONTAINED**.
        """)