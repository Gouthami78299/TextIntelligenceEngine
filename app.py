import os
import streamlit as st
import pandas as pd

from model import train_model, predict
from utils import (
    label_threats,
    store_alerts,
    classify_attack
)
from auth import require_auth


# PAGE CONFIGURATION (MUST BE FIRST STREAMLIT CALL)
st.set_page_config(
    page_title="AI Cloud Security Framework",
    page_icon="🛡️",
    layout="wide"
)

# ENFORCE AUTHENTICATION GUARD
require_auth()


# MAIN APPLICATION HEADER
st.title("🛡️ AI-Enhanced Cloud Security: Threat Intelligence SOC")
st.markdown("Automated anomaly detection, incident investigation, and SOAR response framework.")

st.sidebar.success("SOC Navigation Enabled")


def process_dataset(df_input):
    """Processes uploaded or sample dataset through ML threat detection pipeline."""
    with st.spinner("Analyzing network traffic with Isolation Forest threat engine..."):
        numeric_features = ["duration", "src_bytes", "dst_bytes"]
        model_input = df_input[numeric_features]

        # TRAIN MODEL & PREDICT
        model = train_model(model_input)
        predictions = predict(model, model_input)
        scores = model.decision_function(model_input)

        # SEVERITY CLASSIFICATION
        labels, confidence_scores = label_threats(predictions, scores)
        df_input["Threat_Label"] = labels
        df_input["Confidence"] = confidence_scores

        # ATTACK TYPE HANDLING
        if "attack_type" in df_input.columns:
            df_input.rename(columns={"attack_type": "Attack_Type"}, inplace=True)
        elif "Attack_Type" not in df_input.columns:
            df_input["Attack_Type"] = df_input.apply(classify_attack, axis=1)

        # STORE ALERTS SAFELY
        store_alerts(df_input)

        # SAVE TO SESSION STATE
        st.session_state.data = df_input

    st.success("✅ Threat Detection Completed Successfully & Alerts Stored in Database!")


# DATA INGESTION CONTROLS
col_upload, col_sample = st.columns([2, 1])

with col_upload:
    uploaded_file = st.file_uploader(
        "Upload Cloud / Network Log Dataset (CSV)",
        type=["csv"],
        help="Upload CSV containing network features (duration, src_bytes, dst_bytes, etc.)"
    )

with col_sample:
    st.write("Or use pre-generated demo telemetry:")
    if st.button("📁 Load Default Sample Dataset (5,000 logs)", use_container_width=True):
        sample_path = "dataset.csv"
        if os.path.exists(sample_path):
            try:
                sample_df = pd.read_csv(sample_path)
                process_dataset(sample_df)
            except Exception as e:
                st.error(f"Failed to load sample dataset: {e}")
        else:
            st.error("Sample dataset (dataset.csv) not found in workspace.")

if uploaded_file:
    try:
        data = pd.read_csv(uploaded_file)
        process_dataset(data)
    except Exception as e:
        st.error("Dataset processing failed")
        st.exception(e)

# DISPLAY ACTIVE DATASET IF PRESENT
if "data" in st.session_state and st.session_state.data is not None:
    active_data = st.session_state.data

    st.markdown("---")
    st.subheader("Security Telemetry Summary")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Logs Processed", len(active_data))
    m2.metric("Critical Threats", len(active_data[active_data["Threat_Label"] == "Critical Threat"]))
    m3.metric("High Risk Events", len(active_data[active_data["Threat_Label"] == "High Risk"]))
    m4.metric("Medium Risk Alerts", len(active_data[active_data["Threat_Label"] == "Medium Risk"]))

    st.subheader("Active Telemetry (Preview)")
    st.dataframe(active_data.head(50), use_container_width=True)
else:
    st.info("ℹ️ Upload a CSV dataset or click **'Load Default Sample Dataset'** above to begin threat analysis.")