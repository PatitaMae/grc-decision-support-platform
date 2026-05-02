"""
AI-Assisted GRC Decision Support Platform
Patricia Mae Santos — MIS 790-01
Streamlit Dashboard
"""

import streamlit as st
import pandas as pd
import json
import os

st.set_page_config(
    page_title="GRC Decision Support Platform",
    page_icon="🛡️",
    layout="wide"
)

WEIGHTS = {"AC": 0.30, "TS": 0.25, "VS": 0.20, "CG": 0.25}
CG_BASE = {"Full": 1, "Partial": 3, "None": 5}
TREATMENT_MAP = {
    "Critical": "Mitigate",
    "High": "Mitigate",
    "Moderate": "Accept or Monitor",
    "Low": "Accept"
}
KRI_THRESHOLDS = {
    "KRI-5001": {"name": "High Risk Exposure Rate",         "warning": 0.25, "critical": 0.40, "unit": "ratio"},
    "KRI-5002": {"name": "Avg Control Coverage Gap",        "warning": 2.50, "critical": 4.00, "unit": "score"},
    "KRI-5003": {"name": "Critical Asset Risk Rate",        "warning": 0.30, "critical": 0.50, "unit": "ratio"},
    "KRI-5004": {"name": "None Coverage Rate",              "warning": 0.30, "critical": 0.50, "unit": "ratio"},
    "KRI-5005": {"name": "Open Critical Risks",             "warning": 3,    "critical": 5,    "unit": "count"},
    "KRI-5006": {"name": "Partial Control Coverage Rate",   "warning": 0.40, "critical": 0.60, "unit": "ratio"},
    "KRI-5007": {"name": "Compensating Control Usage Rate", "warning": 0.30, "critical": 0.50, "unit": "ratio"},
    "KRI-5008": {"name": "Internet-Exposed Risk Rate",      "warning": 0.50, "critical": 0.70, "unit": "ratio"},
    "KRI-5009": {"name": "High Severity Threat Rate",       "warning": 0.40, "critical": 0.60, "unit": "ratio"},
    "KRI-5010": {"name": "Average Risk Score",              "warning": 2.50, "critical": 3.50, "unit": "score"},
}
RATING_COLORS = {"Critical": "🔴", "High": "🟠", "Moderate": "🟡", "Low": "🟢"}


def calculate_cg_score(coverage, compensating):
    c = str(coverage).strip().capitalize()
    if c in ["Nan", "", "Na"]:
        c = "None"
    base = CG_BASE.get(c, 3)
    has_comp = compensating and str(compensating).strip().lower() not in ["none", "", "nan"]
    if has_comp and c != "Full":
        base = max(1, base - 1)
    return base


def get_rating(score):
    if score >= 4.0: return "Critical"
    if score >= 3.0: return "High"
    if score >= 2.0: return "Moderate"
    return "Low"


def calculate_confidence(coverage, compensating):
    dc = 1.0
    cc = 1.0 if str(coverage).strip().capitalize() in ["Full", "None"] else 0.85
    has_comp = compensating and str(compensating).strip().lower() not in ["none", "", "nan"]
    mc = 1.0 if not has_comp else 0.90
    return round((dc * 0.40) + (cc * 0.30) + (mc * 0.30), 3)


@st.cache_data
def load_and_evaluate(workbook_bytes):
    import io
    assets = pd.read_excel(io.BytesIO(workbook_bytes), sheet_name="asset_inventory")
    risks = pd.read_excel(io.BytesIO(workbook_bytes), sheet_name="risk_register")
    recs = pd.read_excel(io.BytesIO(workbook_bytes), sheet_name="control_recommendation_mapping")

    for df in [assets, risks, recs]:
        df.columns = df.columns.str.strip()

    assets = assets[assets["asset_id"] != "asset_id"].copy()
    risks = risks[risks["risk_id"] != "risk_id"].copy()

    for col in ["TS", "VS"]:
        risks[col] = pd.to_numeric(risks[col], errors="coerce")
    assets["criticality_score"] = pd.to_numeric(assets["criticality_score"], errors="coerce")
    risks["coverage"] = risks["coverage"].fillna("None")

    asset_lookup = assets.set_index("asset_id").to_dict("index")
    rec_lookup = recs.set_index(recs.columns[0])[recs.columns[2]].to_dict()

    results = []
    for _, r in risks.iterrows():
        asset = asset_lookup.get(r["asset_id"], {})
        ac = asset.get("criticality_score", 3)
        ts = r["TS"]
        vs = r["VS"]
        coverage = str(r["coverage"]).strip()
        comp = str(r.get("compensating_control_ids", "None")).strip()
        cg = calculate_cg_score(coverage, comp)
        score = round((ac * 0.30) + (ts * 0.25) + (vs * 0.20) + (cg * 0.25), 2)
        rating = get_rating(score)
        existing = str(r.get("existing_control_ids", "")).strip()
        control_gaps = [f"{c.strip()} ({coverage})" for c in existing.split(",") if c.strip()]
        recs_list = [rec_lookup[c.strip()] for c in existing.split(",") if c.strip() in rec_lookup]

        results.append({
            "risk_id": r["risk_id"],
            "asset_id": r["asset_id"],
            "asset_name": asset.get("asset_name", "Unknown"),
            "threat_event": r.get("threat_event", ""),
            "AC": ac, "TS": ts, "VS": vs, "CG": cg,
            "coverage": coverage,
            "compensating": comp,
            "score": score,
            "rating": rating,
            "treatment": TREATMENT_MAP[rating],
            "confidence": calculate_confidence(coverage, comp),
            "control_gaps": ", ".join(control_gaps),
            "recommendations": " | ".join(recs_list),
            "internet_exposed": str(asset.get("internet_exposed", "No")).lower()
        })

    return pd.DataFrame(results)


@st.cache_data
def calculate_kris(df_json):
    df = pd.read_json(df_json)
    total = len(df)
    kris = {}
    kris["KRI-5001"] = round(len(df[df["rating"].isin(["High", "Critical"])]) / total, 2)
    kris["KRI-5002"] = round(df["CG"].mean(), 2)
    kris["KRI-5003"] = round(len(df[(df["rating"] == "Critical") & (df["AC"] >= 4)]) / total, 2)
    kris["KRI-5004"] = round(len(df[df["coverage"].str.capitalize() == "None"]) / total, 2)
    kris["KRI-5005"] = int(len(df[df["rating"] == "Critical"]))
    kris["KRI-5006"] = round(len(df[df["coverage"].str.capitalize() == "Partial"]) / total, 2)
    kris["KRI-5007"] = round(len(df[~df["compensating"].str.lower().isin(["none", "", "nan"])]) / total, 2)
    exposed = df[df["internet_exposed"] == "yes"]
    kris["KRI-5008"] = round(len(exposed[exposed["rating"].isin(["High", "Critical"])]) / max(len(exposed), 1), 2)
    kris["KRI-5009"] = round(len(df[df["TS"] >= 4]) / total, 2)
    kris["KRI-5010"] = round(df["score"].mean(), 2)
    return kris


# ─────────────────────────────────────────────
# SIDEBAR
# ─────────────────────────────────────────────
st.sidebar.title("🛡️ GRC Platform")
st.sidebar.markdown("**Patricia Mae Santos**")
st.sidebar.markdown("MIS 790-01 — Systems Design")
st.sidebar.divider()

workbook_file = st.sidebar.file_uploader(
    "📂 Upload Workbook",
    type=["xlsx"],
    help="Upload SaaS_WORKBOOK_DATASET.xlsx"
)

st.sidebar.divider()
page = st.sidebar.radio(
    "Navigate",
    ["📊 Executive Dashboard", "📋 Risk Register", "🔍 Risk Detail", "📈 KRI Analysis"]
)

# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
st.title("🛡️ AI-Assisted GRC Decision Support Platform")
st.caption("Patricia Mae Santos — MIS 790-01 | Deterministic Risk Scoring + AI-Assisted Explanation")

if workbook_file is None:
    st.info("👈 Please upload your workbook using the sidebar to get started!")
    st.stop()

df = load_and_evaluate(workbook_file.read())
kris = calculate_kris(df.to_json())

# ─────────────────────────────────────────────
# PAGE 1: EXECUTIVE DASHBOARD
# ─────────────────────────────────────────────
if page == "📊 Executive Dashboard":
    st.header("Executive Dashboard")

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("🔴 Critical Risks", len(df[df["rating"] == "Critical"]))
    with col2:
        st.metric("🟠 High Risks", len(df[df["rating"] == "High"]))
    with col3:
        st.metric("🟡 Moderate Risks", len(df[df["rating"] == "Moderate"]))
    with col4:
        st.metric("🟢 Low Risks", len(df[df["rating"] == "Low"]))

    st.divider()
    st.subheader("Key Risk Indicators")

    kri_cols = st.columns(5)
    kri_items = list(KRI_THRESHOLDS.items())
    for idx, (kri_id, meta) in enumerate(kri_items[:5]):
        val = kris[kri_id]
        status = "🔴" if val >= meta["critical"] else "🟡" if val >= meta["warning"] else "🟢"
        with kri_cols[idx]:
            st.metric(kri_id, val, delta=status)
            st.caption(meta["name"])

    kri_cols2 = st.columns(5)
    for idx, (kri_id, meta) in enumerate(kri_items[5:]):
        val = kris[kri_id]
        status = "🔴" if val >= meta["critical"] else "🟡" if val >= meta["warning"] else "🟢"
        with kri_cols2[idx]:
            st.metric(kri_id, val, delta=status)
            st.caption(meta["name"])

    st.divider()
    col1, col2 = st.columns(2)
    with col1:
        st.subheader("Risk Distribution")
        dist = df["rating"].value_counts().reset_index()
        dist.columns = ["Rating", "Count"]
        dist["Pct"] = dist["Count"].apply(lambda x: f"{round(x/len(df)*100)}%")
        st.dataframe(dist, hide_index=True, use_container_width=True)

    with col2:
        st.subheader("Top 5 Highest Risks")
        top5 = df.nlargest(5, "score")[["risk_id", "asset_name", "score", "rating"]].copy()
        top5["rating"] = top5["rating"].map(lambda x: f"{RATING_COLORS.get(x,'')} {x}")
        st.dataframe(top5, hide_index=True, use_container_width=True)

# ─────────────────────────────────────────────
# PAGE 2: RISK REGISTER
# ─────────────────────────────────────────────
elif page == "📋 Risk Register":
    st.header("Prioritized Risk Register")

    col1, col2 = st.columns(2)
    with col1:
        rating_filter = st.multiselect(
            "Filter by Rating",
            ["Critical", "High", "Moderate", "Low"],
            default=["Critical", "High", "Moderate", "Low"]
        )
    with col2:
        coverage_filter = st.multiselect(
            "Filter by Coverage",
            ["None", "Partial", "Full"],
            default=["None", "Partial", "Full"]
        )

    filtered = df[
        (df["rating"].isin(rating_filter)) &
        (df["coverage"].str.capitalize().isin(coverage_filter))
    ].sort_values("score", ascending=False)

    display = filtered[[
        "risk_id", "asset_name", "threat_event",
        "score", "rating", "coverage", "CG", "treatment", "confidence"
    ]].copy()
    display["rating"] = display["rating"].map(lambda x: f"{RATING_COLORS.get(x,'')} {x}")
    display.columns = ["Risk ID", "Asset", "Threat", "Score", "Rating", "Coverage", "CG", "Treatment", "Confidence"]
    st.dataframe(display, hide_index=True, use_container_width=True)
    st.caption(f"Showing {len(filtered)} of {len(df)} risks")

# ─────────────────────────────────────────────
# PAGE 3: RISK DETAIL
# ─────────────────────────────────────────────
elif page == "🔍 Risk Detail":
    st.header("Risk Evaluation Detail")

    selected = st.selectbox("Select Risk", df["risk_id"].tolist())
    risk = df[df["risk_id"] == selected].iloc[0]

    col1, col2 = st.columns(2)
    with col1:
        st.subheader(f"{RATING_COLORS.get(risk['rating'],'')} {risk['risk_id']} — {risk['rating']}")
        st.markdown(f"**Asset:** {risk['asset_name']}")
        st.markdown(f"**Threat Event:** {risk['threat_event']}")
        st.markdown(f"**Coverage:** {risk['coverage']}")
        st.markdown(f"**Compensating Controls:** {risk['compensating']}")
        st.markdown(f"**Recommended Action:** {risk['treatment']}")
        st.markdown(f"**Confidence:** {risk['confidence']}")

    with col2:
        st.subheader("Scoring Breakdown")
        scoring_df = pd.DataFrame({
            "Factor": ["Asset Criticality (AC)", "Threat Severity (TS)",
                       "Vulnerability Severity (VS)", "Control Coverage Gap (CG)"],
            "Score": [risk["AC"], risk["TS"], risk["VS"], risk["CG"]],
            "Weight": ["× 0.30", "× 0.25", "× 0.20", "× 0.25"],
            "Contribution": [
                round(risk["AC"] * 0.30, 2),
                round(risk["TS"] * 0.25, 2),
                round(risk["VS"] * 0.20, 2),
                round(risk["CG"] * 0.25, 2)
            ]
        })
        st.dataframe(scoring_df, hide_index=True, use_container_width=True)
        st.metric("Final Risk Score", risk["score"], delta=risk["rating"])

    st.divider()
    st.subheader("Control Gaps")
    if risk["control_gaps"]:
        st.warning(risk["control_gaps"])
    else:
        st.success("No control gaps identified")

    st.subheader("Recommendations")
    if risk["recommendations"]:
        for rec in risk["recommendations"].split(" | "):
            st.info(f"💡 {rec}")

    st.subheader("AI-Assisted Explanation")
    if os.path.exists("evaluation_outputs.json"):
        with open("evaluation_outputs.json") as f:
            evals = json.load(f)["evaluations"]
        match = next((e for e in evals if e["risk_id"] == selected), None)
        if match:
            st.success(match["explanation"])
        else:
            st.info("Run grc_engine.py to generate AI explanations!")
    else:
        st.info("Run grc_engine.py to generate AI explanations!")

    st.divider()
    st.subheader("Treatment Decision")
    options = ["Accept", "Mitigate", "Transfer", "Defer"]
    default_idx = options.index(risk["treatment"]) if risk["treatment"] in options else 1
    decision = st.radio("Select Treatment Action", options, index=default_idx)
    rationale = st.text_area("Decision Rationale", placeholder="Enter your rationale here...")
    if st.button("✅ Record Decision"):
        st.success(f"Decision recorded: **{decision}** for {selected}")
        st.balloons()

# ─────────────────────────────────────────────
# PAGE 4: KRI ANALYSIS
# ─────────────────────────────────────────────
elif page == "📈 KRI Analysis":
    st.header("KRI Threshold Analysis")
    st.caption("All 10 KRIs evaluated against the full 25-risk portfolio")

    for kri_id, meta in KRI_THRESHOLDS.items():
        val = kris[kri_id]
        col1, col2, col3, col4 = st.columns([1, 2, 1, 2])
        with col1:
            st.metric(kri_id, val)
        with col2:
            st.markdown(f"**{meta['name']}**")
        with col3:
            st.markdown(f"⚠️ Warning: `{meta['warning']}`")
            st.markdown(f"🚨 Critical: `{meta['critical']}`")
        with col4:
            if val >= meta["critical"]:
                st.error(f"🔴 CRITICAL — Exceeds critical threshold")
            elif val >= meta["warning"]:
                st.warning(f"🟡 WARNING — Exceeds warning threshold")
            else:
                st.success(f"🟢 OK — Within acceptable range")

    st.divider()
    st.subheader("Portfolio Summary")
    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("Total Risks", len(df))
        st.metric("Avg Risk Score", round(df["score"].mean(), 2))
    with col2:
        st.metric("Critical + High", len(df[df["rating"].isin(["Critical", "High"])]))
        st.metric("Avg CG Score", round(df["CG"].mean(), 2))
    with col3:
        st.metric("None Coverage", len(df[df["coverage"].str.capitalize() == "None"]))
        st.metric("Full Coverage", len(df[df["coverage"].str.capitalize() == "Full"]))
