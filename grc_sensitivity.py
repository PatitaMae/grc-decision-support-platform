"""
AI-Assisted GRC Decision Support Platform
Core Scoring Engine
"""

import pandas as pd
import json
import os
import urllib.request
from datetime import datetime
from dotenv import load_dotenv


load_dotenv()
API_KEY = os.getenv("ANTHROPIC_API_KEY")

# ─────────────────────────────────────────────
# CONSTANTS
# ─────────────────────────────────────────────
WEIGHTS = {"AC": 0.30, "TS": 0.25, "VS": 0.20, "CG": 0.25}
WEIGHT_SCENARIOS = {
    "A - Current (Baseline)":    {"AC": 0.30, "TS": 0.25, "VS": 0.20, "CG": 0.25},
    "B - Equal Weights":         {"AC": 0.25, "TS": 0.25, "VS": 0.25, "CG": 0.25},
    "C - Threat Heavy":          {"AC": 0.20, "TS": 0.35, "VS": 0.25, "CG": 0.20},
    "D - Vulnerability Heavy":   {"AC": 0.20, "TS": 0.20, "VS": 0.35, "CG": 0.25},
    "E - Control Gap Heavy":     {"AC": 0.25, "TS": 0.20, "VS": 0.20, "CG": 0.35}
}
CG_BASE = {"Full": 1, "Partial": 3, "None": 5}
TREATMENT_MAP = {
    "Critical": "Mitigate",
    "High": "Mitigate",
    "Moderate": "Accept or Monitor",
    "Low": "Accept"
}

KRI_THRESHOLDS = {
    "KRI-5001": {"name": "High Risk Exposure Rate",         "warning": 0.25, "critical": 0.40, "unit": "ratio"},
    "KRI-5002": {"name": "Average Control Coverage Gap",    "warning": 2.50, "critical": 4.00, "unit": "score"},
    "KRI-5003": {"name": "Critical Asset Risk Rate",        "warning": 0.30, "critical": 0.50, "unit": "ratio"},
    "KRI-5004": {"name": "None Coverage Rate",              "warning": 0.30, "critical": 0.50, "unit": "ratio"},
    "KRI-5005": {"name": "Open Critical Risks",             "warning": 3,    "critical": 5,    "unit": "count"},
    "KRI-5006": {"name": "Partial Control Coverage Rate",   "warning": 0.40, "critical": 0.60, "unit": "ratio"},
    "KRI-5007": {"name": "Compensating Control Usage Rate", "warning": 0.30, "critical": 0.50, "unit": "ratio"},
    "KRI-5008": {"name": "Internet-Exposed Asset Risk Rate","warning": 0.50, "critical": 0.70, "unit": "ratio"},
    "KRI-5009": {"name": "High Severity Threat Rate",       "warning": 0.40, "critical": 0.60, "unit": "ratio"},
    "KRI-5010": {"name": "Average Risk Score",              "warning": 2.50, "critical": 3.50, "unit": "score"},
}

WORKBOOK_PATH = "SaaS_WORKBOOK_DATASET.xlsx"

# ─────────────────────────────────────────────
# STEP 1: LOAD WORKBOOK
# ─────────────────────────────────────────────
def load_workbook(path: str) -> tuple:
    """Load asset inventory and risk register from workbook."""
    print("\n" + "="*60)
    print("STEP 1: LOADING WORKBOOK DATA")
    print("="*60)

    assets = pd.read_excel(path, sheet_name="asset_inventory")
    risks = pd.read_excel(path, sheet_name="risk_register")
    recommendations = pd.read_excel(path, sheet_name="control_recommendation_mapping")

    # Clean column names
    assets.columns = assets.columns.str.strip()
    risks.columns = risks.columns.str.strip()
    recommendations.columns = recommendations.columns.str.strip()

    # Remove repeated header rows (rows where risk_id == 'risk_id')
    risks = risks[risks["risk_id"] != "risk_id"].copy()
    assets = assets[assets["asset_id"] != "asset_id"].copy()

    # Convert numeric columns
    for col in ["TS", "VS"]:
        risks[col] = pd.to_numeric(risks[col], errors="coerce")
    assets["criticality_score"] = pd.to_numeric(assets["criticality_score"], errors="coerce")

    print(f"✅ Assets loaded: {len(assets)} records")
    print(f"✅ Risks loaded: {len(risks)} records")
    print(f"✅ Recommendations loaded: {len(recommendations)} records")

    return assets, risks, recommendations


# ─────────────────────────────────────────────
# STEP 2: CG SCORE CALCULATION
# ─────────────────────────────────────────────
def calculate_cg_score(coverage: str, compensating: str) -> int:
    """Calculate CG score based on coverage and compensating controls."""
    coverage_str = str(coverage).strip().capitalize()
    # Treat nan/empty as None coverage
    if coverage_str in ["Nan", "", "Na"]:
        coverage_str = "None"
    base = CG_BASE.get(coverage_str, 3)
    has_comp = (
        compensating and
        str(compensating).strip().lower() not in ["none", "", "nan"]
    )
    if has_comp and coverage_str != "Full":
        base = max(1, base - 1)
    return base


# ─────────────────────────────────────────────
# STEP 3: RISK SCORING
# ─────────────────────────────────────────────
def calculate_risk_score(ac: float, ts: float, vs: float, cg: float) -> float:
    """Apply weighted scoring formula."""
    return round(
        (ac * WEIGHTS["AC"]) +
        (ts * WEIGHTS["TS"]) +
        (vs * WEIGHTS["VS"]) +
        (cg * WEIGHTS["CG"]), 2
    )

def calculate_risk_score_custom(ac, ts, vs, cg, weights):
    """Apply weighted scoring formula with custom weights."""
    return round(
        (ac * weights["AC"]) +
        (ts * weights["TS"]) +
        (vs * weights["VS"]) +
        (cg * weights["CG"]), 2
    )

def run_sensitivity_analysis(assets, risks, recommendations):
    """Run all weight scenarios and compare results."""
    print("\n" + "="*60)
    print("SENSITIVITY ANALYSIS")
    print("="*60)

    asset_lookup = assets.set_index("asset_id").to_dict("index")
    rec_lookup = recommendations.set_index(
        recommendations.columns[0]
    )[recommendations.columns[2]].to_dict()

    # Store results per scenario
    all_results = {}

    for scenario_name, weights in WEIGHT_SCENARIOS.items():
        results = []
        for _, r in risks.iterrows():
            asset = asset_lookup.get(r["asset_id"], {})
            ac = asset.get("criticality_score", 3)
            ts = r["TS"]
            vs = r["VS"]
            coverage = str(r["coverage"]).strip()
            comp = str(r.get("compensating_control_ids", "None")).strip()
            if str(coverage).strip().lower() in ["nan", "", "na"]:
                coverage = "None"
            cg = calculate_cg_score(coverage, comp)
            score = calculate_risk_score_custom(ac, ts, vs, cg, weights)
            rating = get_rating(score)
            results.append({
                "risk_id": r["risk_id"],
                "asset_name": asset.get("asset_name", "Unknown"),
                "score": score,
                "rating": rating
            })
        all_results[scenario_name] = results

    return all_results

def print_sensitivity_results(all_results):
    """Compare and print sensitivity analysis results."""
    
    # Get baseline (Scenario A)
    baseline = {r["risk_id"]: r["rating"] 
                for r in all_results["A - Current (Baseline)"]}
    
    print(f"\n{'Risk ID':<8} {'Asset':<28} ", end="")
    for scenario in WEIGHT_SCENARIOS.keys():
        print(f"{scenario[:6]:<10}", end="")
    print(f"{'Changes'}")
    print("-" * 90)

    rating_icons = {
        "Critical": "🔴", "High": "🟠", 
        "Moderate": "🟡", "Low": "🟢"
    }

    changes_count = 0
    for i, risk in enumerate(all_results["A - Current (Baseline)"]):
        risk_id = risk["risk_id"]
        asset = risk["asset_name"][:27]
        changed = False
        
        print(f"{risk_id:<8} {asset:<28} ", end="")
        
        ratings_across = []
        for scenario_name, results in all_results.items():
            rating = results[i]["rating"]
            icon = rating_icons.get(rating, "")
            print(f"{icon} {rating[:3]:<8}", end="")
            ratings_across.append(rating)
        
        # Check if any scenario differs from baseline
        baseline_rating = baseline[risk_id]
        unique_ratings = set(ratings_across)
        if len(unique_ratings) > 1:
            changed = True
            changes_count += 1
            print("⚠️ CHANGED")
        else:
            print("✅ Stable")
    
    print(f"\n{'='*90}")
    print(f"Total risks with rating changes: {changes_count} / 25")
    print(f"Total stable risks: {25 - changes_count} / 25")
    print(f"Model stability: {round((25-changes_count)/25*100)}%")

def get_rating(score: float) -> str:
    """Map score to rating band."""
    if score >= 4.0: return "Critical"
    if score >= 3.0: return "High"
    if score >= 2.0: return "Moderate"
    return "Low"

def calculate_confidence(coverage: str, compensating: str) -> float:
    """Calculate confidence score based on data completeness."""
    dc = 1.0
    cc = 1.0 if str(coverage).strip().capitalize() in ["Full", "None"] else 0.85
    has_comp = (
        compensating and
        str(compensating).strip().lower() not in ["none", "", "nan"]
    )
    mc = 1.0 if not has_comp else 0.90
    return round((dc * 0.40) + (cc * 0.30) + (mc * 0.30), 3)

def generate_explanation_rule_based(row: dict) -> str:
    """Fallback rule-based explanation if API is unavailable."""
    coverage = str(row["coverage"]).strip().capitalize()
    comp = str(row["compensating_control_ids"]).strip()
    has_comp = comp.lower() not in ["none", "", "nan"]
    comp_note = f" Compensating control(s) {comp} partially reduce exposure." if has_comp else " No compensating controls are present."
    coverage_note = {
        "Full": "Controls are fully implemented, resulting in minimum gap score.",
        "Partial": "Controls are partially implemented, leaving residual exposure.",
        "None": "Critical controls are absent or severely misconfigured."
    }.get(coverage, "")
    return (
        f"{row['asset_name']} with asset criticality score {row['AC']} "
        f"and threat severity {row['TS']} results in a {row['risk_rating']} "
        f"risk rating (score: {row['weighted_score']}). "
        f"{coverage_note}{comp_note}"
    )


def generate_ai_explanation(row: dict, api_key: str = None) -> str:
    """Generate AI-assisted explanation using Claude API after deterministic scoring."""
    if not api_key:
        api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        return generate_explanation_rule_based(row)

    comp = str(row["compensating_control_ids"]).strip()
    has_comp = comp.lower() not in ["none", "", "nan"]
    comp_text = f"Compensating controls present: {comp}" if has_comp else "No compensating controls present"
    gaps_text = ", ".join(row.get("control_gaps", [])) or "None identified"
    recs_text = "; ".join(row.get("recommendations", [])) or "None"

    prompt = f"""You are a GRC analyst generating a concise governance explanation for a risk evaluation output.

Risk Evaluation Results:
- Asset: {row['asset_name']} (Asset ID: {row['asset_id']})
- Threat Event: {row['threat_event']}
- Asset Criticality Score (AC): {row['AC']}
- Threat Severity Score (TS): {row['TS']}
- Vulnerability Severity Score (VS): {row['VS']}
- Control Coverage Gap Score (CG): {row['CG']} ({row['coverage']} coverage)
- {comp_text}
- Weighted Risk Score: {row['weighted_score']}
- Risk Rating: {row['risk_rating']}
- Recommended Action: {row['recommended_action']}
- Control Gaps: {gaps_text}
- Recommendations: {recs_text}

Generate a concise 2-3 sentence professional explanation for a governance reviewer.
Explain why this risk received this score, what the primary drivers are, and what the
recommended treatment rationale is. Be specific and reference the actual scores and factors.
Do not use bullet points. Keep it under 80 words."""

    try:
        payload = json.dumps({
            "model": "claude-sonnet-4-5",
            "max_tokens": 1000,
            "messages": [{"role": "user", "content": prompt}]
        }).encode("utf-8")

        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01"
            },
            method="POST"
        )

        with urllib.request.urlopen(req, timeout=30) as response:
            result = json.loads(response.read().decode("utf-8"))
            return result["content"][0]["text"].strip()

    except Exception as e:
        print(f"    ⚠️  AI explanation unavailable for {row['risk_id']}: {e}")
        return generate_explanation_rule_based(row)


def generate_explanation(row: dict) -> str:
    """Main explanation function — tries AI first, falls back to rule-based."""
    return generate_ai_explanation(row, api_key=API_KEY)


# ─────────────────────────────────────────────
# STEP 4: EVALUATE ALL RISKS
# ─────────────────────────────────────────────
def evaluate_risks(assets: pd.DataFrame, risks: pd.DataFrame, recommendations: pd.DataFrame) -> list:
    """Run all risks through the full evaluation pipeline."""
    print("\n" + "="*60)
    print("STEP 2: RUNNING EVALUATION PIPELINE")
    print("="*60)

    # Build asset lookup
    asset_lookup = assets.set_index("asset_id").to_dict("index")

    # Build recommendation lookup
    rec_lookup = recommendations.set_index(
        recommendations.columns[0]
    )[recommendations.columns[2]].to_dict()

    evaluations = []
    eval_counter = 3001
    decision_counter = 4001

    for _, risk in risks.iterrows():
        risk_id = risk["risk_id"]
        asset_id = risk["asset_id"]
        asset = asset_lookup.get(asset_id, {})

        # Get scores
        ac = asset.get("criticality_score", 3)
        ts = risk["TS"]
        vs = risk["VS"]
        coverage = str(risk["coverage"]).strip()
        compensating = str(risk.get("compensating_control_ids", "None")).strip()

        # Calculate CG
        # Normalize nan coverage to None
        if str(coverage).strip().lower() in ["nan", "", "na"]:
            coverage = "None"
        cg = calculate_cg_score(coverage, compensating)

        # Calculate risk score
        score = calculate_risk_score(ac, ts, vs, cg)
        rating = get_rating(score)
        treatment = TREATMENT_MAP[rating]
        confidence = calculate_confidence(coverage, compensating)

        # Get control gaps
        existing = str(risk.get("existing_control_ids", "")).strip()
        control_gaps = [f"{c.strip()} ({coverage})" for c in existing.split(",") if c.strip()]

        # Get recommendations
        recs = []
        for ctrl in existing.split(","):
            ctrl = ctrl.strip()
            if ctrl in rec_lookup:
                recs.append(rec_lookup[ctrl])

        # Build evaluation output
        eval_id = f"E-{eval_counter}"
        decision_id = f"D-{decision_counter}"
        eval_counter += 1
        decision_counter += 1

        evaluation = {
            "evaluation_id": eval_id,
            "risk_id": risk_id,
            "asset_id": asset_id,
            "asset_name": asset.get("asset_name", "Unknown"),
            "threat_event": risk.get("threat_event", ""),
            "AC": ac,
            "TS": ts,
            "VS": vs,
            "CG": cg,
            "coverage": coverage,
            "compensating_control_ids": compensating,
            "scoring_inputs": {
                "asset_criticality_score": ac,
                "threat_severity_score": ts,
                "vulnerability_severity_score": vs,
                "control_coverage_gap_score": cg
            },
            "weighted_score": score,
            "risk_rating": rating,
            "recommended_action": treatment,
            "control_gaps": control_gaps,
            "recommendations": recs,
            "confidence": confidence,
        }

        evaluation["explanation"] = generate_explanation(evaluation)
        evaluations.append(evaluation)

        print(f"  ✅ {risk_id} | {asset.get('asset_name', 'Unknown')[:25]:<25} | "
              f"Score: {score} | {rating}")

    print(f"\n✅ {len(evaluations)} risks evaluated successfully!")
    return evaluations


# ─────────────────────────────────────────────
# STEP 5: GENERATE EVALUATION JSONs
# ─────────────────────────────────────────────
def generate_evaluation_jsons(evaluations: list) -> None:
    """Save evaluation outputs as JSON artifacts."""
    print("\n" + "="*60)
    print("STEP 3: GENERATING EVALUATION JSON ARTIFACTS")
    print("="*60)

    output = {
        "generated_at": datetime.now().isoformat(),
        "total_risks": len(evaluations),
        "evaluations": evaluations
    }

    with open("sensitivity_outputs.json", "w") as f:
        json.dump(output, f, indent=2)

    print(f"✅ sensitivity_outputs.json saved ({len(evaluations)} records)")


# ─────────────────────────────────────────────
# STEP 6: CALCULATE KRIs
# ─────────────────────────────────────────────
def calculate_kris(evaluations: list, assets: pd.DataFrame) -> dict:
    """Calculate all 10 KRI values from evaluation outputs."""
    print("\n" + "="*60)
    print("STEP 4: CALCULATING KRI VALUES")
    print("="*60)

    total = len(evaluations)
    asset_lookup = assets.set_index("asset_id").to_dict("index")

    # KRI-5001: High Risk Exposure Rate
    high_or_critical = sum(1 for e in evaluations if e["risk_rating"] in ["High", "Critical"])
    kri_5001 = round(high_or_critical / total, 2)

    # KRI-5002: Average Control Coverage Gap Score
    kri_5002 = round(sum(e["CG"] for e in evaluations) / total, 2)

    # KRI-5003: Critical Asset Risk Rate
    critical_asset_risks = sum(1 for e in evaluations
                               if e["risk_rating"] == "Critical" and
                               asset_lookup.get(e["asset_id"], {}).get("criticality_score", 0) >= 4)
    kri_5003 = round(critical_asset_risks / total, 2)

    # KRI-5004: None Coverage Rate
    none_coverage = sum(1 for e in evaluations if str(e["coverage"]).strip().capitalize() == "None")
    kri_5004 = round(none_coverage / total, 2)

    # KRI-5005: Open Critical Risks
    kri_5005 = sum(1 for e in evaluations if e["risk_rating"] == "Critical")

    # KRI-5006: Partial Control Coverage Rate
    partial_coverage = sum(1 for e in evaluations if str(e["coverage"]).strip().capitalize() == "Partial")
    kri_5006 = round(partial_coverage / total, 2)

    # KRI-5007: Compensating Control Usage Rate
    with_comp = sum(1 for e in evaluations
                    if str(e["compensating_control_ids"]).lower() not in ["none", "", "nan"])
    kri_5007 = round(with_comp / total, 2)

    # KRI-5008: Internet-Exposed Asset Risk Rate
    exposed_high_risk = sum(1 for e in evaluations
                            if e["risk_rating"] in ["High", "Critical"] and
                            str(asset_lookup.get(e["asset_id"], {}).get("internet_exposed", "No")).lower() == "yes")
    internet_exposed = sum(1 for a in asset_lookup.values()
                           if str(a.get("internet_exposed", "No")).lower() == "yes")
    kri_5008 = round(exposed_high_risk / max(internet_exposed, 1), 2)

    # KRI-5009: High Severity Threat Rate
    high_threat = sum(1 for e in evaluations if e["TS"] >= 4)
    kri_5009 = round(high_threat / total, 2)

    # KRI-5010: Average Risk Score
    kri_5010 = round(sum(e["weighted_score"] for e in evaluations) / total, 2)

    kri_values = {
        "KRI-5001": kri_5001,
        "KRI-5002": kri_5002,
        "KRI-5003": kri_5003,
        "KRI-5004": kri_5004,
        "KRI-5005": kri_5005,
        "KRI-5006": kri_5006,
        "KRI-5007": kri_5007,
        "KRI-5008": kri_5008,
        "KRI-5009": kri_5009,
        "KRI-5010": kri_5010,
    }

    print(f"\n{'KRI ID':<12} {'Metric Name':<35} {'Value':<10} {'Status'}")
    print("-" * 75)
    for kri_id, value in kri_values.items():
        meta = KRI_THRESHOLDS[kri_id]
        if value >= meta["critical"]:
            status = "🔴 CRITICAL"
        elif value >= meta["warning"]:
            status = "🟡 WARNING"
        else:
            status = "🟢 OK"
        print(f"{kri_id:<12} {meta['name']:<35} {str(value):<10} {status}")

    return kri_values


# ─────────────────────────────────────────────
# STEP 7: PRIORITIZED RISK RANKING
# ─────────────────────────────────────────────
def print_risk_ranking(evaluations: list) -> None:
    """Print prioritized risk ranking table."""
    print("\n" + "="*60)
    print("STEP 5: PRIORITIZED RISK RANKING")
    print("="*60)

    sorted_risks = sorted(evaluations, key=lambda x: x["weighted_score"], reverse=True)

    print(f"\n{'Rank':<5} {'Risk ID':<8} {'Asset':<28} {'Score':<7} {'Rating':<10} {'Treatment'}")
    print("-" * 80)

    rating_icons = {"Critical": "🔴", "High": "🟠", "Moderate": "🟡", "Low": "🟢"}

    for i, e in enumerate(sorted_risks, 1):
        icon = rating_icons.get(e["risk_rating"], "")
        print(f"{i:<5} {e['risk_id']:<8} {e['asset_name'][:27]:<28} "
              f"{e['weighted_score']:<7} {icon} {e['risk_rating']:<8} {e['recommended_action']}")

    print(f"\n📊 Distribution:")
    for rating in ["Critical", "High", "Moderate", "Low"]:
        count = sum(1 for e in evaluations if e["risk_rating"] == rating)
        pct = round(count / len(evaluations) * 100)
        print(f"  {rating_icons[rating]} {rating}: {count} ({pct}%)")


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print("\n🛡️  AI-ASSISTED GRC DECISION SUPPORT PLATFORM")
    print("   Patricia Mae Santos — MIS 790-01")
    print("   Prototype Execution — " + datetime.now().strftime("%Y-%m-%d %H:%M"))

    # Step 1: Load workbook
    assets, risks, recommendations = load_workbook(WORKBOOK_PATH)

    # Step 2-3: Evaluate all risks
    evaluations = evaluate_risks(assets, risks, recommendations)

    # Step 4: Generate JSON artifacts
    generate_evaluation_jsons(evaluations)

    # Step 5: Calculate KRIs
    kri_values = calculate_kris(evaluations, assets)

    # Step 6: Print risk ranking
    print_risk_ranking(evaluations)

    # Step 7: Sensitivity Analysis
    all_results = run_sensitivity_analysis(assets, risks, recommendations)
    print_sensitivity_results(all_results)

    print("\n" + "="*60)
    print("✅ PIPELINE COMPLETE")
    print("="*60)
    print(f"  Total risks evaluated: {len(evaluations)}")
    print(f"  JSON artifacts saved: evaluation_outputs.json")
    print(f"  KRIs calculated: {len(kri_values)}")
    print("\n  Ready for dashboard visualization! 🚀")