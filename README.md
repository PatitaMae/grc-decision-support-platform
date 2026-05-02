# AI-Assisted GRC Decision Support Platform
**Deterministic Risk Scoring · NIST SP 800-53 · Human-in-the-Loop Governance · AI-Powered Explainability**

> *A fully specified and implemented decision support platform that transforms fragmented enterprise GRC data into consistent, explainable, and auditable risk evaluations — bridging the gap between governance theory and engineering practice.*

**Built by Patricia Mae Santos** — GRC Analyst | AI Governance | Risk & Compliance | MIS 790-01, San Diego State University

---

## Background

Enterprise GRC programs have a problem that rarely gets talked about honestly: the tools exist, the frameworks exist, the regulations exist — but the *process* of actually evaluating risk is still largely manual, inconsistent, and analyst-dependent. A risk that one analyst rates as High, another rates as Moderate. A control that one team marks as implemented, another marks as partial. And somewhere in between, leadership is trying to make budget decisions based on a spreadsheet that was last updated three weeks ago.

I built this platform to ask a simple question: *what if risk evaluation were as deterministic and reproducible as running a test suite?*

This project started as my graduate capstone in the MS Cybersecurity program at SDSU — but it became something more. After designing the full system architecture, I implemented a working prototype to prove that the design wasn't just conceptual. Every score in this repository is mathematically verifiable. Every evaluation is traceable to its inputs. Every recommendation is grounded in NIST SP 800-53 guidance. And every final decision belongs to a human reviewer.

This is what GRC engineering looks like when you apply software engineering principles to governance.

---

## The Problem

Traditional manual GRC workflows suffer from three compounding failures:

**Inconsistency** — Risk scoring varies by analyst, by team, and by cycle. The same asset evaluated six months apart can produce completely different results — not because the risk changed, but because the person changed.

**Opacity** — Manual assessments produce conclusions without reproducible reasoning. When an auditor asks "why is this rated Critical?", the answer is often "because the analyst thought so."

**Scale** — Evaluating a portfolio of 100 risks manually requires an estimated 25–50 hours of analyst effort per cycle. At enterprise scale, this creates perpetual backlogs and delayed governance visibility.

This platform addresses all three — not by replacing human judgment, but by structuring and automating the analytical work so that human judgment is applied where it matters most: final treatment decisions.

---

## Solution Overview

The platform is organized around three architecture layers that operate as a sequential evaluation pipeline:

```
┌─────────────────────────────────────────────────────────────┐
│  LAYER 1: Compliance-as-Code                                │
│  Asset Inventory + Risk Register + Control Catalog          │
│  → Structured JSON Artifacts                                │
└────────────────────────┬────────────────────────────────────┘
                         ↓
┌─────────────────────────────────────────────────────────────┐
│  LAYER 2: AI-Assisted Risk Intelligence                     │
│  Rule Layer (NIST 800-53 Gap Detection)                     │
│  + Deterministic Scoring Engine                             │
│  + Claude API Explanation Layer                             │
│  → Risk Scores · Ratings · Recommendations · Explanations  │
└────────────────────────┬────────────────────────────────────┘
                         ↓
┌─────────────────────────────────────────────────────────────┐
│  LAYER 3: Human-in-the-Loop Oversight                       │
│  Dashboard · Treatment Decision Interface · Audit Logging   │
│  → Approved Decisions · KRI Updates · Audit Records        │
└─────────────────────────────────────────────────────────────┘
```

**The AI boundary is explicit and intentional:** the Claude API generates human-readable explanations *after* deterministic scoring is complete. It does not influence numerical outputs. Every score is reproducible without the AI layer.

---

## Scoring Methodology

```
Risk Score = (AC × 0.30) + (TS × 0.25) + (VS × 0.20) + (CG × 0.25)
```

| Factor | Weight | Description |
|---|---|---|
| Asset Criticality (AC) | 0.30 | Derived from CIA ratings — Confidentiality, Integrity, Availability |
| Threat Severity (TS) | 0.25 | Likelihood and impact of the identified threat event |
| Vulnerability Severity (VS) | 0.20 | Exploitability and potential impact of the weakness |
| Control Coverage Gap (CG) | 0.25 | Full=1, Partial=3, None=5 — reduced by 1 if compensating controls present |

**Rating Bands:**

| Score | Rating |
|---|---|
| 4.0 – 5.0 | 🔴 Critical |
| 3.0 – 3.9 | 🟠 High |
| 2.0 – 2.9 | 🟡 Moderate |
| 1.0 – 1.9 | 🟢 Low |

**Why deterministic?** GRC decisions need to be defensible. If a score changes, a reviewer needs to know exactly why. Deterministic scoring produces identical results for identical inputs — every time, for every analyst.

---

## Key Results

Validated against a 25-risk cross-validated dataset reflecting a realistic SaaS production environment:

| Metric | Result |
|---|---|
| Risks evaluated | 25 across 23 assets |
| Rating distribution | 36% Critical · 48% High · 12% Moderate · 4% Low |
| Scoring model stability | 80% across 5 weight configurations |
| KRI-5001 High Risk Exposure Rate | 0.84 🔴 (threshold: 0.40) |
| KRI-5002 Avg Control Coverage Gap | 2.60 🟡 (threshold: 2.50) |
| KRI-5005 Open Critical Risks | 9 🔴 (threshold: 5) |
| Per-risk evaluation time | ~2–5 seconds (vs. 15–30 min manual) |
| AI explanation accuracy | High clarity and consistency across all 5 evaluated tiers |

**Validation scenarios confirmed:**
- R-003 (Authentication Service): Score 4.05 → Critical ✅
- R-005 (Customer Database): Score 4.75 → Critical ✅
- R-011 (Analytics Warehouse): Score 3.50 → High ✅
- R-019 (Internal Admin Portal): Score 2.55 → Moderate ✅
- R-024 (Internal Knowledge Base): Score 1.75 → Low ✅

---

## Screenshots

### Executive Dashboard
*KPI metrics, all 10 KRI indicators with threshold status, risk distribution, and top 5 highest risks*

![Executive Dashboard](screenshots/executive_dashboard.png)

### Prioritized Risk Register
*Full ranked risk table with filters by rating and coverage level*

![Risk Register](screenshots/risk_register.png)

### Risk Detail — R-005 Customer Database
*Scoring breakdown, control gaps, NIST-grounded recommendations, and AI-assisted explanation*

![Risk Detail](screenshots/risk_detail.png)

### KRI Threshold Analysis
*All 10 KRIs evaluated against warning and critical thresholds*

![KRI Analysis](screenshots/kri_analysis.png)

---

## Honest Limitations

This project is a working prototype, not a production system. A few things worth knowing:

**Synthetic dataset** — The 25-risk dataset was designed to reflect realistic SaaS conditions but was not drawn from a live enterprise environment. Real-world deployment would surface edge cases not represented here — overlapping control frameworks, compensating controls of varying strength, and assets with mixed exposure profiles.

**AI explanation imprecision** — In two cases (R-019, R-024), the AI described fully implemented controls as having "gaps" — technically inaccurate since both carry Full coverage (CG=1). The correct framing is that monitoring enhancements are proactive improvements, not gap closures. This reflects a known limitation of generative AI in compliance contexts where language precision carries regulatory significance. Future versions would address this through tighter prompt engineering constraints.

**Fixed compensating control decrement** — The system reduces CG by exactly 1 when compensating controls are present, regardless of their number or strength. This simplifies real-world GRC practice where compensating control equivalence requires domain expertise to assess.

**Decision persistence** — The treatment decision interface is a UI demonstration. In the current prototype, decisions are not persisted to a database between sessions.

These limitations are documented not as excuses but as honest engineering transparency — the same transparency this system is designed to bring to risk evaluation itself.

---

## What This Contributes

This project is not just a course deliverable. It is a reference implementation of a broader idea: that governance, risk, and compliance can be engineered — not just managed.

The compliance-as-code approach demonstrated here — representing controls, mappings, and risk data as structured, machine-readable artifacts — provides a foundation for automating governance workflows that have historically resisted automation due to their reliance on human interpretation.

The deterministic scoring layer ensures that automation does not come at the cost of auditability. The human-in-the-loop oversight layer ensures that efficiency does not come at the cost of accountability.

This project contributes a concrete and implementable reference architecture for organizations seeking to transition from reactive, audit-driven compliance to proactive, data-driven governance — where risk visibility is continuous, decisions are explainable, and compliance and innovation are not opposing forces but mutually reinforcing capabilities.

---

## Validation Evidence

This project was validated through multiple testing approaches. The table below summarizes the evidence available in this repository and the accompanying final report.

| Evidence Type | Description | Location |
|---|---|---|
| **5 Scenario-Based Tests** | Critical, High, Moderate, Low risk tiers — exact scores, formulas, JSON outputs | `evaluation_outputs.json` + Final Report Section 7.3 |
| **End-to-End Walkthrough** | R-003 traced through all 7 pipeline layers with JSON at every stage | Final Report Section 7.2 |
| **Sensitivity Analysis** | 80% rating stability across 5 weight configurations | Run `grc_sensitivity.py` |
| **AI Explanation Evaluation** | 5 explanations evaluated for clarity, correctness, consistency | Final Report Section 7.3 + Appendix E |
| **KRI Threshold Analysis** | All 10 KRIs calculated against full 25-risk dataset | `evaluation_outputs.json` + Dashboard |
| **Sample Input Dataset** | 25-risk cross-validated workbook | `SaaS_WORKBOOK_DATASET.xlsx` |
| **Sample Outputs** | AI-assisted evaluation JSONs for all 25 risks | `evaluation_outputs.json` |
| **Execution Screenshots** | Terminal output + dashboard pages | `screenshots/` folder |
| **Manual vs System Comparison** | 12-dimension comparison of manual vs automated GRC | Final Report Section 7.4 |

**Key validation results at a glance:**

```
R-003  Authentication Service    Score: 4.05  → Critical  ✅ Matches paper
R-005  Customer Database         Score: 4.75  → Critical  ✅ Matches paper
R-011  Analytics Data Warehouse  Score: 3.50  → High      ✅ Matches paper
R-019  Internal Admin Portal     Score: 2.55  → Moderate  ✅ Matches paper
R-024  Internal Knowledge Base   Score: 1.75  → Low       ✅ Matches paper
```

---

## API Design

The system follows an API-first design philosophy. Representative REST endpoint specifications are defined in Appendix C of the final report, illustrating how the evaluation pipeline would be operationalized in a production deployment.

The current prototype implements equivalent functionality through Python scripts:

| API Endpoint (Design) | Prototype Equivalent |
|---|---|
| `POST /api/ingest/risk` | `grc_engine.py` — workbook ingestion |
| `POST /api/evaluate/risk/{risk_id}` | `grc_engine.py` — scoring pipeline |
| `GET /api/kri` | `grc_engine.py` — KRI calculation |
| `GET /api/risk/{risk_id}` | `grc_dashboard.py` — Risk Detail page |
| `POST /api/decision` | `grc_dashboard.py` — Treatment Decision interface |
| `GET /api/audit?entity_id=...` | `evaluation_outputs.json` — audit log entries |

---

## Quick Start

### Prerequisites
```bash
pip install -r requirements.txt
```

### Setup API Key
```bash
cp .env.example .env
# Edit .env and add your Anthropic API key:
# ANTHROPIC_API_KEY=your-key-here
```

> **No API key?** The engine runs without one — AI explanations fall back to rule-based descriptions automatically.

### Run the Scoring Engine
```bash
python grc_engine.py
```
This will:
- Load the workbook dataset
- Evaluate all 25 risks through the full pipeline
- Generate `evaluation_outputs.json` with AI-assisted explanations
- Calculate all 10 KRI values
- Print a prioritized risk ranking

### Run the Sensitivity Analysis
```bash
python grc_sensitivity.py
```
Tests scoring model robustness across 5 weight configurations.

### Launch the Dashboard
```bash
streamlit run grc_dashboard.py
```
Then upload `SaaS_WORKBOOK_DATASET.xlsx` in the sidebar.

---

## Project Structure

```
grc-decision-support-platform/
├── grc_engine.py                    # Core scoring engine + AI explanation pipeline
├── grc_sensitivity.py               # Scoring model sensitivity analysis
├── grc_dashboard.py                 # Streamlit dashboard
├── SaaS_WORKBOOK_DATASET.xlsx       # 25-risk enterprise dataset
├── evaluation_outputs.json          # Generated AI-assisted evaluation outputs
├── .env.example                     # API key template
├── requirements.txt                 # Python dependencies
├── .gitignore                       # Excludes .env and sensitive files
└── screenshots/                     # Dashboard and terminal screenshots
    ├── executive_dashboard.png
    ├── risk_register.png
    ├── risk_detail.png
    └── kri_analysis.png
```

---

## Tech Stack

| Component | Technology |
|---|---|
| Scoring Engine | Python 3, pandas, openpyxl |
| AI Explanation | Anthropic Claude API (claude-sonnet-4-5) |
| Dashboard | Streamlit |
| Data Format | JSON artifacts, Excel workbook |
| Control Framework | NIST SP 800-53 Rev 5 |

---

## Frameworks & Standards

| Framework | Role |
|---|---|
| NIST SP 800-53 Rev 5 | Primary control framework — all mappings and recommendations |
| ISO/IEC 27001:2022 | Optional international alignment |
| HIPAA | Supported compliance framework |
| PCI-DSS | Supported compliance framework |

---

## Related Project

This platform is the foundation for **[AI Trust & Audit Agent (ATAA)](https://github.com/PatitaMae/ai-trust-audit-agent)** — a multi-agent AI system that applies a similar deterministic scoring approach within a full agentic GRC audit pipeline covering NIST AI RMF, ISO 42001, and SOC 2.

*The GRC platform taught me the mechanics. ATAA is what happened when I asked what comes next.*

---

## About

Built as a graduate capstone project (MIS 790-01, San Diego State University) and extended into a working prototype to validate that systems design is not just documentation — it is engineering.

**Patricia Mae Santos**
GRC Analyst · AI Governance · Risk & Compliance
[LinkedIn](https://www.linkedin.com/in/patriciamaesantos/) · [ATAA Project](https://github.com/PatitaMae/ai-trust-audit-agent)

## AI Disclosure

This project was built with AI assistance. Claude (Anthropic) supported code development, debugging, and documentation. The Anthropic Claude API (`claude-sonnet-4-5`) is integrated as a functional component for AI-assisted risk explanation generation. All system design decisions, scoring logic, and analytical interpretations represent the original work of the author.