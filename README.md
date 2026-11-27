# 🔐 AuthGuard — Authentication Security Monitor

AuthGuard is a Python-based authentication security monitoring and analysis dashboard designed to identify suspicious login activity, repeated authentication failures, account lockouts, and potential account compromise patterns.

It transforms authentication logs into actionable security insights through automated detection rules, risk scoring, interactive visualizations, and investigation recommendations.

---

## 🚀 Features

- **Authentication Log Analysis** — Processes and analyzes authentication logs using CSV datasets.
- **Brute-Force Detection** — Detects repeated failed login attempts.
- **Account Lockout Monitoring** — Identifies account lockout events.
- **Suspicious Login Detection** — Flags successful logins following repeated failures.
- **Risk Scoring System** — Assigns risk scores and severity levels to suspicious activity.
- **Security Dashboard** — Interactive dashboard displaying authentication statistics and security alerts.
- **IP Investigation** — Investigate authentication activity associated with IP addresses.
- **Log Filtering** — Filter logs and alerts based on available parameters.
- **Automated Recommendations** — Generates suggested actions for detected security events.
- **Threat Summary Reports** — Produces automated security summaries.
- **CSV Upload Support** — Analyze custom authentication log datasets.
- **Report Export** — Export analyzed data and reports.
- **Automated Testing** — Includes test cases for core detection functionality.

---

## 🛠️ Tech Stack

- Python
- Streamlit
- Pandas
- Plotly
- Pytest

---

## 📁 Project Structure

```text
Authentication-Failure-Analysis/
│
├── data/
│   └── sample_logs.csv
│
├── reports/
│
├── app.py
├── detector.py
├── log_parser.py
├── report_generator.py
├── recommendation_engine.py
├── test_detector.py
├── requirements.txt
│
└── README.md
```

---

## ⚙️ Installation

### 1. Clone the repository

```bash
git clone https://github.com/your-username/Authentication-Failure-Analysis.git
cd Authentication-Failure-Analysis
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the virtual environment

**Windows PowerShell:**

```powershell
.venv\Scripts\Activate.ps1
```

**Linux/macOS:**

```bash
source .venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

---

## ▶️ Run the Application

```bash
streamlit run app.py
```

The application will open in your browser.

---

## 📊 Detection Logic

AuthGuard uses rule-based detection mechanisms to identify suspicious authentication patterns.

| Detection                   | Description                                                                  |
| --------------------------- | ---------------------------------------------------------------------------- |
| Repeated Login Failures     | Detects repeated failed attempts associated with IP addresses and usernames. |
| Account Lockout             | Identifies account lockout events.                                           |
| Suspicious Successful Login | Flags successful authentication following repeated failures.                 |
| Risk Scoring                | Assigns risk scores based on detected patterns.                              |
| Severity Classification     | Categorizes alerts into severity levels.                                     |

### Severity Levels

| Risk Score | Severity |
| ---------- | -------- |
| 40         | MEDIUM   |
| 70         | HIGH     |
| 90         | CRITICAL |
| 100        | CRITICAL |

---

## 📈 Dashboard Modules

- **Overview** — Authentication statistics, charts, and recent security alerts.
- **Security Alerts** — Alert filtering, investigation details, and recommended actions.
- **IP Investigation** — Analyze authentication activity associated with selected IP addresses.
- **Event Logs** — View and filter authentication records.
- **Reports** — Export datasets and generated summaries.

---

## 🧪 Testing

Run the automated tests using:

```bash
pytest
```

The test suite validates core detection logic, including repeated login failures, lockout events, and risk scoring.

---

## 📂 Dataset Format

The CSV dataset should contain the following columns:

```csv
timestamp,username,ip_address,event_type,status
```

Example:

```csv
2026-11-27 09:00:00,alice,10.0.0.10,LOGIN,SUCCESS
2026-11-27 09:02:00,bob,10.0.0.11,LOGIN,FAILED
```

---

## ⚠️ Disclaimer

AuthGuard is an educational security analysis project intended for learning, demonstration, and analysis of authentication logs.

Its detection mechanisms are rule-based and
