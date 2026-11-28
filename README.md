# 🔐 TraceShield
### Intelligent Digital Threat Evidence Analyzer

TraceShield is an AI/ML-based security log analysis system designed to identify suspicious login activities, detect anomalies, analyze threats, and reconstruct potential attack patterns through an interactive dashboard.

---

## 🚀 Features

- 📊 **Security Dashboard** – Visual overview of security events and threat metrics.
- 🤖 **ML Anomaly Detection** – Identifies unusual patterns in security logs using machine learning.
- 🚨 **Threat Scoring** – Assigns risk scores to suspicious events.
- 🌐 **IP Intelligence** – Analyzes suspicious IP activity.
- 👤 **User Activity Analysis** – Monitors login patterns and account activity.
- 🔍 **Security Log Monitoring** – Filters, searches, and analyzes security logs.
- 🛡️ **Incident Intelligence** – Identifies and analyzes suspicious incidents.
- 🔗 **Account–IP Correlation** – Analyzes relationships between accounts and IP addresses.
- 📥 **CSV Upload** – Allows users to upload security log datasets for analysis.

---

## 🛠️ Technologies Used

- Python
- Streamlit
- Pandas
- Scikit-learn
- Plotly
- SQLite

---

## 🧠 Machine Learning

TraceShield uses machine learning-based anomaly detection to identify unusual patterns in security log data.

The project uses **Isolation Forest** for anomaly detection.

---

## 📂 Project Structure

```text
TraceShield/
│
├── app.py
├── attack_timeline.py
│
├── data/
│   ├── attack_simulation.csv
│   ├── synthetic_security_logs.csv
│   └── test_security_logs.csv
│
├── src/
│   ├── anomaly_detector.py
│   ├── attack_timeline.py
│   ├── incident_intelligence.py
│   └── threat_scoring.py
│
├── tests/
│   ├── test_anomaly_detector.py
│   ├── test_attack_timeline.py
│   ├── test_distributed_attack.py
│   ├── test_incident_intelligence.py
│   └── test_threat_scoring.py
│
└── README.md
```

---

## 📋 Dataset Format

TraceShield accepts security log data in CSV format.

| Column | Description |
|---|---|
| timestamp | Date and time of the event |
| username | Account involved in the event |
| ip_address | IP address associated with the event |
| status | Login status (success/failed) |

---

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/thareenfathima-maker/TraceShield.git
cd TraceShield
```

### 2. Install dependencies

```bash
pip install streamlit pandas scikit-learn plotly
```

### 3. Run the application

```bash
streamlit run app.py
```

---

## 🎯 Project Objective

The objective of TraceShield is to provide an interactive security analysis tool that helps identify suspicious login activity, detect potential anomalies, evaluate threat severity, and support security investigation through log analysis.

---

## 👩‍💻 Project Team

- Thareen Fathima
- Varsha HD
- Dishashree P

Computer Science and Engineering (Artificial Intelligence & Machine Learning)SS
---

## ⚠️ Disclaimer

TraceShield is an academic project developed for educational and demonstration purposes using synthetic security log data. It is not intended to replace professional cybersecurity monitoring systems.