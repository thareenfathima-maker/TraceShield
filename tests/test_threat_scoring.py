import sys
from pathlib import Path
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.threat_scoring import enrich_threat_data

# Load sample dataset
logs = pd.read_csv("data/sample_security_logs.csv")

# Run ThreatShield scoring engine
results = enrich_threat_data(logs)

print("\n===== TRACESHIELD THREAT SCORING TEST =====")

print(
    results[
        [
            "username",
            "ip_address",
            "status",
            "failed_attempts",
            "failed_ip_attempts",
            "threat_score",
            "threat_level",
            "threat_reasons",
        ]
    ].to_string(index=False)
)

print("\n===== THREAT SUMMARY =====")
print(results["threat_level"].value_counts())

print("\n===== HIGH-RISK EVENTS =====")

high_risk = results[
    results["threat_level"].isin(["High", "Critical"])
]

print(high_risk.to_string(index=False))

print("\nThreat scoring test completed!")