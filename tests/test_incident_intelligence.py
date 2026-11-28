import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.anomaly_detector import analyze_file, PROJECT_ROOT
from src.attack_timeline import (
    reconstruct_attack_timeline,
    reconstruct_account_attack_timeline,
)
from src.incident_intelligence import generate_incident_summary

SIMULATION_PATH = PROJECT_ROOT / "data" / "attack_simulation.csv"

logs = analyze_file(SIMULATION_PATH)

ip_attacks = reconstruct_attack_timeline(logs)
distributed_attacks = reconstruct_account_attack_timeline(logs)

print("\n===== TRACESHIELD INCIDENT INTELLIGENCE TEST =====")

all_attacks = []

if not ip_attacks.empty:
    all_attacks.extend(ip_attacks.to_dict("records"))

if not distributed_attacks.empty:
    all_attacks.extend(distributed_attacks.to_dict("records"))

if not all_attacks:
    print("No incidents available for intelligence analysis.")

else:
    for attack in all_attacks:

        report = generate_incident_summary(attack)

        print("\n" + "=" * 60)
        print("INCIDENT INTELLIGENCE REPORT")
        print("=" * 60)

        print(f"Attack Type: {report['attack_type']}")
        print(f"Severity: {report['severity']}")
        print(f"Failed Attempts: {report['failed_attempts']}")
        print(f"Successful Logins: {report['successful_logins']}")
        print(f"Risk Score: {report['risk_score']}")
        print(f"Duration: {report['duration_minutes']} minutes")

        print("\nExplanation:")
        print(report["explanation"])

        print("\nRecommended Actions:")

        for recommendation in report["recommendations"]:
            print(f"- {recommendation}")

print("\nIncident intelligence test completed!")