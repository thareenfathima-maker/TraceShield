import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.anomaly_detector import analyze_file, PROJECT_ROOT
from src.attack_timeline import reconstruct_attack_timeline

SIMULATION_PATH = PROJECT_ROOT / "data" / "attack_simulation.csv"

logs = analyze_file(SIMULATION_PATH)
timelines = reconstruct_attack_timeline(logs)

print("\n===== TRACESHIELD ATTACK TIMELINE TEST =====")

if timelines.empty:
    print("No suspicious attack timelines detected.")

else:
    print(
        timelines[
            [
                "ip_address",
                "attack_type",
                "targeted_accounts",
                "failed_attempts",
                "successful_logins",
                "max_risk_score",
                "duration_minutes",
            ]
        ].to_string(index=False)
    )

    print("\n===== RECONSTRUCTED EVENT DETAILS =====")

    for _, attack in timelines.iterrows():

        print(f"\nAttack Type: {attack['attack_type']}")
        print(f"Source IP: {attack['ip_address']}")
        print(f"Targeted Accounts: {attack['targeted_accounts']}")

        for event in attack["timeline"]:
            print(
                f"  {event['timestamp']} | "
                f"{event['username']} | "
                f"{event['status']} | "
                f"Risk: {event['risk_score']}"
            )

print("\nAttack timeline test completed!")