import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.anomaly_detector import analyze_file, PROJECT_ROOT
from src.attack_timeline import reconstruct_account_attack_timeline

SIMULATION_PATH = PROJECT_ROOT / "data" / "attack_simulation.csv"

logs = analyze_file(SIMULATION_PATH)

attacks = reconstruct_account_attack_timeline(logs)

print("\n===== TRACESHIELD DISTRIBUTED ATTACK TEST =====")

if attacks.empty:
    print("No distributed attacks detected.")

else:
    print(
        attacks[
            [
                "username",
                "attack_type",
                "source_ips",
                "ip_count",
                "failed_attempts",
                "successful_logins",
                "max_risk_score",
                "duration_minutes",
            ]
        ].to_string(index=False)
    )

    print("\n===== DISTRIBUTED ATTACK EVIDENCE =====")

    for _, attack in attacks.iterrows():

        print(f"\nTarget Account: {attack['username']}")
        print(f"Attack Type: {attack['attack_type']}")
        print(f"Source IPs: {attack['source_ips']}")

        for event in attack["timeline"]:
            print(
                f"  {event['timestamp']} | "
                f"{event['ip_address']} | "
                f"{event['status']} | "
                f"Risk: {event['risk_score']}"
            )

print("\nDistributed attack test completed!")