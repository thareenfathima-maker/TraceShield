import pandas as pd


def reconstruct_attack_timeline(logs):
    """
    Reconstruct suspicious login activity into chronological attack timelines.
    """

    required_columns = [
        "timestamp",
        "username",
        "ip_address",
        "status",
        "risk_score",
        "risk_reasons",
        "investigate",
    ]

    missing = [col for col in required_columns if col not in logs.columns]

    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    data = logs.copy()

    data["timestamp"] = pd.to_datetime(
        data["timestamp"], errors="coerce"
    )

    suspicious = data[
        (data["investigate"] == True) |
        (data["risk_score"] >= 50)
    ].copy()

    if suspicious.empty:
        return pd.DataFrame()

    suspicious = suspicious.sort_values("timestamp")

    timelines = []

    for ip, group in suspicious.groupby("ip_address"):

        group = group.sort_values("timestamp")

        usernames = group["username"].unique().tolist()

        failed = (
            group["status"].astype(str).str.lower() == "failed"
        ).sum()

        successful = (
            group["status"].astype(str).str.lower() == "success"
        ).sum()

        start_time = group["timestamp"].min()
        end_time = group["timestamp"].max()

        duration = (
            end_time - start_time
        ).total_seconds() / 60

        max_risk = group["risk_score"].max()

        if successful > 0 and failed >= 3:
            attack_type = "Brute Force with Successful Login"

        elif len(usernames) >= 3 and failed >= 3:
            attack_type = "Multi-Account Attack"

        elif failed >= 3:
            attack_type = "Brute Force Attempt"

        else:
            attack_type = "Suspicious Login Activity"

        timelines.append({
            "ip_address": ip,
            "attack_type": attack_type,
            "start_time": start_time,
            "end_time": end_time,
            "duration_minutes": round(duration, 2),
            "targeted_accounts": ", ".join(usernames),
            "account_count": len(usernames),
            "failed_attempts": int(failed),
            "successful_logins": int(successful),
            "max_risk_score": int(max_risk),
            "event_count": len(group),
            "timeline": group[
                [
                    "timestamp",
                    "username",
                    "status",
                    "risk_score",
                    "risk_reasons",
                ]
            ].to_dict("records"),
        })

    result = pd.DataFrame(timelines)

    return result.sort_values(
        "max_risk_score",
        ascending=False
    ).reset_index(drop=True)