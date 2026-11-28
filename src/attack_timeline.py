import pandas as pd


def reconstruct_attack_timeline(logs):
    """
    Reconstruct suspicious login activity into attack timelines.
    Groups complete IP activity before filtering suspicious sequences.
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

    data["status"] = data["status"].astype(str).str.lower()

    data = data.sort_values("timestamp")

    timelines = []

    for ip, group in data.groupby("ip_address"):

        group = group.sort_values("timestamp")

        failed = int((group["status"] == "failed").sum())
        successful = int((group["status"] == "success").sum())

        usernames = group["username"].unique().tolist()

        max_risk = int(group["risk_score"].max())

        # Only retain IP groups that show meaningful suspicious activity
        suspicious_group = (
            failed >= 3
            or (failed >= 2 and successful >= 1)
            or group["investigate"].any()
            or max_risk >= 50
        )

        if not suspicious_group:
            continue

        start_time = group["timestamp"].min()
        end_time = group["timestamp"].max()

        duration = (end_time - start_time).total_seconds() / 60

        if successful >= 1 and failed >= 3:
            attack_type = "Brute Force with Successful Login"

        elif len(usernames) >= 3 and failed >= 3:
            attack_type = "Multi-Account Attack"

        elif failed >= 3:
            attack_type = "Brute Force Attempt"

        elif failed >= 2 and successful >= 1:
            attack_type = "Suspicious Login Followed by Success"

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
            "failed_attempts": failed,
            "successful_logins": successful,
            "max_risk_score": max_risk,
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

    if not timelines:
        return pd.DataFrame()

    return pd.DataFrame(timelines).sort_values(
        "max_risk_score",
        ascending=False
    ).reset_index(drop=True)
def reconstruct_account_attack_timeline(logs):
    """
    Detect suspicious login activity against a single account
    from multiple source IP addresses.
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

    data["status"] = data["status"].astype(str).str.lower()

    data = data.sort_values("timestamp")

    timelines = []

    for username, group in data.groupby("username"):

        group = group.sort_values("timestamp")

        failed = int((group["status"] == "failed").sum())
        successful = int((group["status"] == "success").sum())

        ips = group["ip_address"].unique().tolist()

        max_risk = int(group["risk_score"].max())

        if failed < 3 or len(ips) < 3:
            continue

        start_time = group["timestamp"].min()
        end_time = group["timestamp"].max()

        duration = (end_time - start_time).total_seconds() / 60

        attack_type = "Distributed Brute Force Attack"

        timelines.append({
            "username": username,
            "attack_type": attack_type,
            "start_time": start_time,
            "end_time": end_time,
            "duration_minutes": round(duration, 2),
            "source_ips": ", ".join(ips),
            "ip_count": len(ips),
            "failed_attempts": failed,
            "successful_logins": successful,
            "max_risk_score": max_risk,
            "event_count": len(group),
            "timeline": group[
                [
                    "timestamp",
                    "username",
                    "ip_address",
                    "status",
                    "risk_score",
                    "risk_reasons",
                ]
            ].to_dict("records"),
        })

    if not timelines:
        return pd.DataFrame()

    return pd.DataFrame(timelines).sort_values(
        "max_risk_score",
        ascending=False
    ).reset_index(drop=True)