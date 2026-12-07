import pandas as pd


MAX_INCIDENTS_PER_TYPE = 5
MIN_FAILED_ATTEMPTS = 3


def prepare_logs(logs):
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
    data["risk_score"] = pd.to_numeric(
        data["risk_score"], errors="coerce"
    ).fillna(0)

    data = data.dropna(
        subset=["timestamp", "username", "ip_address"]
    )

    return data.sort_values("timestamp")


def build_timeline(group, attack_type, **extra):
    failed = int(group["status"].eq("failed").sum())
    successful = int(group["status"].eq("success").sum())

    start_time = group["timestamp"].min()
    end_time = group["timestamp"].max()

    duration = (end_time - start_time).total_seconds() / 60

    incident = {
        "attack_type": attack_type,
        "start_time": start_time,
        "end_time": end_time,
        "duration_minutes": round(duration, 2),
        "failed_attempts": failed,
        "successful_logins": successful,
        "max_risk_score": int(group["risk_score"].max()),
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
    }

    incident.update(extra)

    return incident


def limit_incidents(incidents):
    if not incidents:
        return pd.DataFrame()

    result = pd.DataFrame(incidents)

    result = result.sort_values(
        ["max_risk_score", "failed_attempts"],
        ascending=False,
    )

    result = (
        result.groupby("attack_type", sort=False)
        .head(MAX_INCIDENTS_PER_TYPE)
        .reset_index(drop=True)
    )

    return result


def reconstruct_attack_timeline(logs):
    """
    Detect Multi-Account Attacks and Brute Force with Successful Login.
    Maximum five incidents per attack type.
    """

    data = prepare_logs(logs)
    incidents = []

    for ip, group in data.groupby("ip_address"):

        failed = int(group["status"].eq("failed").sum())
        successful = int(group["status"].eq("success").sum())

        usernames = group["username"].dropna().unique().tolist()

        if failed < MIN_FAILED_ATTEMPTS:
            continue

        # Multi-Account Attack
        if len(usernames) >= 3:

            incidents.append(
                build_timeline(
                    group,
                    "Multi-Account Attack",
                    ip_address=ip,
                    targeted_accounts=", ".join(usernames),
                    account_count=len(usernames),
                )
            )

        # Brute Force with Successful Login
        elif successful >= 1:

            incidents.append(
                build_timeline(
                    group,
                    "Brute Force with Successful Login",
                    ip_address=ip,
                    username=usernames[0] if usernames else "Unknown",
                )
            )

    return limit_incidents(incidents)


def reconstruct_account_attack_timeline(logs):
    """
    Detect Distributed Brute Force Attacks.
    Maximum five incidents.
    """

    data = prepare_logs(logs)
    incidents = []

    for username, group in data.groupby("username"):

        failed = int(group["status"].eq("failed").sum())

        ips = group["ip_address"].dropna().unique().tolist()

        if failed < MIN_FAILED_ATTEMPTS or len(ips) < 3:
            continue

        incidents.append(
            build_timeline(
                group,
                "Distributed Brute Force Attack",
                username=username,
                source_ips=", ".join(ips),
                ip_count=len(ips),
            )
        )

    return limit_incidents(incidents)