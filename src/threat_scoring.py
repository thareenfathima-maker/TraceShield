import pandas as pd


def enrich_threat_data(df):
    logs = df.copy()

    logs["status"] = logs["status"].astype(str).str.strip().str.title()
    logs["timestamp"] = pd.to_datetime(
        logs["timestamp"], errors="coerce"
    )

    logs = logs.sort_values("timestamp").reset_index(drop=True)

    logs["hour"] = logs["timestamp"].dt.hour
    logs["unusual_time"] = (
        (logs["hour"] >= 22) | (logs["hour"] < 6)
    )

    logs["failed_attempts"] = 0
    logs["failed_ip_attempts"] = 0

    # Analyze activity within a rolling 10-minute window
    for i, row in logs.iterrows():

        if pd.isna(row["timestamp"]):
            continue

        window_start = row["timestamp"] - pd.Timedelta(minutes=10)

        window = logs[
            (logs["timestamp"] >= window_start) &
            (logs["timestamp"] <= row["timestamp"]) &
            (logs["status"] == "Failed")
        ]

        user_failures = window[
            window["username"] == row["username"]
        ]

        ip_failures = window[
            window["ip_address"] == row["ip_address"]
        ]

        logs.at[i, "failed_attempts"] = len(user_failures)
        logs.at[i, "failed_ip_attempts"] = len(ip_failures)

    scores = []
    reasons = []
    levels = []

    for _, row in logs.iterrows():

        score = 0
        explanation = []

        if row["status"] == "Failed":
            score += 15
            explanation.append("Failed login attempt")

        if row["failed_attempts"] >= 3:
            score += 30
            explanation.append(
                "Repeated failures against user within 10 minutes"
            )

        if row["failed_ip_attempts"] >= 3:
            score += 30
            explanation.append(
                "Repeated failures from IP within 10 minutes"
            )

        if row["unusual_time"]:
            score += 10
            explanation.append("Unusual login time")

        score = min(score, 100)

        if score >= 75:
            level = "Critical"
        elif score >= 50:
            level = "High"
        elif score >= 25:
            level = "Medium"
        else:
            level = "Low"

        scores.append(score)
        reasons.append(
            ", ".join(explanation)
            if explanation
            else "No major risk indicators"
        )
        levels.append(level)

    logs["threat_score"] = scores
    logs["threat_reasons"] = reasons
    logs["threat_level"] = levels

    logs["suspicious"] = (
        (logs["failed_attempts"] >= 3) |
        (logs["failed_ip_attempts"] >= 3)
    )

    return logs