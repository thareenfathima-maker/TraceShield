import pandas as pd

# Step 1: Specify the dataset location
file_path = "data/sample_security_logs.csv"

# Step 2: Read the security logs
logs = pd.read_csv(file_path)

# Step 3: Display the loaded data
print("\n===== TRACESHIELD SECURITY LOGS =====")
print(logs)

# Step 4: Select failed login attempts
failed_logins = logs[logs["status"] == "Failed"]

# Step 5: Count failed attempts for each user
failed_counts = failed_logins.groupby("username").size()

# Step 6: Set the alert threshold
threshold = 3

# Step 7: Identify users who meet the threshold
suspicious_users = failed_counts[failed_counts >= threshold]

print("\n===== SUSPICIOUS LOGIN ACTIVITY =====")

if suspicious_users.empty:
    print("No users met the suspicious-login threshold.")
else:
    for username, count in suspicious_users.items():
        print(
            f"ALERT: User '{username}' had "
            f"{count} failed login attempts."
        )

print("\nAnalysis completed!")
# Step 8: Detect suspicious IP addresses

failed_ip_counts = failed_logins.groupby("ip_address").size()

suspicious_ips = failed_ip_counts[failed_ip_counts >= threshold]

print("\n===== SUSPICIOUS IP ACTIVITY =====")

if suspicious_ips.empty:
    print("No suspicious IP addresses detected.")
else:
    for ip, count in suspicious_ips.items():
        print(f"ALERT: IP '{ip}' had {count} failed login attempts.")
        # Step 9: Detect unusual login hours

logs["timestamp"] = pd.to_datetime(logs["timestamp"])

logs["hour"] = logs["timestamp"].dt.hour

# Define unusual login hours (10 PM to 6 AM)
unusual_logins = logs[
    (logs["hour"] >= 22) | (logs["hour"] < 6)
]

print("\n===== UNUSUAL LOGIN TIME ACTIVITY =====")

if unusual_logins.empty:
    print("No unusual login times detected.")
else:
    for _, row in unusual_logins.iterrows():
        print(
            f"ALERT: User '{row['username']}' "
            f"logged in at {row['timestamp']} "
            f"from IP {row['ip_address']}."
        )