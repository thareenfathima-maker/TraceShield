
from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from ipaddress import ip_address
from itertools import groupby
from pathlib import Path
import sys

import pandas as pd
from sklearn.ensemble import IsolationForest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_PATH = PROJECT_ROOT / "data" / "sample_security_logs.csv"
REPORT_PATH = PROJECT_ROOT / "reports" / "anomaly_results.csv"

INPUT_COLUMNS = ("timestamp", "username", "ip_address", "status")

ML_FEATURES = (
    "failed",
    "user_failed_count",
    "ip_failed_count",
    "ip_account_count",
    "user_ip_count",
    "sequence_failed_count",
)

WINDOW_FEATURES = (
    "user_failed_count",
    "ip_failed_count",
    "ip_activity",
    "ip_account_count",
    "user_ip_count",
    "sequence_failed_count",
    "rapid_failure_sequence",
)

TICKS_PER_MINUTE = {
    "datetime64[s]": 60,
    "datetime64[ms]": 60_000,
    "datetime64[us]": 60_000_000,
    "datetime64[ns]": 60_000_000_000,
}


@dataclass(frozen=True)
class DetectionConfig:
    window_minutes: int = 10
    rapid_minutes: int = 5
    monitor_failures: int = 6
    burst_failures: int = 10
    spread_failures: int = 6
    accounts_per_ip: int = 3
    ips_per_account: int = 3
    sequence_failures: int = 6
    quiet_start_hour: int = 22
    quiet_end_hour: int = 6
    moderate_score: int = 25
    high_score: int = 50
    critical_score: int = 75
    ml_min_rows: int = 30
    ml_min_patterns: int = 3
    random_state: int = 42

    def __post_init__(self) -> None:
        if not 1 <= self.rapid_minutes <= self.window_minutes:
            raise ValueError("Require 1 <= rapid_minutes <= window_minutes.")
        if not 2 <= self.monitor_failures < self.burst_failures:
            raise ValueError("Require 2 <= monitor_failures < burst_failures.")
        if min(
            self.spread_failures,
            self.accounts_per_ip,
            self.ips_per_account,
            self.sequence_failures,
        ) < 2:
            raise ValueError("Spread and sequence thresholds must be at least 2.")
        if not (
            0 <= self.quiet_start_hour < 24
            and 0 <= self.quiet_end_hour < 24
            and self.quiet_start_hour != self.quiet_end_hour
        ):
            raise ValueError("Quiet hours must be distinct UTC hours from 0 to 23.")
        if not 1 <= self.moderate_score < self.high_score < self.critical_score <= 100:
            raise ValueError("Severity cutoffs must increase from 1 through 100.")
        if min(self.ml_min_rows, self.ml_min_patterns) < 2:
            raise ValueError("ML minimums must be at least 2.")


DEFAULT_CONFIG = DetectionConfig()


def _canonical_ip(value: str) -> str | None:
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _clean_logs(logs: pd.DataFrame) -> pd.DataFrame:
    missing = [name for name in INPUT_COLUMNS if name not in logs.columns]
    if missing:
        raise ValueError(f"Missing required columns: {', '.join(missing)}.")
    if not logs.columns.is_unique:
        raise ValueError("Column names must be unique.")

    clean = logs.copy()
    timestamps = clean["timestamp"]
    if not pd.api.types.is_datetime64_any_dtype(timestamps.dtype):
        timestamps = timestamps.astype("string").str.strip()

    clean["timestamp"] = pd.to_datetime(
        timestamps, format="mixed", errors="coerce", utc=True
    ).dt.tz_convert(None)

    for name in ("username", "ip_address", "status"):
        clean[name] = clean[name].astype("string").str.strip().replace("", pd.NA)

    clean["status"] = clean["status"].str.lower()
    addresses = clean["ip_address"]
    canonical = {value: _canonical_ip(value) for value in addresses.dropna().unique()}
    clean["ip_address"] = addresses.map(canonical).astype("string")

    usable = clean[list(INPUT_COLUMNS)].notna().all(axis=1)
    usable &= clean["status"].isin(("failed", "success"))
    discarded = int((~usable).sum())
    clean = clean.loc[usable].sort_values("timestamp", kind="stable").reset_index(drop=True)
    if clean.empty:
        raise ValueError(
            "No usable login records. Check timestamps, usernames, IP addresses, "
            "and statuses (failed or success)."
        )

    clean.attrs["discarded_rows"] = logs.attrs.get("discarded_rows", 0) + discarded
    return clean


def load_logs(file_path) -> pd.DataFrame:
    """Load a CSV path or a readable file-like object and validate its rows."""
    logs = pd.read_csv(
        file_path,
        dtype={name: "string" for name in INPUT_COLUMNS},
        keep_default_na=False,
    )
    return _clean_logs(logs)


@dataclass
class _Window:
    events: deque[tuple[int, str | None]] = field(default_factory=deque)
    failed_peers: Counter[str] = field(default_factory=Counter)
    failures: int = 0

    def expire(self, cutoff: int) -> None:
        # Keep events exactly at the left boundary of the window.
        while self.events and self.events[0][0] < cutoff:
            _, peer = self.events.popleft()
            if peer is not None:
                self.failures -= 1
                self.failed_peers[peer] -= 1
                if self.failed_peers[peer] == 0:
                    del self.failed_peers[peer]

    def add(self, tick: int, failed_peer: str | None) -> None:
        self.events.append((tick, failed_peer))
        if failed_peer is not None:
            self.failures += 1
            self.failed_peers[failed_peer] += 1


def _trim_sequence(history: deque[int], cutoff: int) -> None:
    while history and history[0] < cutoff:
        history.popleft()


def _extract_clean_features(logs: pd.DataFrame, config: DetectionConfig) -> pd.DataFrame:
    out = logs.copy()
    out["hour"] = out["timestamp"].dt.hour
    out["failed"] = out["status"].eq("failed").astype(int)
    quiet_length = (config.quiet_end_hour - config.quiet_start_hour) % 24
    out["unusual_hour"] = (
        (out["hour"] - config.quiet_start_hour) % 24 < quiet_length
    ).astype(int)

    # Normalize to nanosecond integer ticks, independent of Pandas/NumPy
    # datetime storage resolution (s, ms, us, or ns).
    times = out["timestamp"].astype("datetime64[ns]").to_numpy(dtype="int64")
    ticks_per_minute = 60_000_000_000
    window_ticks = config.window_minutes * ticks_per_minute
    rapid_ticks = config.rapid_minutes * ticks_per_minute

    counts = {name: [0] * len(out) for name in WINDOW_FEATURES}
    source_windows: dict[str, _Window] = defaultdict(_Window)
    account_windows: dict[str, _Window] = defaultdict(_Window)
    sequences: dict[str, deque[int]] = defaultdict(deque)

    rows = enumerate(
        zip(times.astype("int64"), out["username"], out["ip_address"], out["failed"])
    )
    for raw_tick, group in groupby(rows, key=lambda entry: entry[1][0]):
        tick = int(raw_tick)
        cutoff = tick - window_ticks
        batch = list(group)
        successful_accounts = set()

        for index, (_, username, source, failed) in batch:
            source_window = source_windows[source]
            account_window = account_windows[username]
            source_window.expire(cutoff)
            account_window.expire(cutoff)

            source_window.add(tick, username if failed else None)
            if failed:
                account_window.add(tick, source)
            else:
                successful_accounts.add(username)
                history = sequences.pop(username, None)
                if history is not None:
                    _trim_sequence(history, cutoff)
                    counts["sequence_failed_count"][index] = len(history)
                    if len(history) >= config.sequence_failures:
                        oldest_required = history[-config.sequence_failures]
                        counts["rapid_failure_sequence"][index] = int(
                            tick - oldest_required <= rapid_ticks
                        )

            counts["user_failed_count"][index] = account_window.failures
            counts["ip_failed_count"][index] = source_window.failures
            counts["ip_activity"][index] = len(source_window.events)
            counts["ip_account_count"][index] = len(source_window.failed_peers)
            counts["user_ip_count"][index] = len(account_window.failed_peers)

        # Keep failure volume for ties, but require strict timestamp order
        # for a failures-then-success sequence.
        for _, (_, username, _, failed) in batch:
            if failed and username not in successful_accounts:
                history = sequences[username]
                _trim_sequence(history, cutoff)
                history.append(tick)

    for name, values in counts.items():
        out[name] = values
    return out


def extract_features(
    logs: pd.DataFrame, config: DetectionConfig = DEFAULT_CONFIG
) -> pd.DataFrame:
    """Validate a DataFrame and return rolling features on a copy."""
    return _extract_clean_features(_clean_logs(logs), config)


def detect_ml_anomalies(
    logs: pd.DataFrame, config: DetectionConfig = DEFAULT_CONFIG
) -> pd.DataFrame:
    """Return in-file Isolation Forest results when there is enough variation."""
    out = logs.copy()
    features = out.loc[:, list(ML_FEATURES)]
    skip_reason = ""

    if len(features) < config.ml_min_rows:
        skip_reason = f"ML requires at least {config.ml_min_rows} usable events."
    elif len(features.drop_duplicates()) < config.ml_min_patterns:
        skip_reason = (
            f"ML requires at least {config.ml_min_patterns} distinct feature patterns."
        )

    out.attrs["ml_note"] = skip_reason
    if skip_reason:
        out["anomaly"] = pd.Series(pd.NA, index=out.index, dtype="Int8")
        out["ml_decision_score"] = pd.Series(pd.NA, index=out.index, dtype="Float64")
        out["ml_status"] = "Not evaluated"
        out["ml_detail"] = skip_reason
        return out

    model = IsolationForest(
        n_estimators=100,
        contamination="auto",
        random_state=config.random_state,
        n_jobs=1,
    )
    model.fit(features)
    out["ml_decision_score"] = model.decision_function(features)
    is_anomaly = out["ml_decision_score"].lt(0)

    labels = pd.Series(1, index=out.index, dtype="Int8")
    out["anomaly"] = labels.mask(is_anomaly, -1)
    out["ml_status"] = out["anomaly"].map({-1: "Anomaly", 1: "Inlier"})
    out["ml_detail"] = out["anomaly"].map(
        {
            -1: "The model identified an unusual feature pattern in this file.",
            1: "The feature pattern is within the model's inlier range for this file.",
        }
    )
    return out


def _severity(scores: pd.Series, config: DetectionConfig) -> pd.Series:
    labels = pd.Series("Low", index=scores.index, dtype="string")
    labels.loc[scores.ge(config.moderate_score)] = "Moderate"
    labels.loc[scores.ge(config.high_score)] = "High"
    labels.loc[scores.ge(config.critical_score)] = "Critical"
    return labels


def calculate_threat_score(
    logs: pd.DataFrame, config: DetectionConfig = DEFAULT_CONFIG
) -> pd.DataFrame:
    """Score investigation evidence and keep the model label independent."""
    out = logs.copy()
    failed = out["failed"].eq(1)
    peak_failures = out[["user_failed_count", "ip_failed_count"]].max(axis=1)

    ip_burst = failed & out["ip_failed_count"].ge(config.burst_failures)
    sequence = ~failed & out["sequence_failed_count"].ge(config.sequence_failures)
    # Volume burst is counted only on failed events. A success-after-failures
    # sequence is a separate indicator, not a duplicate burst signal.
    burst = failed & peak_failures.ge(config.burst_failures)

    account_spread = (
        failed
        & out["ip_failed_count"].ge(config.spread_failures)
        & out["ip_account_count"].ge(config.accounts_per_ip)
    )
    ip_spread = (
        failed
        & out["user_failed_count"].ge(config.spread_failures)
        & out["user_ip_count"].ge(config.ips_per_account)
    )
    rapid = sequence & out["rapid_failure_sequence"].eq(1)

    strong_count = sum(
        indicator.astype(int) for indicator in (burst, account_spread, ip_spread, sequence)
    )
    investigate = strong_count.ge(1)
    monitoring = failed & ~investigate & peak_failures.ge(config.monitor_failures)
    ml_anomaly = out["anomaly"].eq(-1).fillna(False)

    rule_evidence = (
        (monitoring, 10, "Failure volume at monitoring threshold"),
        (burst, 35, "Rolling failure burst"),
        (account_spread, 25, "One IP associated with failures across accounts"),
        (ip_spread, 25, "One account associated with failures across IPs"),
        (sequence, 35, "Success after repeated failures for this account"),
        (rapid, 5, "Failures concentrated before the success"),
        (strong_count.ge(2), 5, "Multiple investigation rules"),
        (out["unusual_hour"].eq(1), 3, "Event during quiet UTC hours"),
    )
    raw_rule_score = sum(mask.astype(int) * points for mask, points, _ in rule_evidence)
    rule_score = raw_rule_score.clip(lower=0, upper=100)

    # Keep monitoring and weak signals below the investigation tier.
    rule_score = rule_score.where(
        investigate, rule_score.clip(upper=config.moderate_score - 1)
    )
    rule_score = rule_score.where(
        ~investigate, rule_score.clip(lower=config.moderate_score)
    )
    rule_score = rule_score.where(
        strong_count.ge(2), rule_score.clip(upper=config.critical_score - 1)
    )

    raw_risk_score = rule_score + ml_anomaly.astype(int) * 5
    ceiling = pd.Series(100, index=out.index)
    ceiling = ceiling.mask(rule_score.lt(config.critical_score), config.critical_score - 1)
    ceiling = ceiling.mask(~investigate, config.moderate_score - 1)
    risk_score = raw_risk_score.clip(upper=ceiling).astype(int)

    reason_columns = [
        [f"{label} (+{points})" if active else "" for active in mask]
        for mask, points, label in (*rule_evidence, (ml_anomaly, 5, "ML anomaly"))
    ]
    adjusted = raw_rule_score.ne(rule_score) | raw_risk_score.ne(risk_score)
    reason_columns.append(
        ["Score adjusted by a severity limit" if active else "" for active in adjusted]
    )

    out["rule_score"] = rule_score.astype(int)
    out["rule_severity"] = _severity(out["rule_score"], config)
    out["risk_score"] = risk_score
    out["threat_status"] = _severity(risk_score, config)
    out["investigate"] = investigate
    out["ip_review"] = ip_burst | account_spread
    out["alert_status"] = "Normal"
    out.loc[monitoring, "alert_status"] = "Monitoring"
    out.loc[investigate, "alert_status"] = "Investigate"
    out["risk_reasons"] = [
        " | ".join(filter(None, reasons)) or "No scored indicators"
        for reasons in zip(*reason_columns)
    ]
    return out


def _analyze_clean_logs(logs: pd.DataFrame, config: DetectionConfig) -> pd.DataFrame:
    features = _extract_clean_features(logs, config)
    predictions = detect_ml_anomalies(features, config)
    return calculate_threat_score(predictions, config)


def analyze_logs(
    logs: pd.DataFrame, config: DetectionConfig = DEFAULT_CONFIG
) -> pd.DataFrame:
    """Run the complete pipeline on a DataFrame without modifying it."""
    return _analyze_clean_logs(_clean_logs(logs), config)


def analyze_file(file_path, config: DetectionConfig = DEFAULT_CONFIG) -> pd.DataFrame:
    """Run the complete pipeline on a CSV path or file-like object."""
    return _analyze_clean_logs(load_logs(file_path), config)


def display_report(logs: pd.DataFrame) -> None:
    print("\nTRACESHIELD SECURITY REPORT")
    print(f"Analyzed events: {len(logs):,}")
    print(f"Excluded rows: {logs.attrs.get('discarded_rows', 0):,}")
    print(f"Failed logins: {int(logs['failed'].sum()):,}")
    print(f"ML anomalies: {int(logs['anomaly'].eq(-1).sum()):,}")
    print(f"Events to investigate: {int(logs['investigate'].sum()):,}")

    ml_note = logs.attrs.get("ml_note")
    if ml_note:
        print(ml_note)

    print("\nSeverity distribution")
    print(logs["threat_status"].value_counts().to_string())

    columns = [
        *INPUT_COLUMNS, "risk_score", "rule_severity", "threat_status",
        "ml_status", "alert_status", "risk_reasons",
    ]
    print("\nEvent analysis")
    print(logs[columns].to_string(index=False))

    for title, mask, key in (
        ("Accounts with investigation events", logs["investigate"], "username"),
        ("Source IPs with rolling evidence", logs["ip_review"], "ip_address"),
    ):
        counts = logs.loc[mask, key].value_counts()
        print(f"\n{title}")
        print(counts.to_string() if not counts.empty else "None")


def export_report(logs: pd.DataFrame, file_path=REPORT_PATH) -> None:
    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    logs.to_csv(path, index=False, encoding="utf-8")
    print(f"\nSecurity report exported to {path}")


def main() -> int:
    try:
        logs = analyze_file(DATA_PATH)
        display_report(logs)
        export_report(logs)
    except (OSError, ValueError) as error:
        print(f"TraceShield could not complete the analysis: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
