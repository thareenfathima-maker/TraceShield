
from contextlib import redirect_stdout
from dataclasses import replace
from io import BytesIO, StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import sys
import unittest

import pandas as pd

from src.anomaly_detector import (
    DEFAULT_CONFIG,
    INPUT_COLUMNS,
    analyze_file,
    analyze_logs,
    calculate_threat_score,
    export_report,
    extract_features,
)


BASE = pd.Timestamp("2026-01-05 12:00:00")
IP1 = "192.0.2.10"
IP2 = "198.51.100.20"
IP3 = "203.0.113.30"


def event(seconds, username="alex", source=IP1, status="failed", base=BASE):
    return {
        "timestamp": base + pd.Timedelta(seconds=seconds),
        "username": username,
        "ip_address": source,
        "status": status,
    }


def analyze(rows, config=DEFAULT_CONFIG):
    return analyze_logs(pd.DataFrame(rows), config)


def ordinary_activity():
    rows = []
    names = ("alex", "bea", "chen", "divya", "emil")
    for day in range(8):
        for index, name in enumerate(names):
            start = day * 86_400 + index * 2_700
            source = f"192.0.2.{40 + index}"
            if (day + index) % 4 == 0:
                rows.extend([
                    event(start, name, source),
                    event(start + 30, name, source),
                ])
            rows.extend([
                event(start + 90, name, source, "success"),
                event(start + 180, name, source, "success"),
            ])
    return rows


def combined_activity(include_other_ips=True):
    pairs = [("alex", IP1), ("bea", IP1), ("chen", IP1)]
    if include_other_ips:
        pairs.extend([("alex", IP2), ("alex", IP3)])
    pairs.extend([("alex", IP1)] * 7)
    return [
        event(index * 30, name, source)
        for index, (name, source) in enumerate(pairs)
    ]


def demo_data():
    synthetic_day = BASE + pd.Timedelta(days=10)
    combined = [
        {**row, "timestamp": row["timestamp"] + pd.Timedelta(days=10)}
        for row in combined_activity()
    ]
    sequence = [
        event(3_600 + offset, "riley", IP2, base=synthetic_day)
        for offset in range(0, 180, 30)
    ]
    sequence.append(event(3_780, "riley", IP2, "success", base=synthetic_day))
    return pd.DataFrame(ordinary_activity() + combined + sequence)


class DetectionTests(unittest.TestCase):
    def test_a_one_to_five_failures_stay_normal(self):
        rows = []
        for failures in range(1, 6):
            name = f"user-{failures}"
            source = f"192.0.2.{100 + failures}"
            start = failures * 1_200
            rows.extend(event(start + i * 30, name, source) for i in range(failures))
            rows.append(event(start + 180, name, source, "success"))

        result = analyze(rows)
        self.assertFalse(result["investigate"].any())
        self.assertFalse(result["ip_review"].any())
        self.assertTrue(result["alert_status"].eq("Normal").all())
        self.assertTrue(result["threat_status"].eq("Low").all())

    def test_b_ten_failures_at_inclusive_window_boundary(self):
        rows = [event(seconds) for seconds in (*range(0, 540, 60), 600)]
        result = analyze(list(reversed(rows)))
        self.assertTrue(result.iloc[:5]["alert_status"].eq("Normal").all())
        self.assertTrue(result.iloc[5:9]["alert_status"].eq("Monitoring").all())
        self.assertFalse(result.iloc[:9]["investigate"].any())
        last = result.iloc[-1]
        self.assertEqual(last["ip_failed_count"], 10)
        self.assertEqual(last["risk_score"], 35)
        self.assertEqual(last["threat_status"], "Moderate")
        self.assertTrue(last["investigate"])
        self.assertTrue(last["ip_review"])

    def test_c_one_ip_across_multiple_accounts(self):
        names = ("alex", "bea", "chen") * 2
        spread = analyze([event(i * 30, name) for i, name in enumerate(names)]).iloc[-1]
        control = analyze([event(i * 30) for i in range(6)]).iloc[-1]
        self.assertEqual(spread["ip_account_count"], 3)
        self.assertGreater(spread["risk_score"], control["risk_score"])
        self.assertTrue(spread["investigate"])
        self.assertTrue(spread["ip_review"])

    def test_d_one_account_across_multiple_ips(self):
        sources = (IP1, IP2, IP3) * 2
        spread = analyze(
            [event(i * 30, source=source) for i, source in enumerate(sources)]
        ).iloc[-1]
        control = analyze([event(i * 30) for i in range(6)]).iloc[-1]
        self.assertEqual(spread["user_ip_count"], 3)
        self.assertGreater(spread["risk_score"], control["risk_score"])
        self.assertTrue(spread["investigate"])
        self.assertFalse(spread["ip_review"])

    def test_e_success_after_failures_and_reset(self):
        short = [event(i * 30) for i in range(6)]
        short += [event(180, status="success"), event(181, status="success")]
        result = analyze(short)
        first_success, next_success = result.iloc[-2], result.iloc[-1]
        self.assertTrue(first_success["investigate"])
        self.assertEqual(first_success["sequence_failed_count"], 6)
        self.assertEqual(first_success["risk_score"], 40)
        self.assertFalse(next_success["investigate"])
        self.assertEqual(next_success["sequence_failed_count"], 0)

        longer = [event(i * 60) for i in range(6)]
        longer.append(event(540, status="success"))
        self.assertEqual(analyze(longer).iloc[-1]["risk_score"], 35)

    def test_f_quiet_hour_success_is_low_even_with_ml_support(self):
        night = BASE.normalize() + pd.Timedelta(hours=3)
        rows = [event(i * 60, status="success", base=night) for i in range(8)]
        result = analyze(rows)
        self.assertTrue(result["unusual_hour"].eq(1).all())
        self.assertTrue(result["risk_score"].eq(3).all())
        self.assertFalse(result["investigate"].any())

        # Inject the label to test scoring independently of model calibration.
        model_outliers = extract_features(pd.DataFrame(rows)).assign(anomaly=-1)
        scored = calculate_threat_score(model_outliers)
        self.assertTrue(scored["risk_score"].eq(8).all())
        self.assertTrue(scored["threat_status"].eq("Low").all())
        self.assertFalse(scored["investigate"].any())

    def test_g_combined_indicators_raise_risk(self):
        combined = analyze(combined_activity()).iloc[-1]
        isolated = analyze([event(i * 30) for i in range(10)]).iloc[-1]
        self.assertEqual(combined["risk_score"], 90)
        self.assertEqual(combined["rule_severity"], "Critical")
        self.assertGreater(combined["risk_score"], isolated["risk_score"])
        self.assertIn("Multiple investigation rules", combined["risk_reasons"])

    def test_h_ordinary_activity_and_ml_reproducibility(self):
        rows = ordinary_activity()
        first = analyze(rows)
        second = analyze(rows)
        self.assertFalse(first["investigate"].any())
        self.assertTrue(first["threat_status"].eq("Low").all())
        self.assertTrue(first["ml_status"].isin(["Anomaly", "Inlier"]).all())
        pd.testing.assert_series_equal(first["anomaly"], second["anomaly"])
        pd.testing.assert_series_equal(
            first["ml_decision_score"], second["ml_decision_score"]
        )

    def test_i_small_data_has_no_ml_prediction(self):
        result = analyze([event(0), event(60, status="success")])
        self.assertTrue(result["ml_status"].eq("Not evaluated").all())
        self.assertTrue(result["anomaly"].isna().all())
        self.assertTrue(result["ml_decision_score"].isna().all())
        self.assertIn("30 usable events", result.attrs["ml_note"])

    def test_spaced_failures_and_shorter_configured_window(self):
        rows = [event(seconds) for seconds in (*range(0, 540, 60), 601)]
        result = analyze(rows)
        self.assertFalse(result["investigate"].any())
        self.assertEqual(result.iloc[-1]["ip_failed_count"], 9)

        config = replace(DEFAULT_CONFIG, window_minutes=4, rapid_minutes=2)
        shorter = analyze([event(i * 60) for i in range(10)], config)
        self.assertFalse(shorter["investigate"].any())
        self.assertEqual(shorter.iloc[-1]["ip_failed_count"], 5)

    def test_tied_failures_do_not_create_a_success_sequence(self):
        rows = [event(0) for _ in range(6)]
        rows.extend([event(0, status="success"), event(30, status="success")])
        result = analyze(rows)
        successes = result.loc[result["status"].eq("success")]
        self.assertTrue(successes["sequence_failed_count"].eq(0).all())
        self.assertFalse(successes["investigate"].any())


    def test_success_after_ten_failures_is_not_double_counted_as_burst(self):
        rows = [event(i * 20) for i in range(10)]
        rows.append(event(220, status="success"))
        result = analyze(rows)
        success = result.loc[result["status"].eq("success")].iloc[0]
        self.assertEqual(success["rule_score"], 40)
        self.assertEqual(success["risk_score"], 40)
        self.assertEqual(success["rule_severity"], "Moderate")

    def test_inlier_keeps_high_rule_severity_and_ml_cannot_create_critical(self):
        config = replace(DEFAULT_CONFIG, critical_score=68)
        features = extract_features(pd.DataFrame(combined_activity(False)), config)

        inlier = calculate_threat_score(
            features.assign(anomaly=1, ml_status="Inlier"), config
        ).iloc[-1]
        self.assertEqual(inlier["rule_severity"], "High")
        self.assertEqual(inlier["ml_status"], "Inlier")
        self.assertTrue(inlier["investigate"])

        outlier = calculate_threat_score(
            features.assign(anomaly=-1, ml_status="Anomaly"), config
        ).iloc[-1]
        self.assertEqual(outlier["rule_score"], 65)
        self.assertEqual(outlier["risk_score"], 67)
        self.assertEqual(outlier["threat_status"], "High")

    def test_large_uniform_file_has_no_ml_prediction(self):
        rows = [event(i * 660, status="success") for i in range(35)]
        result = analyze(rows)
        self.assertTrue(result["ml_status"].eq("Not evaluated").all())
        self.assertIn("distinct feature patterns", result.attrs["ml_note"])

    def test_csv_cleanup_export_and_input_preservation(self):
        payload = BytesIO(
            b"timestamp,username,ip_address,status,note\n"
            b"2026-01-05 12:00:00,0007,192.0.2.10, SUCCESS ,good\n"
            b"2026-01-05T07:02:00-05:00,0007,192.0.2.10,failed,offset\n"
            b"bad-date,0007,192.0.2.10,failed,bad timestamp\n"
            b"2026-01-05 12:04:00,,192.0.2.10,failed,missing name\n"
            b"2026-01-05 12:05:00,0007,unknown,failed,bad IP\n"
            b"2026-01-05 12:06:00,0007,192.0.2.10,other,bad status\n"
        )
        original_bytes = payload.getvalue()
        result = analyze_file(payload)
        self.assertEqual(payload.getvalue(), original_bytes)
        self.assertEqual(result.attrs["discarded_rows"], 4)
        self.assertEqual(result["username"].tolist(), ["0007", "0007"])
        self.assertEqual(result["status"].tolist(), ["success", "failed"])
        self.assertEqual(result["note"].tolist(), ["good", "offset"])
        self.assertEqual(result.iloc[1]["timestamp"], BASE + pd.Timedelta(minutes=2))

        raw = pd.DataFrame([event(60), event(0)])
        snapshot = raw.copy(deep=True)
        analyze_logs(raw)
        pd.testing.assert_frame_equal(raw, snapshot)

        with TemporaryDirectory() as folder:
            path = Path(folder) / "reports" / "report.csv"
            with redirect_stdout(StringIO()):
                export_report(result, path)
            saved = pd.read_csv(path, dtype={"username": "string"})
            self.assertEqual(saved["username"].tolist(), ["0007", "0007"])
            self.assertTrue(
                {"risk_score", "rule_severity", "threat_status", "ml_status", "note"}
                <= set(saved.columns)
            )

    def test_missing_columns_and_no_usable_records(self):
        with self.assertRaisesRegex(ValueError, "Missing required columns"):
            analyze_file(BytesIO(b"timestamp,username\n2026-01-05,alex\n"))

        unusable = pd.DataFrame(
            [["bad-date", "alex", IP1, "failed"]], columns=INPUT_COLUMNS
        )
        with self.assertRaisesRegex(ValueError, "No usable login records"):
            analyze_logs(unusable)


if __name__ == "__main__":
    if sys.argv[1:] == ["--demo-csv"]:
        with Path("traceshield-demo.csv").open("x", encoding="utf-8", newline="") as file:
            demo_data().to_csv(file, index=False)
        print("Created traceshield-demo.csv")
    else:
        unittest.main()
