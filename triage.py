"""
SIEM Alert Triage Automation
-----------------------------
Reads exported SIEM alerts (CSV), applies rule-based severity/category
tagging, flags likely false positives, and outputs a prioritized
summary for analyst review.

Usage:
    python triage.py alerts.csv --output prioritized_alerts.csv
"""

import argparse
import csv
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime


# ---------------------------------------------------------------------------
# Config: tune these rules to match your SIEM's alert taxonomy
# ---------------------------------------------------------------------------

SEVERITY_KEYWORDS = {
    "critical": ["ransomware", "data exfiltration", "privilege escalation", "lateral movement"],
    "high": ["malware detected", "brute force", "unauthorized access", "suspicious login"],
    "medium": ["policy violation", "unusual traffic", "port scan"],
    "low": ["informational", "login success", "config change"],
}

# Alert types that are frequently benign in typical environments —
# tune this list based on your own historical false-positive patterns.
LIKELY_FALSE_POSITIVE_PATTERNS = [
    "internal vulnerability scan",
    "scheduled maintenance",
    "known service account",
    "test alert",
]


@dataclass
class Alert:
    raw: dict
    description: str = ""
    severity: str = "unclassified"
    likely_false_positive: bool = False
    score: int = 0


SEVERITY_SCORE = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unclassified": 0}


def classify_severity(description: str) -> str:
    desc = description.lower()
    for level, keywords in SEVERITY_KEYWORDS.items():
        if any(kw in desc for kw in keywords):
            return level
    return "unclassified"


def check_false_positive(description: str) -> bool:
    desc = description.lower()
    return any(pattern in desc for pattern in LIKELY_FALSE_POSITIVE_PATTERNS)


def load_alerts(path: str, description_field: str = "description") -> list[Alert]:
    alerts = []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        if description_field not in (reader.fieldnames or []):
            raise ValueError(
                f"Column '{description_field}' not found. "
                f"Available columns: {reader.fieldnames}"
            )
        for row in reader:
            desc = row.get(description_field, "")
            alert = Alert(raw=row, description=desc)
            alert.severity = classify_severity(desc)
            alert.likely_false_positive = check_false_positive(desc)
            alert.score = SEVERITY_SCORE[alert.severity]
            alerts.append(alert)
    return alerts


def summarize(alerts: list[Alert]) -> None:
    total = len(alerts)
    fp_count = sum(1 for a in alerts if a.likely_false_positive)
    severity_counts = Counter(a.severity for a in alerts)

    print(f"\n=== Triage Summary ({datetime.now():%Y-%m-%d %H:%M}) ===")
    print(f"Total alerts processed: {total}")
    print(f"Flagged as likely false positive: {fp_count} ({fp_count/total:.0%})" if total else "No alerts found.")
    print("Severity breakdown:")
    for level in ["critical", "high", "medium", "low", "unclassified"]:
        print(f"  {level:12s}: {severity_counts.get(level, 0)}")
    print()


def write_output(alerts: list[Alert], output_path: str, original_fields: list[str]) -> None:
    fieldnames = original_fields + ["triage_severity", "triage_score", "likely_false_positive"]
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        # Highest priority (real, high-severity) alerts first
        for alert in sorted(alerts, key=lambda a: (a.likely_false_positive, -a.score)):
            row = dict(alert.raw)
            row["triage_severity"] = alert.severity
            row["triage_score"] = alert.score
            row["likely_false_positive"] = alert.likely_false_positive
            writer.writerow(row)


def main():
    parser = argparse.ArgumentParser(description="Triage SIEM alert exports.")
    parser.add_argument("input_csv", help="Path to exported alerts CSV")
    parser.add_argument("--output", default="prioritized_alerts.csv", help="Output CSV path")
    parser.add_argument(
        "--description-field",
        default="description",
        help="Name of the column containing the alert description/message",
    )
    args = parser.parse_args()

    alerts = load_alerts(args.input_csv, args.description_field)
    summarize(alerts)

    with open(args.input_csv, newline="", encoding="utf-8") as f:
        original_fields = csv.DictReader(f).fieldnames or []

    write_output(alerts, args.output, original_fields)
    print(f"Prioritized alerts written to: {args.output}")


if __name__ == "__main__":
    main()
