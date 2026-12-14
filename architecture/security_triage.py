#!/usr/bin/env python3
"""Offline illustrative security finding triage; no network or cloud changes."""
import argparse
import json
import sys
import unittest

SEVERITIES = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
FIELDS = ("provider", "account", "resource", "control", "severity", "owner")

def triage(rows):
    if not isinstance(rows, list):
        raise ValueError("Expected a JSON array")
    findings = {}
    for row in rows:
        if not isinstance(row, dict) or any(
            not isinstance(row.get(k), str) or not row[k].strip() for k in FIELDS
        ):
            raise ValueError("Each finding needs six nonempty string fields")
        clean = {k: row[k].strip() for k in FIELDS}
        clean["severity"] = clean["severity"].upper()
        if clean["severity"] not in SEVERITIES:
            raise ValueError("Unknown severity")
        key = tuple(clean[k] for k in FIELDS[:4])
        if key not in findings:
            findings[key] = {**clean, "occurrences": 1, "owners": [clean["owner"]]}
        else:
            current = findings[key]
            current["occurrences"] += 1
            current["owners"] = sorted(set(current["owners"] + [clean["owner"]]))
            if SEVERITIES[clean["severity"]] < SEVERITIES[current["severity"]]:
                current["severity"] = clean["severity"]
    result = []
    for value in findings.values():
        value.pop("owner")
        value["decision"] = (
            "REVIEW_OWNERSHIP" if len(value["owners"]) > 1 else "MANUAL_REVIEW"
        )
        result.append(value)
    return sorted(result, key=lambda v: (SEVERITIES[v["severity"]], *(v[k] for k in FIELDS[:4])))

class Tests(unittest.TestCase):
    def sample(self):
        return dict(provider="AWS", account="sandbox", resource="demo-resource",
                    control="DEMO-01", severity="LOW", owner="platform")
    def test_deduplicate_and_escalate(self):
        a = self.sample()
        b = {**a, "severity": "HIGH"}
        result = triage([a, b])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["severity"], "HIGH")
        self.assertEqual(result[0]["occurrences"], 2)
    def test_ownership_conflict(self):
        a = self.sample()
        result = triage([a, {**a, "owner": "security"}])
        self.assertEqual(result[0]["decision"], "REVIEW_OWNERSHIP")
    def test_reject_invalid(self):
        for row in [{}, {**self.sample(), "severity": "UNKNOWN"}]:
            with self.assertRaises(ValueError):
                triage([row])
    def test_empty(self):
        self.assertEqual(triage([]), [])
    def test_deterministic_order(self):
        a = self.sample()
        b = {**a, "resource": "another-resource"}
        self.assertEqual(triage([a, b]), triage([b, a]))

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("input", nargs="?", help="Synthetic JSON findings file")
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=[sys.argv[0]])
    elif args.input:
        try:
            with open(args.input, encoding="utf-8") as f:
                print(json.dumps(triage(json.load(f)), indent=2))
        except (ValueError, OSError) as exc:
            parser.exit(2, f"Invalid input: {exc}\n")
    else:
        parser.error("Provide an input file or --self-test")
