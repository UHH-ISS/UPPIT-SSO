#!/usr/bin/env python3

import argparse
import csv
import re
from collections import defaultdict
from pathlib import Path


OPERATIONS = ("Register", "Finalize", "Response", "Request", "Verify", "Init")
ROLE_OPERATIONS = {
    "RP": ("Verify", "Request"),
    "User": ("Finalize", "Init"),
    "IdP": ("Response",),
}
ROLE_COLUMNS = {role: f"{role}_ms_op" for role in ROLE_OPERATIONS}
PROTOCOL_ORDER = ("OPPID", "AIFZKP", "OIDC", "PPOIDC", "UPPRESSO")
PROTOCOL_LABELS = {
    "AIFZKP": "AIF-ZKP",
    "PPOIDC": "PP-OIDC",
}

BENCHMARK_RE = re.compile(
    rf"^Benchmark(?P<protocol>.+?)(?P<operation>{'|'.join(OPERATIONS)})-\d+\s+"
    r"\d+\s+\d+\s+ns/op\s+(?P<ms>[0-9.]+)\s+ms/op\b"
)


def protocol_label(protocol):
    return PROTOCOL_LABELS.get(protocol, protocol)


def parse_log(path):
    operations = defaultdict(dict)

    with path.open(encoding="utf-8") as source:
        for line in source:
            match = BENCHMARK_RE.search(line.strip())
            if not match:
                continue

            protocol = match.group("protocol")
            operation = match.group("operation")
            ms = float(match.group("ms"))
            operations[protocol][operation] = ms

    return dict(operations)


def ordered_protocols(operations):
    known = [protocol for protocol in PROTOCOL_ORDER if protocol in operations]
    unknown = sorted(protocol for protocol in operations if protocol not in PROTOCOL_ORDER)
    return known + unknown


def fmt(value):
    if value is None:
        return ""
    return f"{value:.3f}"


def role_sum(protocol_operations, role):
    values = [
        protocol_operations[operation]
        for operation in ROLE_OPERATIONS[role]
        if operation in protocol_operations
    ]
    if not values:
        return None
    return sum(values)


def build_role_rows(operations):
    rows = []

    for protocol in ordered_protocols(operations):
        protocol_operations = operations[protocol]
        role_times = {
            column: fmt(role_sum(protocol_operations, role))
            for role, column in ROLE_COLUMNS.items()
        }
        rows.append({
            "protocol": protocol_label(protocol),
            "raw_protocol": protocol,
            **role_times,
        })

    return rows


def read_role_csv(path):
    with path.open(encoding="utf-8", newline="") as source:
        for row in csv.DictReader(source):
            values = {role: row.get(column) for role, column in ROLE_COLUMNS.items()}
            yield row["protocol"], {
                role: float(value) if value else None for role, value in values.items()
            }


def build_operation_rows(operations):
    rows = []

    for protocol in ordered_protocols(operations):
        protocol_operations = operations[protocol]
        for operation in OPERATIONS:
            if operation not in protocol_operations:
                continue
            rows.append({
                "protocol": protocol_label(protocol),
                "raw_protocol": protocol,
                "operation": operation,
                "ms_op": fmt(protocol_operations[operation]),
            })

    return rows


def write_csv(path, fieldnames, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def convert(input_path, summary_csv_path):
    operations = parse_log(input_path)
    role_rows = build_role_rows(operations)

    write_csv(
        summary_csv_path,
        ("protocol", "raw_protocol", *ROLE_COLUMNS.values()),
        role_rows,
    )

    return len(role_rows)


def main():
    root_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Convert OPPID benchmark_results.log into party-level CSV and LaTeX tables."
    )
    parser.add_argument(
        "input",
        nargs="?",
        type=Path,
        default=root_dir / "OPPID-artifacts" / "benchmark_results_ccs26.log",
        help="Path to benchmark_results.log",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=root_dir / "oppid_benchmark_roles.csv",
        help="Output CSV with RP/User/IdP sums",
    )
    args = parser.parse_args()

    protocol_count = convert(
        args.input,
        args.output,
    )
    print(f"Wrote {protocol_count} protocols to {args.output}")


if __name__ == "__main__":
    main()
