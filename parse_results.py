#!/usr/bin/env python3

import csv
import json
import statistics
import sys
from pathlib import Path


PHASE_REPLACEMENTS = {
    "Login": "SSO",
    "Initialization": "Join",
    "Account Creation": "Register",
}

STATS = ("typical", "mean", "median", "median_abs_dev")
FIELDS = ("estimate", "lower_bound", "upper_bound")
TABLE_PHASES = ("Join", "Register", "SSO")
TABLE_PARTICIPANTS = ("RP", "User", "IdP")


def normalize_name(name):
    if ":" in name:
        participant, phase = name.split(":", 1)
        participant = participant.strip()
        phase = phase.strip()
    else:
        participant = ""
        phase = name.strip()

    normalized_phase = phase
    for old, new in PHASE_REPLACEMENTS.items():
        normalized_phase = normalized_phase.replace(old, new)

    if normalized_phase in ("RP Join", "User Join"):
        normalized_phase = "Join"

    return participant, phase, normalized_phase


def join_subject(raw_phase):
    if raw_phase.startswith("RP "):
        return "RP"
    if raw_phase.startswith("User "):
        return "U"
    return ""


def metric(row, stat, field):
    value = row.get(stat)
    if not isinstance(value, dict):
        return ""
    return value.get(field, "")


def measured_values_per_iteration(row):
    measured_values = row.get("measured_values") or []
    iteration_count = row.get("iteration_count") or []
    values = []

    for index, value in enumerate(measured_values):
        count = iteration_count[index] if index < len(iteration_count) else 1
        if count:
            values.append(value / count)

    return values


def stddev_ns(row):
    values = measured_values_per_iteration(row)
    if len(values) < 2:
        return None
    return statistics.stdev(values)


def ns_to_ms(value):
    if value is None or value == "":
        return None
    return float(value) / 1_000_000.0


def fmt_ms(value):
    if value is None:
        return ""
    return f"{value:.3f}"


def iter_criterion_records(input_path):
    with input_path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            line = line.strip()
            if not line:
                continue

            try:
                row = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"{input_path}:{line_number}: invalid JSON: {error}") from error

            if row.get("reason") == "benchmark-complete":
                yield row


def parse_results(input_path):
    rows = []

    for row in iter_criterion_records(input_path):
        benchmark = row.get("id", "")
        participant, raw_phase, phase = normalize_name(benchmark)
        mean_ns = metric(row, "mean", "estimate")
        std_dev_ns = stddev_ns(row)

        csv_row = {
            "benchmark": benchmark,
            "participant": participant,
            "phase": phase,
            "raw_phase": raw_phase,
            "join_subject": join_subject(raw_phase),
            "unit": row.get("unit", ""),
            "mean_ms": fmt_ms(ns_to_ms(mean_ns)),
            "std_dev_ms": fmt_ms(ns_to_ms(std_dev_ns)),
        }

        for stat in STATS:
            for field in FIELDS:
                csv_row[f"{stat}_{field}_ns"] = metric(row, stat, field)

        rows.append(csv_row)

    return rows


def write_detailed_csv(rows, output_path):
    fieldnames = [
        "benchmark",
        "participant",
        "phase",
        "raw_phase",
        "join_subject",
        "unit",
        "mean_ms",
        "std_dev_ms",
    ]
    fieldnames.extend(f"{stat}_{field}_ns" for stat in STATS for field in FIELDS)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def table_value(rows, phase, participant, metric_name):
    matches = [
        row for row in rows
        if row["participant"] == participant
        and row["phase"] == phase
        and row["participant"] != "Full"
    ]

    if not matches:
        return ""

    if participant == "IdP" and phase == "Join":
        parts = []
        for subject in ("RP", "U"):
            match = next((row for row in matches if row["join_subject"] == subject), None)
            if match:
                parts.append(f"{match[metric_name]} ({subject})")
        return " / ".join(parts)

    return matches[0][metric_name]


def build_table_rows(rows):
    table_rows = []

    for phase in TABLE_PHASES:
        for metric_label, metric_name in (("Mean", "mean_ms"), ("Std. Dev.", "std_dev_ms")):
            table_rows.append({
                "phase": phase,
                "metric": metric_label,
                "RP": table_value(rows, phase, "RP", metric_name),
                "User": table_value(rows, phase, "User", metric_name),
                "IdP": table_value(rows, phase, "IdP", metric_name),
            })

    return table_rows


def write_table_csv(rows, output_path):
    fieldnames = ["phase", "metric", *TABLE_PARTICIPANTS]
    table_rows = build_table_rows(rows)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(table_rows)


def latex_cell(value):
    return value if value else "--"


def write_latex_table(rows, output_path):
    table_rows = build_table_rows(rows)
    by_phase = {
        phase: [row for row in table_rows if row["phase"] == phase]
        for phase in TABLE_PHASES
    }

    lines = [
        r"\begin{table}[h]",
        r"\centering",
        r"\caption{Mean computation times and standard deviations for all phases (Join, Registration, SSO) across RP, User (U), and IdP. All values are in milliseconds.}",
        r"\label{tab:eval_results}",
        r"\begin{tabular}{llccc}",
        r"\toprule",
        r"\textbf{Phase} & \textbf{Metric} & \textbf{RP} & \textbf{User} & \textbf{IdP} \\",
        r"\midrule",
    ]

    for phase_index, phase in enumerate(TABLE_PHASES):
        mean_row, std_row = by_phase[phase]
        lines.extend([
            rf"\multirow{{2}}{{*}}{{\textbf{{{phase}}}}} ",
            rf"  & Mean        & {latex_cell(mean_row['RP'])}   & {latex_cell(mean_row['User'])}   & {latex_cell(mean_row['IdP'])} \\",
            rf"  & Std. Dev.   & {latex_cell(std_row['RP'])}   & {latex_cell(std_row['User'])}   & {latex_cell(std_row['IdP'])} \\",
        ])
        if phase_index < len(TABLE_PHASES) - 1:
            lines.append(r"\midrule")

    lines.extend([
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table}",
        "",
    ])

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")


def convert(input_path, detailed_csv_path, table_csv_path, latex_path):
    rows = parse_results(input_path)
    write_detailed_csv(rows, detailed_csv_path)
    write_table_csv(rows, table_csv_path)
    write_latex_table(rows, latex_path)
    return len(rows)


def main():
    root_dir = Path(__file__).resolve().parent
    input_path = Path(sys.argv[1]) if len(sys.argv) > 1 else root_dir / "benchmark_results.json"
    detailed_csv_path = Path(sys.argv[2]) if len(sys.argv) > 2 else root_dir / "benchmark_results.csv"
    table_csv_path = Path(sys.argv[3]) if len(sys.argv) > 3 else root_dir / "benchmark_results_table.csv"
    latex_path = Path(sys.argv[4]) if len(sys.argv) > 4 else root_dir / "benchmark_results_table.tex"

    count = convert(input_path, detailed_csv_path, table_csv_path, latex_path)
    print(f"Wrote {count} benchmark rows to {detailed_csv_path}")
    print(f"Wrote LaTeX table CSV to {table_csv_path}")
    print(f"Wrote LaTeX table to {latex_path}")


if __name__ == "__main__":
    main()
