#!/usr/bin/env python3
"""Validate raw SSO role samples and build CSV and LaTeX comparison tables."""

import argparse
import csv
import hashlib
import json
import math
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timezone
from os.path import relpath
from pathlib import Path

# The original UPPIT parsers live above this script.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from build_normalized_sso_table import fmt_ms, normalized
from oppid_log_to_csv import read_role_csv
from parse_results import iter_criterion_records, measured_values_per_iteration, normalize_name, ns_to_ms

PARTIES = ("RP", "User", "IdP")
SYSTEM_ORDER = (
    "OIDC",
    "PP-OIDC",
    "UPPRESSO",
    "AIF-ZKP",
    "OPPID",
    "el_passo",
    "bison",
    "unlimitid",
    "spresso",
    "ibm_idemix",
    "uprove",
    "UPPIT",
)
LABELS = {
    "OIDC": r"OIDC~\cite{sakimura2014openid}",
    "PP-OIDC": r"PPOIDC~\cite{hammann2020privacy}",
    "UPPRESSO": r"UPPRESSO~\cite{guo2021uppresso}",
    "AIF-ZKP": r"AIF-ZKP~\cite{kroschewski2023save}",
    "OPPID": r"OPPID~\cite{kroschewski2025oppid}",
    "el_passo": r"EL PASSO~\cite{zhang2021passo}",
    "bison": r"BISON~\cite{heher2024bison}",
    "unlimitid": r"UnlimitID~\cite{isaakidis2016unlimitid}",
    "spresso": r"SPRESSO~\cite{fett2015spresso}",
    "ibm_idemix": r"Idemix~\cite{camenisch2002design,hyperledger2020idemixgen}\tnote{2}",
    "uprove": r"U-Prove~\cite{paquin2011u}",
    "UPPIT": r"\textit{Our Work}",
}


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def empty_result(system, role):
    return {
        "system": system,
        "phase": "SSO",
        "role": role,
        "samples": [],
        "mean_ms": None,
        "std_dev_ms": None,
        "median_ms": None,
        "sample_size": 0,
        "status": "missing",
        "reason": "",
    }


def summarize_samples(result, expected_count, context):
    samples = result["samples"]
    iterations = {iteration for iteration, _ in samples}
    if len(iterations) != len(samples):
        raise ValueError(f"{context}: duplicate sample iteration")
    if len(samples) != expected_count:
        raise ValueError(f"{context}: expected {expected_count} samples, found {len(samples)}")
    if iterations != set(range(expected_count)):
        raise ValueError(f"{context}: iterations must be contiguous from 0")

    durations = [ns_to_ms(duration) for _, duration in samples]
    result["mean_ms"] = statistics.fmean(durations)
    result["std_dev_ms"] = statistics.stdev(durations) if len(durations) >= 2 else 0.0
    result["median_ms"] = statistics.median(durations)
    result["sample_size"] = len(durations)
    del result["samples"]


def load_ndjson_file(path):
    results = {}
    runs = {}

    with path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            context = f"{path}:{line_number}"
            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"{context}: invalid JSON: {error}") from error
            if not isinstance(record, dict):
                raise ValueError(f"{context}: expected a JSON object")

            kind = record.get("type")
            system = record.get("system")
            role = record.get("role")
            if not isinstance(system, str) or not system:
                raise ValueError(f"{context}: missing system")
            key = (system, role)

            if kind == "run":
                if role is not None and role not in PARTIES:
                    raise ValueError(f"{context}: invalid run role {role!r}")
                count = record.get("iterations")
                if type(count) is not int or count <= 0:
                    raise ValueError(f"{context}: iterations must be a positive integer")
                if runs.setdefault(key, count) != count:
                    raise ValueError(f"{context}: inconsistent iteration count")
            elif kind == "sample":
                if record.get("phase", "SSO") != "SSO" or record.get("metric", "login") != "login":
                    continue
                if role not in PARTIES:
                    raise ValueError(f"{context}: invalid role {role!r}")
                iteration = record.get("iteration")
                duration = record.get("duration_ns")
                if type(iteration) is not int or iteration < 0:
                    raise ValueError(f"{context}: invalid iteration")
                if type(duration) not in (int, float) or not math.isfinite(duration) or duration < 0:
                    raise ValueError(f"{context}: invalid duration")
                result = results.setdefault(key, empty_result(system, role))
                if result["status"] == "n/a":
                    raise ValueError(f"{context}: samples for n/a role {system}/{role}")
                result["status"] = "ok"
                result["samples"].append((iteration, duration))
            elif kind == "role" and record.get("status") == "n/a":
                if role not in PARTIES:
                    raise ValueError(f"{context}: invalid role {role!r}")
                result = results.setdefault(key, empty_result(system, role))
                if result["samples"]:
                    raise ValueError(f"{context}: n/a role has samples for {system}/{role}")
                result["status"] = "n/a"
                result["reason"] = record.get("reason", "")

    measured = {key for key, result in results.items() if result["status"] == "ok"}
    for system, role in runs:
        if role is None:
            has_samples = any(sample_system == system for sample_system, _ in measured)
        else:
            has_samples = (system, role) in measured
        if not has_samples:
            scope = f"{system}/{role}" if role is not None else system
            raise ValueError(f"{path}: run record for {scope} has no samples")

    for system, role in sorted(measured):
        # BISON declares roles separately. Combined files declare a run for the system.
        count = runs.get((system, role), runs.get((system, None)))
        context = f"{path}: {system}/{role}"
        if count is None:
            raise ValueError(f"{context}: samples have no matching run record")
        summarize_samples(results[(system, role)], count, context)

    return results, runs


def load_ndjson(results_dir):
    results = {}
    iteration_counts = {}
    source_files = []

    for path in sorted(results_dir.rglob("*.ndjson")):
        file_results, runs = load_ndjson_file(path)
        for (system, _), count in runs.items():
            if iteration_counts.setdefault(system, count) != count:
                raise ValueError(f"{path}: {system}: inconsistent run iteration counts")
        for key, result in file_results.items():
            if key in results:
                system, role = key
                raise ValueError(f"{path}: duplicate NDJSON result for {system}/{role}")
            results[key] = result
        source_files.append({
            "path": str(path.relative_to(results_dir)),
            "sha256": sha256(path),
        })

    for system in sorted({system for system, _ in results}):
        missing = [role for role in PARTIES if (system, role) not in results]
        if missing:
            raise ValueError(f"{system}: missing NDJSON roles: {', '.join(missing)}")

    return results, source_files


def load_uppit_criterion(results, path):
    measured = defaultdict(list)
    means = {}
    for record in iter_criterion_records(path):
        role, _, phase = normalize_name(record.get("id", ""))
        if phase != "SSO" or role not in PARTIES:
            continue
        key = ("UPPIT", role)
        result = results.setdefault(key, empty_result("UPPIT", role))
        result["status"] = "ok"
        result["mean_ms"] = float(record["mean"]["estimate"]) / 1_000_000.0
        means[key] = result["mean_ms"]
        samples = measured_values_per_iteration(record)
        if samples:
            measured[key].extend(ns_to_ms(value) for value in samples)
    for key, values in measured.items():
        result = results[key]
        result["sample_size"] = len(values)
        result["std_dev_ms"] = statistics.stdev(values) if len(values) >= 2 else 0.0
        result["median_ms"] = statistics.median(values)
    if not means:
        raise ValueError(f"{path}: no UPPIT SSO results found")


def load_oppid_roles(results, path):
    for system, roles in read_role_csv(path):
        for role, value in roles.items():
            if value is None:
                continue
            result = results.setdefault((system, role), empty_result(system, role))
            result["mean_ms"] = value
            result["status"] = "ok"
            result["sample_size"] = "unknown"


def ordered_systems(results):
    known = [system for system in SYSTEM_ORDER if any(key[0] == system for key in results)]
    unknown = sorted({system for system, _ in results if system not in SYSTEM_ORDER})
    return known + unknown


def fmt_precise(value):
    return "" if value is None else f"{value:.9f}"


def write_csv(path, results):
    with path.open("w", encoding="utf-8", newline="") as target:
        writer = csv.writer(target)
        writer.writerow([
            "system", "phase", "role", "mean_ms", "std_dev_ms", "median_ms",
            "sample_size", "status", "reason",
        ])
        for system in ordered_systems(results):
            for role in PARTIES:
                result = results.get((system, role), empty_result(system, role))
                writer.writerow([
                    system, result["phase"], role,
                    fmt_precise(result["mean_ms"]),
                    fmt_precise(result["std_dev_ms"]),
                    fmt_precise(result["median_ms"]),
                    result["sample_size"], result["status"], result["reason"],
                ])


def fmt_norm(value):
    if value is None:
        return "n/a"
    if value >= 1000:
        mantissa = value
        exponent = 0
        while mantissa >= 10:
            mantissa /= 10
            exponent += 1
        power = str(exponent) if exponent < 10 else f"{{{exponent}}}"
        return rf"${mantissa:.1f} \cdot 10^{power}$"
    return f"{value:.2f}"


def write_latex(path, results):
    systems = ordered_systems(results)
    has_inactive_role = False
    minimum_by_role = {
        role: min(
            (
                result["mean_ms"] for (_, result_role), result in results.items()
                if result_role == role and result["mean_ms"] is not None
            ),
            default=None,
        )
        for role in PARTIES
    }
    lines = [
        r"\begin{table}[!t]",
        r"\centering",
        r"\begin{threeparttable}",
        r"\caption{Comparison of mean SSO computation time (ms) with related work. "
        r"Normalized values: $<1.0$ are faster, and values $>1.0$ are slower than our work.}",
        r"\label{tab:res_rw}",
        "",
        r"\setlength{\tabcolsep}{3pt}     % General space between columns (6pt standard)",
        "",
        r"\begin{tabular}{lcccccc}",
        r"\toprule",
        r" & \multicolumn{2}{c}{RP} & \multicolumn{2}{c}{User} & \multicolumn{2}{c}{IdP} \\",
        r"\cmidrule(lr){2-3}\cmidrule(lr){4-5}\cmidrule(lr){6-7}",
        r"\textbf{Approach} & [ms] & norm. & [ms] & norm. & [ms] & norm. \\",
        r"\midrule",
    ]
    for system in systems:
        if system == "UPPIT":
            lines.append(r"\midrule")
        cells = []
        for role in PARTIES:
            result = results.get((system, role), empty_result(system, role))
            baseline_result = results.get(("UPPIT", role))
            baseline = (baseline_result["mean_ms"] or None) if baseline_result else None
            mean_ms = result["mean_ms"]
            absolute = fmt_ms(mean_ms)
            if mean_ms is not None and mean_ms >= 1000 and absolute.endswith(".00"):
                absolute = absolute[:-3]
            if mean_ms is not None and mean_ms == minimum_by_role[role]:
                absolute = rf"\textbf{{{absolute}}}"
            if result["status"] == "n/a":
                absolute += r"\tnote{1}"
                has_inactive_role = True
            cells.append(absolute)
            cells.append(fmt_norm(normalized(mean_ms, baseline)))
        lines.append(
            f"{LABELS.get(system, system)} & {cells[0]} & {cells[1]} "
            f"& {cells[2]} & {cells[3]} & {cells[4]} & {cells[5]} \\\\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}"])
    notes = []
    if has_inactive_role:
        notes.extend([
            r"    {\fontsize{8pt}{10pt}\selectfont",
            r"        \item[1] No active role or computation during sign-on.}",
        ])
    if "ibm_idemix" in systems:
        notes.append(r"        \item[2] Hyperledger uses the same Go implementation from IBM.")
    if notes:
        lines.extend([r"\begin{tablenotes}", *notes, r"\end{tablenotes}"])
    lines.extend([r"\end{threeparttable}", r"\end{table}", ""])
    path.write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--uppit-criterion", type=Path)
    parser.add_argument("--oppid-roles", type=Path)
    args = parser.parse_args()

    results, source_files = load_ndjson(args.input)
    if args.uppit_criterion:
        load_uppit_criterion(results, args.uppit_criterion)
    if args.oppid_roles:
        load_oppid_roles(results, args.oppid_roles)
    if not results:
        raise ValueError(f"No benchmark results found under {args.input}")

    args.output.mkdir(parents=True, exist_ok=True)
    write_csv(args.output / "sso_roles.csv", results)
    write_latex(args.output / "normalized_sso_table.tex", results)

    summary = {
        "generated_at": now_iso(),
        "input": relpath(args.input, args.output),
        "source_files": source_files,
        "results": [
            dict(results[(system, role)])
            for system in ordered_systems(results)
            for role in PARTIES
            if (system, role) in results
        ],
    }
    (args.output / "sso_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    checksum_lines = []
    for path in sorted(args.output.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS":
            checksum_lines.append(f"{sha256(path)}  {path.relative_to(args.output)}")
    (args.output / "SHA256SUMS").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    print(f"Wrote {args.output / 'sso_roles.csv'}")
    print(f"Wrote {args.output / 'normalized_sso_table.tex'}")
    print(f"Wrote {args.output / 'sso_summary.json'}")


if __name__ == "__main__":
    main()
