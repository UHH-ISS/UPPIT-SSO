#!/usr/bin/env python3

import argparse
import csv
from pathlib import Path

if __package__:
    from .oppid_log_to_csv import read_role_csv
else:
    from oppid_log_to_csv import read_role_csv


APPROACHES = (
    ("OIDC", r"OIDC~\cite{sakimura2014openid}"),
    ("PP-OIDC", r"PPOIDC~\cite{hammann2020privacy}"),
    ("UPPRESSO", r"UPPRESSO~\cite{guo2021uppresso}"),
    ("AIF-ZKP", r"AIF-ZKP~\cite{kroschewski2023save}"),
    ("OPPID", r"OPPID~\cite{kroschewski2024oppid}"),
)
PARTIES = ("RP", "User", "IdP")


def parse_float(value):
    if value is None or value == "":
        return None
    return float(value)


def load_oppid_roles(path):
    return dict(read_role_csv(path))


def load_our_work_sso(path):
    with path.open(encoding="utf-8", newline="") as source:
        for row in csv.DictReader(source):
            if row.get("phase") == "SSO" and row.get("metric") == "Mean":
                return {
                    "RP": parse_float(row.get("RP")),
                    "User": parse_float(row.get("User")),
                    "IdP": parse_float(row.get("IdP")),
                }
    raise ValueError(f"No SSO Mean row found in {path}")


def normalized(value, baseline):
    if value is None or baseline is None:
        return None
    return value / baseline


def fmt_ms(value):
    if value is None:
        return "n/a"
    return f"{value:.2f}"


def fmt_norm(value):
    if value is None:
        return "n/a"
    if value >= 1000:
        exponent = 0
        mantissa = value
        while mantissa >= 10:
            mantissa /= 10
            exponent += 1
        return rf"${mantissa:.1f} \cdot 10^{exponent}$"
    return f"{value:.2f}"


def latex_ms(value, best_value):
    text = fmt_ms(value)
    if value is not None and value == best_value:
        return rf"\textbf{{{text}}}"
    return text


def best_values(rows):
    best = {}
    for party in PARTIES:
        values = [
            row[party]
            for row in rows
            if row[party] is not None
        ]
        best[party] = min(values) if values else None
    return best


def build_rows(oppid_roles, our_work):
    rows = []

    for protocol, label in APPROACHES:
        if protocol not in oppid_roles:
            continue
        values = oppid_roles[protocol]
        rows.append({
            "approach": label,
            "sort_key": protocol,
            **values,
        })

    rows.append({
        "approach": r"\textit{Our Work}",
        "sort_key": "Our Work",
        **our_work,
    })

    return rows


def write_latex(path, rows, our_work):
    best = best_values(rows)
    lines = [
        r"\begin{table}[h]",
        r"\centering",
        r"\caption{Mean computation times for SSO across RP, User, and IdP. Normalized values use Our Work as baseline.}",
        r"\label{tab:normalized_sso_results}",
        r"\begin{tabular}{lcccccc}",
        r"\toprule",
        r" & \multicolumn{2}{c}{RP} & \multicolumn{2}{c}{User} & \multicolumn{2}{c}{IdP} \\",
        r"\cmidrule(lr){2-3}\cmidrule(lr){4-5}\cmidrule(lr){6-7}",
        r"\textbf{Approach} & [ms] & norm. & [ms] & norm. & [ms] & norm. \\",
        r"\midrule",
    ]

    for row in rows:
        if row["sort_key"] == "Our Work":
            lines.append(r"\midrule")

        cells = []
        for party in PARTIES:
            cells.append(latex_ms(row[party], best[party]))
            cells.append(fmt_norm(normalized(row[party], our_work[party])))

        lines.append(
            rf"{row['approach']} "
            rf"& {cells[0]} & {cells[1]} "
            rf"& {cells[2]} & {cells[3]} "
            rf"& {cells[4]} & {cells[5]} \\"
        )

    lines.extend([
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table}",
        "",
    ])

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def main():
    root_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Build normalized SSO comparison table from OPPID and Own Work benchmark CSVs."
    )
    parser.add_argument(
        "--oppid",
        type=Path,
        default=root_dir / "oppid_benchmark_roles.csv",
        help="CSV produced by oppid_log_to_csv.py",
    )
    parser.add_argument(
        "--own",
        type=Path,
        default=root_dir / "benchmark_results_table.csv",
        help="CSV produced by parse_results.py",
    )
    parser.add_argument(
        "--tex",
        type=Path,
        default=root_dir / "normalized_sso_table.tex",
        help="Output LaTeX table",
    )
    args = parser.parse_args()

    oppid_roles = load_oppid_roles(args.oppid)
    our_work = load_our_work_sso(args.own)
    rows = build_rows(oppid_roles, our_work)

    write_latex(args.tex, rows, our_work)

    print(f"Wrote normalized LaTeX table to {args.tex}")


if __name__ == "__main__":
    main()
