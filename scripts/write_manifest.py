#!/usr/bin/env python3
"""Record the exact benchmark invocation and host/toolchain metadata."""

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def command_output(command):
    try:
        return subprocess.check_output(command, stderr=subprocess.STDOUT, text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def cpu_description():
    if sys.platform == "darwin":
        return command_output(["sysctl", "-n", "machdep.cpu.brand_string"])
    if platform.system() == "Linux":
        try:
            for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
        except OSError:
            pass
    return platform.processor() or None


def source_hashes(root):
    paths = [
        root / "README.md",
        root / "UPSTREAMS.md",
        root / "run_benchmarks.sh",
        root / "run_benchmarks_docker.sh",
        root / "run_sso_benchmarks.sh",
        root / "run_sso_benchmarks_docker.sh",
        root / "parse_results.py",
        root / "oppid_log_to_csv.py",
        root / "build_normalized_sso_table.py",
        root / "scripts",
        root / "related-work" / "spresso" / "idp" / "app.js",
        root / "related-work" / "spresso" / "rp" / "app.js",
        root / "related-work" / "spresso" / "run_benchmarks.sh",
        root / "related-work" / "spresso" / "run_benchmarks_docker.sh",
    ]
    paths.extend(path for path in (root / "related-work").glob("*/bench"))
    files = {}
    excluded = {"build", "bin", "obj", "node_modules", "results", "__pycache__", ".python2", ".bootstrap", ".venv-python2"}
    for path in paths:
        candidates = [path] if path.is_file() else sorted(path.rglob("*")) if path.exists() else []
        for candidate in candidates:
            if not candidate.is_file() or excluded.intersection(candidate.parts):
                continue
            if candidate.parent.name == "results" or "results" in candidate.relative_to(root).parts:
                continue
            files[str(candidate.relative_to(root))] = hashlib.sha256(candidate.read_bytes()).hexdigest()
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mode", choices=("native", "docker"), required=True)
    parser.add_argument("--systems", required=True)
    parser.add_argument("--iterations", type=int, required=True)
    parser.add_argument("--warmup", type=int)
    parser.add_argument("--invocation", required=True)
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    metadata = {
        "schema_version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "mode": args.mode,
        "systems": args.systems,
        "iterations": args.iterations,
        "warmup": args.warmup,
        "invocation": args.invocation,
        "repository_head": command_output(["git", "-C", str(root), "rev-parse", "HEAD"]),
        "repository_dirty": bool(command_output(["git", "-C", str(root), "status", "--porcelain"])),
        "harness_source_sha256": source_hashes(root),
        "host": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "cpu": cpu_description(),
            "cpu_count": os.cpu_count(),
            "python": platform.python_version(),
        },
        "tools": {
            "cargo": command_output(["cargo", "--version"]),
            "go": command_output(["go", "version"]),
            "node": command_output(["node", "--version"]),
            "java": command_output(["java", "-version"]),
            "docker": command_output(["docker", "--version"]),
            "dotnet": command_output(["dotnet", "--version"]),
            "cmake": command_output(["cmake", "--version"]),
            "compiler": command_output(["c++", "--version"]),
        },
    }
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "manifest.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
