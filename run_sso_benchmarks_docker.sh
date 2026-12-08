#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SYSTEMS=all
ITERATIONS=100000
WARMUP=
OUTPUT=results/docker
INVOCATION="$0 $*"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --systems=*) SYSTEMS=${1#*=} ;;
        --systems) SYSTEMS=$2; shift ;;
        --iterations=*) ITERATIONS=${1#*=} ;;
        --iterations) ITERATIONS=$2; shift ;;
        --warmup=*) WARMUP=${1#*=} ;;
        --warmup) WARMUP=$2; shift ;;
        --output=*) OUTPUT=${1#*=} ;;
        --output) OUTPUT=$2; shift ;;
        -h|--help)
            echo "Usage: $0 [--systems=all|uppit,oppid,el-passo,bison,unlimitid,spresso,ibm-idemix,uprove] [--iterations=N] [--warmup=N] [--output=DIR]"
            exit 0
            ;;
        *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

case "$ITERATIONS" in *[!0-9]*|0) echo "--iterations must be a positive integer" >&2; exit 2 ;; esac
if [ -n "$WARMUP" ]; then
    case "$WARMUP" in *[!0-9]*) echo "--warmup must be a nonnegative integer" >&2; exit 2 ;; esac
fi
[ "$SYSTEMS" = all ] && SYSTEMS=uppit,oppid,el-passo,bison,unlimitid,spresso,ibm-idemix,uprove

mkdir -p "$OUTPUT"
if find "$OUTPUT" -mindepth 1 -print -quit | grep -q .; then
    echo "Output directory is not empty: $OUTPUT" >&2
    exit 2
fi
OUTPUT_DIR=$(CDPATH= cd -- "$OUTPUT" && pwd)

python3 "$ROOT/scripts/write_manifest.py" \
    --output "$OUTPUT_DIR" --mode docker --systems "$SYSTEMS" \
    --iterations "$ITERATIONS" ${WARMUP:+--warmup "$WARMUP"} \
    --invocation "$INVOCATION"

old_ifs=$IFS
IFS=,
# shellcheck disable=SC2086
set -- $SYSTEMS
IFS=$old_ifs
for system in "$@"; do
    case "$system" in
        uppit)
            [ "$ITERATIONS" -eq 100000 ] || {
                echo "UPPIT currently fixes Criterion's sample size to 100000; select related-work systems separately for smoke runs." >&2
                exit 2
            }
            echo "== UPPIT (Docker) =="
            sh "$ROOT/run_benchmarks_docker.sh" "$OUTPUT_DIR/uppit/benchmark_results.json"
            ;;
        oppid)
            echo "== OPPID and existing baselines (Docker) =="
            mkdir -p "$OUTPUT_DIR/oppid"
            docker build -t experiments-oppid-bench "$ROOT/OPPID-artifacts"
            docker run --rm \
                --env RESULTS_FILE=/oppid/export/benchmark_results.log \
                --volume "$OUTPUT_DIR/oppid:/oppid/export" \
                experiments-oppid-bench
            python3 "$ROOT/oppid_log_to_csv.py" \
                "$OUTPUT_DIR/oppid/benchmark_results.log" \
                --output "$OUTPUT_DIR/oppid/oppid_benchmark_roles.csv"
            ;;
        el-passo|bison|unlimitid|spresso|ibm-idemix|uprove)
            echo "== $system (Docker) =="
            mkdir -p "$OUTPUT_DIR/$system"
            runner=sh
            [ "$system" != bison ] || runner=bash
            if [ -n "$WARMUP" ]; then
                ITERATIONS="$ITERATIONS" WARMUP="$WARMUP" OUTPUT_DIR="$OUTPUT_DIR/$system" \
                    "$runner" "$ROOT/related-work/$system/bench/run_benchmarks_docker.sh"
            else
                ITERATIONS="$ITERATIONS" OUTPUT_DIR="$OUTPUT_DIR/$system" \
                    "$runner" "$ROOT/related-work/$system/bench/run_benchmarks_docker.sh"
            fi
            ;;
        *) echo "Unknown system: $system" >&2; exit 2 ;;
    esac
done

set -- --input "$OUTPUT_DIR" --output "$OUTPUT_DIR"
[ ! -f "$OUTPUT_DIR/uppit/benchmark_results.json" ] || \
    set -- "$@" --uppit-criterion "$OUTPUT_DIR/uppit/benchmark_results.json"
[ ! -f "$OUTPUT_DIR/oppid/oppid_benchmark_roles.csv" ] || \
    set -- "$@" --oppid-roles "$OUTPUT_DIR/oppid/oppid_benchmark_roles.csv"
python3 "$ROOT/scripts/aggregate_results.py" "$@"
