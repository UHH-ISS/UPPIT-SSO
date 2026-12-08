#!/bin/sh

set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RESULTS_ARG=${1:-benchmark_results.json}
RESULTS_HTML="$ROOT_DIR/target/criterion/reports/index.html"

case "$RESULTS_ARG" in
    /*) RESULTS_FILE="$RESULTS_ARG" ;;
    *) RESULTS_FILE="$ROOT_DIR/$RESULTS_ARG" ;;
esac

mkdir -p "$(dirname "$RESULTS_FILE")"
cd "$ROOT_DIR"

echo "Benchmarking UPPIT..."

cargo criterion \
    --manifest-path "$ROOT_DIR/crypto-lib/Cargo.toml" \
    --message-format=json > "$RESULTS_FILE"

echo "Benchmarks completed and saved to $RESULTS_FILE."
if [ -f "$RESULTS_HTML" ]; then
    echo "You can also view the benchmark results and plots in the browser:"
    echo "file://$RESULTS_HTML"
fi
