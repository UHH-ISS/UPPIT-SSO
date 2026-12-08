#!/bin/sh

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RESULTS_ARG=${1:-benchmark_results.json}

case "$RESULTS_ARG" in
    /*) RESULTS_PATH="$RESULTS_ARG" ;;
    *) RESULTS_PATH="$ROOT_DIR/$RESULTS_ARG" ;;
esac

RESULTS_DIR=$(dirname "$RESULTS_PATH")
RESULTS_FILE=$(basename "$RESULTS_PATH")
REPORTS_DIR="$ROOT_DIR/target/criterion"
RESULTS_HTML="$REPORTS_DIR/reports/index.html"

IMAGE_NAME=${IMAGE_NAME:-uppit-criterion-bench-img}
CONTAINER_NAME=${CONTAINER_NAME:-uppit-criterion-bench}
DOCKERFILE_PATH="$ROOT_DIR/Dockerfile.bench"

mkdir -p "$RESULTS_DIR" "$ROOT_DIR/crypto-lib/target" "$REPORTS_DIR"

cleanup() {
    docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
}

trap cleanup EXIT INT TERM

echo "Building benchmark container ..."
docker build \
    -f "$DOCKERFILE_PATH" \
    -t "$IMAGE_NAME" \
    "$ROOT_DIR"

echo "Running UPPIT benchmarks in Docker ..."
docker run \
    --name "$CONTAINER_NAME" \
    --env RESULTS_FILE="/workspace/export/$RESULTS_FILE" \
    --volume "$RESULTS_DIR:/workspace/export" \
    --volume "$ROOT_DIR/crypto-lib/target:/workspace/crypto-lib/target" \
    --volume "$REPORTS_DIR:/workspace/target/criterion" \
    "$IMAGE_NAME"

echo "Benchmarks completed and saved to $RESULTS_PATH"
if [ -f "$RESULTS_HTML" ]; then
    echo "Criterion HTML report available at:"
    echo "file://$RESULTS_HTML"
fi
