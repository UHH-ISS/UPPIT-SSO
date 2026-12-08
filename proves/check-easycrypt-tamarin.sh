#!/usr/bin/env bash
# Reproduce the EasyCrypt and Tamarin claims. Run from any directory with ./proves/check-easycrypt-tamarin.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [ -n "${EASYCRYPT:-}" ]; then
  EC="$EASYCRYPT"
elif command -v easycrypt >/dev/null 2>&1; then
  EC="$(command -v easycrypt)"
elif [ -x "$HOME/.opam/4.14.2/bin/easycrypt" ]; then
  EC="$HOME/.opam/4.14.2/bin/easycrypt"
else
  echo "EasyCrypt executable not found (set EASYCRYPT or add it to PATH)." >&2
  exit 1
fi

TAMARIN="${TAMARIN:-/opt/homebrew/tamarin-prover/1.12.0/bin/tamarin-prover}"
MAUDE_LIB="${MAUDE_LIB:-$HOME/tools}"
TAMARIN_TIMEOUT="${TAMARIN_TIMEOUT:-900}"
if [ ! -x "$TAMARIN" ]; then
  echo "Tamarin executable not found at $TAMARIN (set TAMARIN)." >&2
  exit 1
fi

ec_files=(
  proves/easycrypt/DDH.ec
  proves/easycrypt/Unlinkability.ec
  proves/easycrypt/PartialUnobservability.ec
  proves/easycrypt/PartialUnobservabilityOracle.ec
  proves/easycrypt/UnobservabilityBridge.ec
  proves/easycrypt/Threshold.ec
  proves/easycrypt/SessionThreshold.ec
)

echo "== EasyCrypt =="
for f in "${ec_files[@]}"; do
  log="$(mktemp)"
  if ! "$EC" compile -script -no-eco "$f" >"$log" 2>&1; then
    echo "FAIL $f" >&2
    tail -30 "$log" >&2
    rm -f "$log"
    exit 1
  fi
  if grep -qE '(^E critical|\[critical\]|\[error\])' "$log"; then
    echo "FAIL $f: critical/error diagnostic" >&2
    tail -30 "$log" >&2
    rm -f "$log"
    exit 1
  fi
  echo "PASS $f (exit 0, no critical/error diagnostics)"
  rm -f "$log"
done

tamarin_files=(
  proves/tamarin/uppit_core.spthy
  proves/tamarin/uppit_core_min.spthy
  proves/tamarin/uppit_session_instance.spthy
)

echo "== Tamarin =="
for f in "${tamarin_files[@]}"; do
  log="$(mktemp)"
  if command -v timeout >/dev/null 2>&1; then
    rc=0
    MAUDE_LIB="$MAUDE_LIB" timeout "$TAMARIN_TIMEOUT" "$TAMARIN" \
      --prove "$f" +RTS -N1 -RTS >"$log" 2>&1 || rc=$?
  else
    rc=0
    MAUDE_LIB="$MAUDE_LIB" "$TAMARIN" --prove "$f" \
      +RTS -N1 -RTS >"$log" 2>&1 || rc=$?
  fi
  if [ "$rc" -ne 0 ]; then
    echo "FAIL $f (Tamarin exit $rc)" >&2
    tail -30 "$log" >&2
    rm -f "$log"
    exit 1
  fi

  declared="$(sed -nE 's/^lemma ([A-Za-z0-9_]+).*/\1/p' "$f" | sort)"
  proved="$(sed -n '/summary of summaries/,$p' "$log" | \
    sed -nE 's/^[[:space:]]*([A-Za-z0-9_]+) \([^)]*\):[[:space:]]+verified.*/\1/p' | sort)"
  if [ -z "$declared" ] || [ "$declared" != "$proved" ]; then
    echo "FAIL $f: declared and verified lemma inventories differ" >&2
    echo "Declared:" >&2; echo "$declared" >&2
    echo "Verified:" >&2; echo "$proved" >&2
    tail -30 "$log" >&2
    rm -f "$log"
    exit 1
  fi
  if grep -q 'analysis incomplete\| falsified ' "$log"; then
    echo "FAIL $f: incomplete or falsified result" >&2
    tail -30 "$log" >&2
    rm -f "$log"
    exit 1
  fi
  count="$(printf '%s\n' "$proved" | wc -l | tr -d ' ')"
  echo "PASS $f ($count/$count lemmas verified)"
  rm -f "$log"
done

echo "ALL SELECTED EASYCRYPT AND TAMARIN CHECKS PASSED"
