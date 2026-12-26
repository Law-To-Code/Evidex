#!/usr/bin/env bash
set -eo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PY=python3
if [ -x ".venv/bin/python" ]; then PY=".venv/bin/python"; fi
if [ -n "$EVIDEX_PYTHON" ]; then PY="$EVIDEX_PYTHON"; fi
export PYTHONPATH="$ROOT/src:$PYTHONPATH"

"$PY" -m pytest -q

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cargo build --locked --manifest-path rust/app/Cargo.toml >/dev/null
EVIDEX_BIN="$ROOT/rust/app/target/debug/evidex"

run_evidex() {
    "$EVIDEX_BIN" "$@"
}

expected_version="evidex $("$PY" -c 'import evidex; print(evidex.__version__)')"
version="$(run_evidex --version)"
if [ "$version" != "$expected_version" ]; then
    echo "check: --version mismatch: got '$version', expected '$expected_version'" >&2
    exit 1
fi

printf 'pack: 1\n' > "$TMP/pack.yaml"
run_evidex signoff start --subject "$TMP/pack.yaml" --kind rule_pack --title "Check pack" \
    --roles lawyer,dpo --by "Sam Ortiz" -o "$TMP/signoff.yaml" >/dev/null
run_evidex signoff decide "$TMP/signoff.yaml" --step step1 --by "Dana Lee" --role lawyer --approve >/dev/null
if run_evidex signoff decide "$TMP/signoff.yaml" --step step2 --by "Dana Lee" --role dpo --approve \
    >"$TMP/bad.out" 2>"$TMP/bad.err"; then
    echo "check: signoff accepted the same person twice" >&2
    exit 1
fi
grep -q "different person" "$TMP/bad.err"
run_evidex signoff decide "$TMP/signoff.yaml" --step step2 --by "Kim Tran" --role dpo --approve >/dev/null
approved="$(run_evidex signoff check "$TMP/signoff.yaml")"
printf '%s\n' "$approved" | grep -q "approved by Dana Lee (lawyer), Kim Tran (dpo)"

set +e
duties_out="$(run_evidex duties tests/fixtures/duties/sample.yaml --on 2026-12-18 --fail-on-overdue 2>&1)"
duties_code=$?
set -e
test "$duties_code" -eq 1
printf '%s\n' "$duties_out" | grep -q "1 overdue"
if printf '%s\n' "$duties_out" | grep -qi "compliant"; then
    echo "check: duties output used the word compliant" >&2
    exit 1
fi

cat > "$TMP/inv.yaml" <<'YAML'
system: {name: Check}
data_categories: []
stores:
  - id: s3
    type: object_store
    provenance:
      source: iac
      locator: "infra/s3.tf:1"
      collector: check
      confidence: high
      confirmed_by: "Dana (2026-12-18)"
YAML
run_evidex history record --inventory "$TMP/inv.yaml" --history "$TMP/h.jsonl" --by Check >/dev/null
run_evidex history verify "$TMP/h.jsonl" --inventory "$TMP/inv.yaml" >/dev/null
sed 's/"action": "confirmed"/"action": "changed"/' "$TMP/h.jsonl" > "$TMP/bad.jsonl"
set +e
run_evidex history verify "$TMP/bad.jsonl" >"$TMP/verify.out" 2>"$TMP/verify.err"
verify_code=$?
set -e
test "$verify_code" -eq 1
grep -q "changed after it was written" "$TMP/verify.err"

run_evidex validate pack packs/eu-gdpr.yaml | grep -q "valid pack"
run_evidex validate inventory "$TMP/inv.yaml" | grep -q "valid inventory"
run_evidex laws packs/eu-gdpr.yaml | grep -qi "gdpr"
set +e
run_evidex signoff start --subject "$TMP/pack.yaml" --kind rule_pack --title "JSON pack" \
    --roles lawyer,dpo --by "Sam Ortiz" -o "$TMP/signoff.json" >"$TMP/sj.out" 2>"$TMP/sj.err"
sj_code=$?
set -e
test "$sj_code" -eq 1
grep -q "not valid YAML or JSON" "$TMP/sj.err"
run_evidex keygen -o "$TMP/test-key.pem" >/dev/null
test -f "$TMP/test-key.pem"
test -f "$TMP/test-key.pem.pub"
run_evidex bundle --help | grep -q -- "--retention"
set +e
run_evidex validate pack "$TMP/inv.yaml" >"$TMP/vp.out" 2>"$TMP/vp.err"
vp_code=$?
set -e
test "$vp_code" -eq 1
grep -q "problem(s)" "$TMP/vp.err"

echo "check ok"
