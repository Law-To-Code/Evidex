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

run_evidex benchmark --help | grep -q -- "--metrics {v1,v2}"
set +e
run_evidex benchmark --metrics invalid benchmark/hireflow >"$TMP/bm.out" 2>"$TMP/bm.err"
bm_code=$?
set -e
test "$bm_code" -eq 2
grep -q "invalid choice: 'invalid'" "$TMP/bm.err"

mkdir -p "$TMP/bench"
cp packs/eu-gdpr.yaml packs/eu-gdpr.rego "$TMP/bench/"
cat > "$TMP/bench/schema.sql" <<'SQL'
CREATE TABLE candidates (id integer PRIMARY KEY, email text);
SQL
cat > "$TMP/bench/cases.yaml" <<'YAML'
benchmark: check-bench
law: eu-gdpr
pack: eu-gdpr.yaml
run_date: "2026-12-18"
system:
  name: Check
  version: "1"
sources:
  ddl:
    - schema.sql
base_answers:
  answers: {}
cases:
  - id: c1
    expected:
      eu-gdpr/A5-1-e: needs_review
      eu-gdpr/A13: needs_review
      eu-gdpr/A22: needs_review
      eu-gdpr/A32: needs_review
      eu-gdpr/A44-46: needs_review
    planted: []
YAML
cat > "$TMP/fake-opa" <<'SH'
#!/usr/bin/env bash
if [ "$1" = "capabilities" ]; then
  printf '{"builtins":[]}\n'
  exit 0
fi
if [ "$1" = "eval" ]; then
  rule='{"applies":true,"not_applicable_reason":null,"failed_on":[],"gaps":[],"passed_on":[],"review":["check"],"about":[]}'
  printf '{"result":[{"expressions":[{"value":{"scope":{"applies":"yes","reason":"check"},"rules":{"eu-gdpr/A5-1-e":%s,"eu-gdpr/A13":%s,"eu-gdpr/A22":%s,"eu-gdpr/A32":%s,"eu-gdpr/A44-46":%s}}}]}]}\n' "$rule" "$rule" "$rule" "$rule" "$rule"
  exit 0
fi
exit 1
SH
chmod +x "$TMP/fake-opa"
run_evidex benchmark --opa "$TMP/fake-opa" --metrics v1 -o "$TMP/bm-v1.json" "$TMP/bench" >/dev/null
"$PY" - "$TMP/bm-v1.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
assert "metrics_v2" not in doc, doc
PY
run_evidex benchmark --opa "$TMP/fake-opa" --metrics v2 -o "$TMP/bm-v2.json" "$TMP/bench" | grep -q "metrics v2: brake=observing"
"$PY" - "$TMP/bm-v2.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["ok"] is True, doc
assert doc["metrics_v2"]["brake_state"] == "observing", doc["metrics_v2"]
assert doc["metrics_v2"]["escalation_items"] == [], doc["metrics_v2"]
PY
sed 's/eu-gdpr\/A13: needs_review/eu-gdpr\/A13: failed/' "$TMP/bench/cases.yaml" > "$TMP/bench/cases-bad.yaml"
mv "$TMP/bench/cases-bad.yaml" "$TMP/bench/cases.yaml"
set +e
bm_bad_out="$(run_evidex benchmark --opa "$TMP/fake-opa" --metrics v2 -o "$TMP/bm-bad.json" "$TMP/bench" 2>&1)"
bm_bad_code=$?
set -e
test "$bm_bad_code" -eq 1
printf '%s\n' "$bm_bad_out" | grep -q "metrics v2: brake=conserving"
"$PY" - "$TMP/bm-bad.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["ok"] is False, doc
assert doc["metrics_v2"]["brake_state"] == "conserving", doc["metrics_v2"]
assert len(doc["metrics_v2"]["escalation_items"]) > 0, doc["metrics_v2"]
PY

cat > "$TMP/rp-inv.yaml" <<'YAML'
system: {name: Check}
data_categories: []
stores:
  - id: db
    type: relational_database
    provenance: {source: schema, locator: "db/001.sql:1", collector: check, confidence: high, confirmed_by: null}
deletion_jobs:
  - id: cleanup
    deletes: [candidates]
    provenance: {source: code, locator: "jobs/cleanup.py:1", collector: check, confidence: high, confirmed_by: null}
YAML
cat > "$TMP/change.patch" <<'PATCH'
diff --git a/db/002.sql b/db/002.sql
--- a/db/002.sql
+++ b/db/002.sql
@@ -1,0 +1,2 @@
+CREATE TABLE IF NOT EXISTS candidates (id bigint PRIMARY KEY);
+CREATE TABLE IF NOT EXISTS candidate_photos (id bigint PRIMARY KEY);
diff --git a/../../etc/passwd b/../../etc/passwd
--- a/../../etc/passwd
+++ b/../../etc/passwd
@@ -1,1 +1,1 @@
+CREATE TABLE IF NOT EXISTS evil_tbl (id int);
PATCH
run_evidex review-pack --inventory "$TMP/rp-inv.yaml" -o "$TMP/rp-plain.json" >/dev/null
run_evidex review-pack --inventory "$TMP/rp-inv.yaml" --diff-file "$TMP/change.patch" -o "$TMP/rp-diff.json" >/dev/null
"$PY" - "$TMP/rp-plain.json" "$TMP/rp-diff.json" <<'PY'
import json, sys
plain = json.load(open(sys.argv[1]))
diffp = json.load(open(sys.argv[2]))
assert "diff_scope" not in plain, plain
assert "intent_aware_risk" not in plain["prompts"]
uncov = diffp["diff_scope"]["new_tables_without_deletion_job"]
assert "candidate_photos" in uncov, uncov
assert "candidates" not in uncov, uncov
assert "evil_tbl" not in diffp["diff_scope"]["new_sql_tables"]
assert len(diffp["diff_scope"]["rejected_paths"]) >= 1, diffp["diff_scope"]
assert "intent_aware_risk" in diffp["prompts"] and "dodgy_diff_delta" in diffp["prompts"]
assert diffp["verification_stubs"]["auto_executed"] is False
assert len(diffp["verification_stubs"]["sql"]) == 1
PY
ln -s "$TMP/change.patch" "$TMP/change-link.patch"
set +e
run_evidex review-pack --inventory "$TMP/rp-inv.yaml" --diff-file "$TMP/change-link.patch" >"$TMP/sl.out" 2>"$TMP/sl.err"
sl_code=$?
run_evidex review-pack --inventory "$TMP/rp-inv.yaml" --diff main..HEAD --diff-file "$TMP/change.patch" >"$TMP/mx.out" 2>"$TMP/mx.err"
mx_code=$?
set -e
test "$sl_code" -eq 1
test "$mx_code" -eq 2
grep -q "evidex review-pack: error: --diff and --diff-file are mutually exclusive" "$TMP/mx.err"
mkfifo "$TMP/patch.fifo"
set +e
run_evidex review-pack --inventory "$TMP/rp-inv.yaml" --diff-file "$TMP/patch.fifo" >"$TMP/ff.out" 2>"$TMP/ff.err"
ff_code=$?
run_evidex review-pack --inventory "$TMP/rp-inv.yaml" --diff main..HEAD --diff main..HEAD >"$TMP/dd.out" 2>"$TMP/dd.err"
dd_code=$?
run_evidex review-pack --inventory "$TMP/rp-inv.yaml" --diff-file "$TMP/change.patch" --diff-file "$TMP/change.patch" >"$TMP/df.out" 2>"$TMP/df.err"
df_code=$?
run_evidex review-pack --inventory "$TMP/rp-inv.yaml" --diff= >"$TMP/de.out" 2>"$TMP/de.err"
de_code=$?
run_evidex review-pack --inventory "$TMP/rp-inv.yaml" --diff "   " >"$TMP/dw.out" 2>"$TMP/dw.err"
dw_code=$?
set -e
test "$ff_code" -eq 1
test "$dd_code" -eq 2
test "$df_code" -eq 2
test "$de_code" -eq 2
test "$dw_code" -eq 2

echo "check ok"
