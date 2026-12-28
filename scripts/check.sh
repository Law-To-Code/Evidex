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

run_evidex discover --name TraceCheck --ddl "$TMP/bench/schema.sql" -o "$TMP/t-inv1.yaml" --questions "$TMP/t-q1.yaml" --trace "$TMP/trace1.json" >/dev/null
run_evidex discover --name TraceCheck --ddl "$TMP/bench/schema.sql" -o "$TMP/t-inv2.yaml" --questions "$TMP/t-q2.yaml" --trace "$TMP/trace2.json" >/dev/null
cmp -s "$TMP/trace1.json" "$TMP/trace2.json"
"$PY" - "$TMP/trace1.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["format"] == "evidex-trace/1"
assert doc["versions"]["classifier_catalog_version"].startswith("sha256:")
assert len(doc["entries"]) >= 1
assert doc["entries"][0]["matched_rule"]
assert doc["entries"][0]["decision_trace"]
PY

cat > "$TMP/d-inv.yaml" <<'YAML'
system: {name: DistillCheck}
data_categories:
  - id: contact_details
    stores: [db]
    evidence:
      - source: schema
        locator: "schema.sql:1 (candidates.work_email)"
        collector: sql-ddl
        confidence: medium
        confirmed_by: "Alice (2026-12-18)"
  - id: government_id
    stores: [db]
    evidence:
      - source: schema
        locator: "schema.sql:2 (holdout_tbl.cell_num)"
        collector: sql-ddl
        confidence: medium
        confirmed_by: "Alice (2026-12-18)"
stores:
  - id: db
    type: relational_database
    provenance:
      source: schema
      locator: "schema.sql"
      collector: sql-ddl
      confidence: medium
      confirmed_by: "Alice (2026-12-18)"
YAML
run_evidex distill --help | grep -q "propose,check-promote"
run_evidex distill propose --help | grep -q -- "--history"
run_evidex distill check-promote --help | grep -q -- "--candidate"
run_evidex history record --inventory "$TMP/d-inv.yaml" --history "$TMP/d-hist.jsonl" --by RecCheck >/dev/null
printf '["holdout_tbl.cell_num"]\n' > "$TMP/d-holdout.json"
run_evidex distill propose --history "$TMP/d-hist.jsonl" --inventory "$TMP/d-inv.yaml" --holdout "$TMP/d-holdout.json" -o "$TMP/d-cand.yaml" >/dev/null
"$PY" - "$TMP/d-cand.yaml" <<'PY'
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1]))
assert doc["mode"] == "shadow"
assert doc["active"] is False
assert doc["auto_apply"] is False
assert doc["holdout_excluded_count"] == 1
assert len(doc["stage1_rules"]) >= 1
for r in doc["stage1_rules"] + doc["stage2_rules"]:
    assert "cell" not in r["pattern"] and "holdout_tbl" not in r.get("table_token", ""), r
PY
sed 's/"action": "confirmed"/"action": "changed"/' "$TMP/d-hist.jsonl" > "$TMP/d-hist-bad.jsonl"
set +e
run_evidex distill propose --history "$TMP/d-hist-bad.jsonl" --inventory "$TMP/d-inv.yaml" >"$TMP/db.out" 2>"$TMP/db.err"
db_code=$?
set -e
test "$db_code" -eq 1
cat > "$TMP/d-holdout-ok.json" <<'JSON'
{"ok": true, "cases": 2, "planted_recall": 1.0, "metrics_v2": {"brake_state": "observing", "holdout_mismatches": 0, "holdout_count": 1}}
JSON
run_evidex signoff start --subject "$TMP/d-cand.yaml" --kind rule_pack --title "Distill self" \
    --roles lawyer,dpo --by "Coord" -o "$TMP/d-so-self.yaml" >/dev/null
run_evidex signoff decide "$TMP/d-so-self.yaml" --step step1 --by $'\u0430l\u0456\u0441\u0435' --role lawyer --approve >/dev/null
run_evidex signoff decide "$TMP/d-so-self.yaml" --step step2 --by "Bob" --role dpo --approve >/dev/null
set +e
run_evidex distill check-promote --candidate "$TMP/d-cand.yaml" --signoff "$TMP/d-so-self.yaml" \
    --history "$TMP/d-hist.jsonl" --holdout-report "$TMP/d-holdout-ok.json" >"$TMP/dp1.out" 2>"$TMP/dp1.err"
dp1_code=$?
set -e
test "$dp1_code" -eq 1
grep -q "label-poisoning" "$TMP/dp1.err"

run_evidex signoff start --subject "$TMP/d-cand.yaml" --kind rule_pack --title "Distill ok" \
    --roles lawyer,dpo --by "Coord" -o "$TMP/d-so-ok.yaml" >/dev/null
run_evidex signoff decide "$TMP/d-so-ok.yaml" --step step1 --by "Dana Lee" --role lawyer --approve >/dev/null
run_evidex signoff decide "$TMP/d-so-ok.yaml" --step step2 --by "Kim Tran" --role dpo --approve >/dev/null
run_evidex distill check-promote --candidate "$TMP/d-cand.yaml" --signoff "$TMP/d-so-ok.yaml" \
    --history "$TMP/d-hist.jsonl" --holdout-report "$TMP/d-holdout-ok.json" | grep -q "promotion checks passed"

mkdir -p "$TMP/fakerepo/.git" "$TMP/fakerepo/packs/sub"
ln -s "$TMP/fakerepo/packs/sub" "$TMP/p-esc"
set +e
run_evidex distill propose --history "$TMP/d-hist.jsonl" --inventory "$TMP/d-inv.yaml" \
    -o "$TMP/p-esc/../shadow.yaml" >"$TMP/pe.out" 2>"$TMP/pe.err"
pe_code=$?
set -e
test "$pe_code" -eq 1
test ! -e "$TMP/fakerepo/packs/shadow.yaml"
grep -q "packs/" "$TMP/pe.err"

mkdir -p "$TMP/standalone"
cp packs/eu-gdpr.yaml "$TMP/standalone/eu-gdpr.yaml"
set +e
run_evidex distill propose --history "$TMP/d-hist.jsonl" --inventory "$TMP/d-inv.yaml" \
    --pack "$TMP/standalone/eu-gdpr.yaml" -o "$TMP/standalone/shadow.yaml" >"$TMP/ps.out" 2>"$TMP/ps.err"
ps_code=$?
set -e
test "$ps_code" -eq 1
test ! -e "$TMP/standalone/shadow.yaml"
grep -q "packs/" "$TMP/ps.err"

ln "$TMP/standalone/eu-gdpr.yaml" "$TMP/hl-shadow.yaml"
set +e
run_evidex distill propose --history "$TMP/d-hist.jsonl" --inventory "$TMP/d-inv.yaml" \
    -o "$TMP/hl-shadow.yaml" >"$TMP/hl.out" 2>"$TMP/hl.err"
hl_code=$?
set -e
test "$hl_code" -eq 1
grep -q "hardlinked" "$TMP/hl.err"
cmp -s packs/eu-gdpr.yaml "$TMP/standalone/eu-gdpr.yaml"

mkdir -p "$TMP/t-real/sub"
ln -s "$TMP/t-real/sub" "$TMP/t-link"
set +e
run_evidex discover --name TraceCol --ddl tests/fixtures/discover/hr_schema.sql \
    -o "$TMP/t-real/inv.yaml" --questions "$TMP/t-real/q.yaml" --trace "$TMP/t-link/../inv.yaml" >"$TMP/tdd.out" 2>"$TMP/tdd.err"
tdd_code=$?
set -e
test "$tdd_code" -eq 1
test ! -e "$TMP/t-real/inv.yaml"
grep -q "must differ from --out and --questions" "$TMP/tdd.err"

ln -s "$TMP/t-dangling.json" "$TMP/t-out-dangling.yaml"
set +e
run_evidex discover --name TraceCol --ddl tests/fixtures/discover/hr_schema.sql \
    -o "$TMP/t-out-dangling.yaml" --questions "$TMP/t-dg-q.yaml" --trace "$TMP/t-dangling.json" >"$TMP/tdg.out" 2>"$TMP/tdg.err"
tdg_code=$?
set -e
test "$tdg_code" -eq 1
test ! -e "$TMP/t-dangling.json"
grep -q "must differ from --out and --questions" "$TMP/tdg.err"

echo "check ok"
