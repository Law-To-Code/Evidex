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
printf '%s\n' "$bm_bad_out" | grep -q "metrics v2: brake=pausing"
"$PY" - "$TMP/bm-bad.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["ok"] is False, doc
m2 = doc["metrics_v2"]
assert m2["brake_state"] == "pausing", m2
assert m2["failed_to_review_regressions"] == 1, m2
assert any(e["reason"] == "failed_to_review_regression" for e in m2["escalation_items"]), m2
PY

run_evidex discover --name TraceCheck --ddl "$TMP/bench/schema.sql" -o "$TMP/t-inv1.yaml" --questions "$TMP/t-q1.yaml" --trace "$TMP/trace1.json" >/dev/null
run_evidex discover --name TraceCheck --ddl "$TMP/bench/schema.sql" -o "$TMP/t-inv2.yaml" --questions "$TMP/t-q2.yaml" --trace "$TMP/trace2.json" >/dev/null
cmp -s "$TMP/trace1.json" "$TMP/trace2.json"
"$PY" - "$TMP/trace1.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["format"] == "evidex-trace/1"
assert doc["versions"]["pack_sha256"] is None
assert doc["versions"]["classifier_catalog_version"].startswith("sha256:")
assert len(doc["entries"]) >= 1
assert doc["entries"][0]["matched_rule"]
assert doc["entries"][0]["decision_trace"]
PY
run_evidex discover --name TraceCheck --ddl "$TMP/bench/schema.sql" --pack packs/eu-gdpr.yaml \
    -o "$TMP/t-inv-pack.yaml" --questions "$TMP/t-q-pack.yaml" --trace "$TMP/trace-pack.json" >/dev/null
cmp -s "$TMP/t-inv1.yaml" "$TMP/t-inv-pack.yaml"
"$PY" - "$TMP/trace-pack.json" packs/eu-gdpr.yaml <<'PY'
import hashlib, json, sys
doc = json.load(open(sys.argv[1]))
expected = "sha256:" + hashlib.sha256(open(sys.argv[2], "rb").read()).hexdigest()
assert doc["versions"]["pack_sha256"] == expected, (doc["versions"], expected)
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
run_evidex distill --help | grep -q "holdout-report"
run_evidex distill propose --help | grep -q -- "--history"
run_evidex distill propose --help | grep -q -- "--holdout-cases"
run_evidex distill check-promote --help | grep -q -- "--candidate"
run_evidex distill holdout-report --help | grep -q -- "--holdout-cases"
run_evidex history record --inventory "$TMP/d-inv.yaml" --history "$TMP/d-hist.jsonl" --by RecCheck >/dev/null
printf '["holdout_tbl.cell_num"]\n' > "$TMP/d-holdout.json"
cat > "$TMP/d-cases-bad.json" <<'JSON'
[{"id": "holdout_tbl.cell_num", "table": "holdout_tbl", "column": "cell_num", "expected_category": "government_id"}]
JSON
cat > "$TMP/d-cases-ok.json" <<'JSON'
[{"id": "holdout_tbl.cell_num", "table": "holdout_tbl", "column": "cell_num", "expected_category": null}]
JSON
set +e
run_evidex distill propose --history "$TMP/d-hist.jsonl" --inventory "$TMP/d-inv.yaml" >"$TMP/dh.out" 2>"$TMP/dh.err"
dh_code=$?
set -e
test "$dh_code" -eq 2
grep -q -- "--allow-empty-holdout" "$TMP/dh.err"
run_evidex distill propose --history "$TMP/d-hist.jsonl" --inventory "$TMP/d-inv.yaml" --allow-empty-holdout -o "$TMP/d-cand-empty.yaml" >/dev/null 2>"$TMP/dhe.err"
grep -q "zero holdout IDs excluded" "$TMP/dhe.err"
"$PY" - "$TMP/d-cand-empty.yaml" <<'PY'
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1]))
assert doc["holdout_digest"] is None, doc
assert doc["holdout_digest_kind"] == "ids", doc
assert doc["holdout_count"] == 0, doc
PY
run_evidex distill propose --history "$TMP/d-hist.jsonl" --inventory "$TMP/d-inv.yaml" --holdout "$TMP/d-holdout.json" -o "$TMP/d-cand.yaml" >/dev/null
"$PY" - "$TMP/d-cand.yaml" <<'PY'
import sys, yaml
raw = open(sys.argv[1]).read()
doc = yaml.safe_load(raw)
assert doc["mode"] == "shadow"
assert doc["active"] is False
assert doc["auto_apply"] is False
assert doc["holdout_excluded_count"] == 1
assert doc["holdout_count"] == 1
assert doc["holdout_digest_kind"] == "ids", doc.get("holdout_digest_kind")
assert isinstance(doc["holdout_digest"], str) and doc["holdout_digest"].startswith("sha256:") and len(doc["holdout_digest"]) == 71, doc
assert "holdout_tbl.cell_num" not in raw.lower(), "raw holdout ID leaked into candidate"
assert len(doc["stage1_rules"]) >= 1
for r in doc["stage1_rules"] + doc["stage2_rules"]:
    assert "cell" not in r["pattern"] and "holdout_tbl" not in r.get("table_token", ""), r
PY
run_evidex distill propose --history "$TMP/d-hist.jsonl" --inventory "$TMP/d-inv.yaml" \
    --holdout-cases "$TMP/d-cases-ok.json" -o "$TMP/d-cand-cases.yaml" >/dev/null
"$PY" - "$TMP/d-cand-cases.yaml" <<'PY'
import sys, yaml
raw = open(sys.argv[1]).read()
doc = yaml.safe_load(raw)
assert doc["mode"] == "shadow", doc
assert doc["holdout_digest_kind"] == "cases", doc
assert doc["holdout_excluded_count"] == 1, doc
assert doc["holdout_count"] == 1, doc
assert isinstance(doc["holdout_digest"], str) and doc["holdout_digest"].startswith("sha256:") and len(doc["holdout_digest"]) == 71, doc
assert "holdout_tbl.cell_num" not in raw.lower(), "raw holdout ID leaked into candidate"
assert len(doc["stage1_rules"]) >= 1
PY
set +e
run_evidex distill propose --history "$TMP/d-hist.jsonl" --inventory "$TMP/d-inv.yaml" \
    --holdout "$TMP/d-holdout.json" --holdout-cases "$TMP/d-cases-ok.json" >"$TMP/dhx.out" 2>"$TMP/dhx.err"
dhx_code=$?
set -e
test "$dhx_code" -eq 2
grep -q -- "--holdout-cases" "$TMP/dhx.err"
grep -q "cannot be combined" "$TMP/dhx.err"
sed 's/"action": "confirmed"/"action": "changed"/' "$TMP/d-hist.jsonl" > "$TMP/d-hist-bad.jsonl"
set +e
run_evidex distill propose --history "$TMP/d-hist-bad.jsonl" --inventory "$TMP/d-inv.yaml" --allow-empty-holdout >"$TMP/db.out" 2>"$TMP/db.err"
db_code=$?
set -e
test "$db_code" -eq 1
cat > "$TMP/d-holdout-unbound.json" <<'JSON'
{"ok": true, "cases": 2, "planted_recall": 1.0, "metrics_v2": {"brake_state": "observing", "holdout_mismatches": 0, "holdout_count": 1}}
JSON
cat > "$TMP/d-holdout-wrong.json" <<'JSON'
{"ok": true, "cases": 2, "planted_recall": 1.0, "candidate_semantic_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "holdout_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111", "metrics_v2": {"brake_state": "observing", "holdout_mismatches": 0, "holdout_count": 1}}
JSON
run_evidex distill holdout-report --candidate "$TMP/d-cand.yaml" --holdout-cases "$TMP/d-cases-ok.json" \
    -o "$TMP/d-holdout-ok.json" >/dev/null
"$PY" - "$TMP/d-holdout-ok.json" "$TMP/d-cand.yaml" <<'PY'
import json, sys, yaml
rep = json.load(open(sys.argv[1]))
cand = yaml.safe_load(open(sys.argv[2]))
assert rep["ok"] is True, rep
assert rep["cases"] == 1, rep
assert rep["planted_recall"] == 1.0, rep
assert rep["candidate_semantic_digest"] == cand["semantic_digest"], rep
assert rep["holdout_digest"] == cand["holdout_digest"], rep
assert rep["holdout_digest_kind"] == "ids", rep
assert rep["metrics_v2"]["brake_state"] == "observing", rep["metrics_v2"]
assert rep["metrics_v2"]["holdout_mismatches"] == 0, rep["metrics_v2"]
assert rep["metrics_v2"]["holdout_count"] == 1, rep["metrics_v2"]
assert rep["mismatches"] == [], rep
assert "not a promotion" in rep["notice"], rep
PY
set +e
run_evidex distill holdout-report --candidate "$TMP/d-cand.yaml" --holdout-cases "$TMP/d-cases-bad.json" \
    -o "$TMP/d-report-fail.json" >"$TMP/dhrf.out" 2>"$TMP/dhrf.err"
dhrf_code=$?
set -e
test "$dhrf_code" -eq 1
"$PY" - "$TMP/d-report-fail.json" <<'PY'
import json, sys
rep = json.load(open(sys.argv[1]))
assert rep["ok"] is False, rep
assert rep["metrics_v2"]["brake_state"] == "pausing", rep["metrics_v2"]
assert rep["metrics_v2"]["holdout_mismatches"] >= 1, rep["metrics_v2"]
assert len(rep["mismatches"]) >= 1, rep
PY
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
set +e
run_evidex distill check-promote --candidate "$TMP/d-cand.yaml" --signoff "$TMP/d-so-ok.yaml" \
    --history "$TMP/d-hist.jsonl" --holdout-report "$TMP/d-holdout-unbound.json" >"$TMP/dpu.out" 2>"$TMP/dpu.err"
dpu_code=$?
run_evidex distill check-promote --candidate "$TMP/d-cand.yaml" --signoff "$TMP/d-so-ok.yaml" \
    --history "$TMP/d-hist.jsonl" --holdout-report "$TMP/d-holdout-wrong.json" >"$TMP/dpw.out" 2>"$TMP/dpw.err"
dpw_code=$?
run_evidex distill check-promote --candidate "$TMP/d-cand.yaml" --signoff "$TMP/d-so-ok.yaml" \
    --history "$TMP/d-hist.jsonl" --holdout-report "$TMP/d-holdout-ok.json" --holdout-cases "$TMP/d-cases-bad.json" >"$TMP/dpc.out" 2>"$TMP/dpc.err"
dpc_code=$?
set -e
test "$dpu_code" -eq 1
grep -q "candidate_semantic_digest" "$TMP/dpu.err"
grep -q "holdout_digest" "$TMP/dpu.err"
test "$dpw_code" -eq 1
grep -q "candidate_semantic_digest mismatch" "$TMP/dpw.err"
grep -q "holdout_digest mismatch" "$TMP/dpw.err"
test "$dpc_code" -eq 1
grep -q "shadow rule evaluation" "$TMP/dpc.err"
run_evidex distill check-promote --candidate "$TMP/d-cand.yaml" --signoff "$TMP/d-so-ok.yaml" \
    --history "$TMP/d-hist.jsonl" --holdout-report "$TMP/d-holdout-ok.json" --holdout-cases "$TMP/d-cases-ok.json" \
    >"$TMP/dpok.out" 2>"$TMP/dpok.err"
grep -q "promotion checks passed" "$TMP/dpok.out"
grep -q "holdout_digest_kind" "$TMP/dpok.err"
grep -q "with --holdout-cases to bind case content" "$TMP/dpok.err"
set +e
run_evidex distill check-promote --candidate "$TMP/d-cand.yaml" --signoff "$TMP/d-so-ok.yaml" \
    --history "$TMP/d-hist.jsonl" --holdout-report "$TMP/d-report-fail.json" --holdout-cases "$TMP/d-cases-bad.json" \
    >"$TMP/dpf.out" 2>"$TMP/dpf.err"
dpf_code=$?
set -e
test "$dpf_code" -eq 1
grep -q "did not pass (ok != true)" "$TMP/dpf.err"
grep -q "shadow rule evaluation" "$TMP/dpf.err"

run_evidex distill holdout-report --candidate "$TMP/d-cand-cases.yaml" --holdout-cases "$TMP/d-cases-ok.json" \
    -o "$TMP/d-report-cases.json" >/dev/null
"$PY" - "$TMP/d-report-cases.json" "$TMP/d-cand-cases.yaml" <<'PY'
import json, sys, yaml
rep = json.load(open(sys.argv[1]))
cand = yaml.safe_load(open(sys.argv[2]))
assert rep["ok"] is True, rep
assert rep["cases"] == 1, rep
assert rep["planted_recall"] == 1.0, rep
assert rep["candidate_semantic_digest"] == cand["semantic_digest"], rep
assert rep["holdout_digest"] == cand["holdout_digest"], rep
assert rep["holdout_digest_kind"] == "cases", rep
assert rep["metrics_v2"]["brake_state"] == "observing", rep["metrics_v2"]
assert rep["metrics_v2"]["holdout_mismatches"] == 0, rep["metrics_v2"]
assert rep["metrics_v2"]["holdout_count"] == 1, rep["metrics_v2"]
assert rep["mismatches"] == [], rep
assert "not a promotion" in rep["notice"], rep
PY
run_evidex signoff start --subject "$TMP/d-cand-cases.yaml" --kind rule_pack --title "Distill cases" \
    --roles lawyer,dpo --by "Coord" -o "$TMP/d-so-cases.yaml" >/dev/null
run_evidex signoff decide "$TMP/d-so-cases.yaml" --step step1 --by "Dana Lee" --role lawyer --approve >/dev/null
run_evidex signoff decide "$TMP/d-so-cases.yaml" --step step2 --by "Kim Tran" --role dpo --approve >/dev/null
run_evidex distill check-promote --candidate "$TMP/d-cand-cases.yaml" --signoff "$TMP/d-so-cases.yaml" \
    --history "$TMP/d-hist.jsonl" --holdout-report "$TMP/d-report-cases.json" --holdout-cases "$TMP/d-cases-ok.json" \
    >"$TMP/dpc_ok.out" 2>"$TMP/dpc_ok.err"
grep -q "promotion checks passed" "$TMP/dpc_ok.out"
set +e
run_evidex distill holdout-report --candidate "$TMP/d-cand-cases.yaml" --holdout-cases "$TMP/d-cases-bad.json" \
    -o "$TMP/d-report-cases-bad.json" >"$TMP/dhrb.out" 2>"$TMP/dhrb.err"
dhrb_code=$?
run_evidex distill check-promote --candidate "$TMP/d-cand-cases.yaml" --signoff "$TMP/d-so-cases.yaml" \
    --history "$TMP/d-hist.jsonl" --holdout-report "$TMP/d-report-cases.json" --holdout-cases "$TMP/d-cases-bad.json" \
    >"$TMP/dpc.b.out" 2>"$TMP/dpc.b.err"
dpcb_code=$?
set -e
test "$dhrb_code" -eq 1
test ! -e "$TMP/d-report-cases-bad.json"
grep -q "holdout cases holdout_digest mismatch" "$TMP/dhrb.err"
test "$dpcb_code" -eq 1
grep -q "holdout cases holdout_digest mismatch" "$TMP/dpc.b.err"
ln -s "$TMP/d-cases-ok.json" "$TMP/d-cases-link.json"
set +e
run_evidex distill holdout-report --candidate "$TMP/d-cand-cases.yaml" --holdout-cases "$TMP/d-cases-link.json" \
    -o "$TMP/d-report-link.json" >"$TMP/dhrl.out" 2>"$TMP/dhrl.err"
dhrl_code=$?
set -e
test "$dhrl_code" -eq 1
test ! -e "$TMP/d-report-link.json"
grep -q "symlink" "$TMP/dhrl.err"

mkdir -p "$TMP/fakerepo/.git" "$TMP/fakerepo/packs/sub"
ln -s "$TMP/fakerepo/packs/sub" "$TMP/p-esc"
set +e
run_evidex distill propose --history "$TMP/d-hist.jsonl" --inventory "$TMP/d-inv.yaml" --holdout "$TMP/d-holdout.json" \
    -o "$TMP/p-esc/../shadow.yaml" >"$TMP/pe.out" 2>"$TMP/pe.err"
pe_code=$?
set -e
test "$pe_code" -eq 1
test ! -e "$TMP/fakerepo/packs/shadow.yaml"
grep -q "packs/" "$TMP/pe.err"

mkdir -p "$TMP/standalone"
cp packs/eu-gdpr.yaml "$TMP/standalone/eu-gdpr.yaml"
set +e
run_evidex distill propose --history "$TMP/d-hist.jsonl" --inventory "$TMP/d-inv.yaml" --holdout "$TMP/d-holdout.json" \
    --pack "$TMP/standalone/eu-gdpr.yaml" -o "$TMP/standalone/shadow.yaml" >"$TMP/ps.out" 2>"$TMP/ps.err"
ps_code=$?
set -e
test "$ps_code" -eq 1
test ! -e "$TMP/standalone/shadow.yaml"
grep -q "packs/" "$TMP/ps.err"

ln "$TMP/standalone/eu-gdpr.yaml" "$TMP/hl-shadow.yaml"
set +e
run_evidex distill propose --history "$TMP/d-hist.jsonl" --inventory "$TMP/d-inv.yaml" --holdout "$TMP/d-holdout.json" \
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

run_evidex review-pack --inventory "$TMP/inv.yaml" -o "$TMP/rp-default.json" >/dev/null
"$PY" - "$TMP/rp-default.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
assert "independent_recheck" not in doc["prompts"], doc["prompts"].keys()
assert not any("recheck_status" in r for r in doc["sarif_contract"]["rules"])
PY
run_evidex review-pack --inventory "$TMP/inv.yaml" --recheck -o "$TMP/rp-recheck.json" >/dev/null
"$PY" - "$TMP/rp-recheck.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
assert "independent_recheck" in doc["prompts"], doc["prompts"].keys()
assert any("recheck_status" in r for r in doc["sarif_contract"]["rules"])
PY
set +e
run_evidex review-pack --inventory "$TMP/inv.yaml" --recheck=true >"$TMP/rp-bad.out" 2>"$TMP/rp-bad.err"
rp_bad_code=$?
set -e
test "$rp_bad_code" -eq 2

printf '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Ev\\u200bidex-fake"}},"results":[]}]}\n' > "$TMP/evil-evidex.sarif"
set +e
run_evidex import-findings add "$TMP/evil-evidex.sarif" --imports "$TMP/bad-imp.yaml" >"$TMP/ei.out" 2>"$TMP/ei.err"
ei_code=$?
set -e
test "$ei_code" -eq 1
grep -q "Evidex's own output" "$TMP/ei.err"

"$PY" - "$TMP/recheck.sarif" "$TMP/recheck-scan2.sarif" <<'PY'
import json, sys
s1 = {
  "version": "2.1.0",
  "runs": [
    {
      "tool": {"driver": {"name": "ext<script>agent"}},
      "results": [
        {
          "ruleId": "r1",
          "message": {"text": "Found <b>gap</b>"},
          "partialFingerprints": {"k": "fp1"},
          "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.py"}, "region": {"startLine": 10}}}],
          "properties": {
            "evidex_fake": True,
            "proposer_id": "Alice",
            "skeptic_id": "\u0430l\u0456\u0441\u0435",
            "recheck_status": "disputed"
          }
        },
        {
          "ruleId": "r2",
          "message": {"text": "Bad status"},
          "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/b.py"}, "region": {"startLine": 20}}}],
          "properties": {
            "recheck_status": "confirmed"
          }
        }
      ]
    }
  ]
}
s2 = {
  "version": "2.1.0",
  "runs": [
    {
      "tool": {"driver": {"name": "ext<script>agent"}},
      "results": [
        {
          "ruleId": "r1",
          "message": {"text": "Found <b>gap</b>"},
          "partialFingerprints": {"k": "fp1"},
          "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.py"}, "region": {"startLine": 10}}}],
          "properties": {
            "recheck_status": "reproduced"
          }
        }
      ]
    }
  ]
}
open(sys.argv[1], "w", encoding="utf-8").write(json.dumps(s1))
open(sys.argv[2], "w", encoding="utf-8").write(json.dumps(s2))
PY
run_evidex import-findings add "$TMP/recheck.sarif" --imports "$TMP/imports.yaml" --on 2026-12-18 >"$TMP/imp.out" 2>"$TMP/imp.err"
grep -q "evidex_fake" "$TMP/imp.err"
grep -q "recheck_status" "$TMP/imp.err"
grep -q "proposer_id" "$TMP/imp.err"
run_evidex import-findings add "$TMP/recheck-scan2.sarif" --imports "$TMP/imports.yaml" --on 2026-12-19 >/dev/null
run_evidex screen --imports "$TMP/imports.yaml" -o "$TMP/screen.html" >/dev/null
"$PY" - "$TMP/screen.html" "$TMP/imports.yaml" <<'PY'
import sys
html = open(sys.argv[1], encoding="utf-8").read()
assert "untrusted self-reported metadata" in html
assert "<strong>DISPUTED</strong>" in html
assert "(same ID!)" in html
assert "<script>agent" not in html
assert "ext&lt;script&gt;agent" in html
assert "Found &lt;b&gt;gap&lt;/b&gt;" in html
assert "confirmed" not in html
imp_text = open(sys.argv[2], encoding="utf-8").read()
assert "evidex_fake" not in imp_text
assert "confirmed" not in imp_text
assert "recheck_status: disputed" in imp_text
PY
set +e
run_evidex screen --imports= >"$TMP/se.out" 2>"$TMP/se.err"
se_code=$?
set -e
test "$se_code" -eq 2
sed 's/recheck_status: disputed/recheck_status: confirmed/' "$TMP/imports.yaml" > "$TMP/bad-imports.yaml"
set +e
run_evidex screen --imports "$TMP/bad-imports.yaml" -o "$TMP/bad-screen.html" >"$TMP/sb.out" 2>"$TMP/sb.err"
sb_code=$?
set -e
test "$sb_code" -eq 1
grep -q "recheck_status" "$TMP/sb.err"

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

run_evidex discover --help | grep -q -- "--five-op-ir"
cat > "$TMP/ir-schema.sql" <<'SQL'
CREATE TABLE users (
  id INT PRIMARY KEY,
  email TEXT
);
SQL
mkdir -p "$TMP/ir-code"
cat > "$TMP/ir-code/cleanup.py" <<'PY'
def delete_user(conn, uid):
    conn.execute("DELETE FROM users WHERE id = %s", (uid,))
PY
run_evidex discover --name FiveOpCheck --ddl "$TMP/ir-schema.sql" --code "$TMP/ir-code" \
    -o "$TMP/ir-inv-default.yaml" --questions "$TMP/ir-q-default.yaml" >/dev/null
run_evidex discover --name FiveOpCheck --ddl "$TMP/ir-schema.sql" --code "$TMP/ir-code" \
    -o "$TMP/ir-inv.yaml" --questions "$TMP/ir-q.yaml" --five-op-ir "$TMP/five-op.json" >/dev/null
cmp -s "$TMP/ir-inv-default.yaml" "$TMP/ir-inv.yaml"
cmp -s "$TMP/ir-q-default.yaml" "$TMP/ir-q.yaml"
"$PY" - "$TMP/five-op.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["format"] == "evidex-five-op-ir/1", doc
assert doc["system"]["name"] == "FiveOpCheck", doc
assert "before --answers" in doc["note"], doc["note"]
assert "truncated" in doc and "dropped_ops" in doc, doc
kinds = {op["op"] for op in doc["ops"]}
assert {"write", "read", "delete"}.issubset(kinds), kinds
assert any(op["op"] == "delete" and "mode" in op and "erasure_complete" in op for op in doc["ops"]), doc["ops"]
PY
ln -s "$TMP" "$TMP/ir-link-dir"
set +e
run_evidex discover --name FiveOpCheck --ddl "$TMP/ir-schema.sql" \
    -o "$TMP/ir-col.yaml" --questions "$TMP/ir-col-q.yaml" --five-op-ir "$TMP/ir-link-dir/ir-col.yaml" >"$TMP/irc.out" 2>"$TMP/irc.err"
irc_code=$?
set -e
test "$irc_code" -eq 1
test ! -e "$TMP/ir-col.yaml"
test ! -e "$TMP/ir-col-q.yaml"
grep -q "must differ from --out and --questions" "$TMP/irc.err"
mkdir -p "$TMP/ir-real/sub"
ln -s "$TMP/ir-real/sub" "$TMP/ir-dotdot-link"
set +e
run_evidex discover --name FiveOpCheck --ddl "$TMP/ir-schema.sql" \
    -o "$TMP/ir-real/inv.yaml" --questions "$TMP/ir-real/q.yaml" --five-op-ir "$TMP/ir-dotdot-link/../inv.yaml" >"$TMP/irdd.out" 2>"$TMP/irdd.err"
irdd_code=$?
set -e
test "$irdd_code" -eq 1
test ! -e "$TMP/ir-real/inv.yaml"
test ! -e "$TMP/ir-real/q.yaml"
grep -q "must differ from --out and --questions" "$TMP/irdd.err"
ln -s "$TMP/ir-dangling.json" "$TMP/ir-out-dangling.yaml"
set +e
run_evidex discover --name FiveOpCheck --ddl "$TMP/ir-schema.sql" \
    -o "$TMP/ir-out-dangling.yaml" --questions "$TMP/ir-dg-q.yaml" --five-op-ir "$TMP/ir-dangling.json" >"$TMP/irdg.out" 2>"$TMP/irdg.err"
irdg_code=$?
set -e
test "$irdg_code" -eq 1
test ! -e "$TMP/ir-dangling.json"
test ! -e "$TMP/ir-dg-q.yaml"
grep -q "must differ from --out and --questions" "$TMP/irdg.err"
set +e
run_evidex discover --name FiveOpCheck --ddl "$TMP/ir-schema.sql" \
    -o "$TMP/ir-dup.yaml" --questions "$TMP/ir-dup-q.yaml" --five-op-ir "$TMP/a.json" --five-op-ir "$TMP/b.json" >"$TMP/ird.out" 2>"$TMP/ird.err"
ird_code=$?
set -e
test "$ird_code" -eq 2
test ! -e "$TMP/ir-dup.yaml"
test ! -e "$TMP/ir-dup-q.yaml"
test ! -e "$TMP/a.json"
test ! -e "$TMP/b.json"
set +e
run_evidex discover --name FiveOpCheck --ddl "$TMP/ir-schema.sql" \
    -o "$TMP" --questions "$TMP/ir-dir-q.yaml" --five-op-ir "$TMP/new-stray-ir.json" >"$TMP/irst.out" 2>"$TMP/irst.err"
irst_code=$?
set -e
test "$irst_code" -eq 1
test ! -e "$TMP/new-stray-ir.json"
test ! -e "$TMP/ir-dir-q.yaml"

run_evidex discover --help | grep -q -- "--lineage"
run_evidex sarif --help | grep -q -- "--lineage"
cat > "$TMP/lin-schema.sql" <<'SQL'
CREATE TABLE candidates (
  id INT PRIMARY KEY,
  email TEXT
);
CREATE VIEW candidate_emails_v AS SELECT id, email FROM candidates;
CREATE TABLE rejected_archive AS SELECT id, email FROM candidate_emails_v;
SQL
mkdir -p "$TMP/lin-code"
cat > "$TMP/lin-code/delete_user.py" <<'PY'
def erase_candidate(conn, cid):
    conn.execute("DELETE FROM candidates WHERE id = %s", (cid,))
PY
run_evidex discover --name LineageCheck --ddl "$TMP/lin-schema.sql" --code "$TMP/lin-code" \
    -o "$TMP/lin-inv.yaml" --questions "$TMP/lin-q.yaml" --lineage "$TMP/lineage.json" >/dev/null
"$PY" - "$TMP/lineage.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["format"] == "evidex-lineage/1", doc
assert len(doc["nodes"]) >= 3, doc["nodes"]
prop = {e.get("propagated_from") for e in doc["edges"] if e["kind"] == "propagates_to"}
assert "view:candidate_emails_v" in prop, doc["edges"]
assert "ctas:rejected_archive" in prop, doc["edges"]
assert any("rejected_archive" in t for t in doc["unreached_derived_tables"]), doc
PY
run_evidex evaluate --opa "$TMP/fake-opa" --pack packs/eu-gdpr.yaml \
    --inventory "$TMP/lin-inv.yaml" -o "$TMP/lin-report.json" >/dev/null
# Inject a matching rule_id flow into a copy to test end-to-end SARIF codeFlows attachment.
"$PY" - "$TMP/lineage.json" "$TMP/lineage-flow.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
doc["code_flows"] = [{
    "rule_id": "eu-gdpr/A44-46",
    "message": "Data flow candidates -> rejected_archive",
    "incomplete": True,
    "hops": [
        {"locator": "lin-schema.sql:1", "message": "source: candidates"},
        {"locator": "lin-schema.sql:6", "message": "propagates_to via ctas:rejected_archive"},
    ],
}]
json.dump(doc, open(sys.argv[2], "w"), indent=2)
PY
run_evidex sarif --lineage "$TMP/lineage-flow.json" -o "$TMP/lin.sarif" "$TMP/lin-report.json" >/dev/null
"$PY" - "$TMP/lin.sarif" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
results = s["runs"][0]["results"]
matched = [r for r in results if r.get("codeFlows")]
assert len(matched) == 1, results
cf = matched[0]["codeFlows"][0]
assert cf["properties"]["evidex_incomplete_flow"] is True, cf
assert len(cf["threadFlows"][0]["locations"]) == 2, cf
PY
ln -s "$TMP" "$TMP/lin-link-dir"
set +e
run_evidex discover --name LineageCheck --ddl "$TMP/lin-schema.sql" \
    -o "$TMP/lin-col.yaml" --questions "$TMP/lin-col-q.yaml" --lineage "$TMP/lin-link-dir/lin-col.yaml" >"$TMP/lc.out" 2>"$TMP/lc.err"
lc_code=$?
set -e
test "$lc_code" -eq 1
test ! -e "$TMP/lin-col.yaml"
test ! -e "$TMP/lin-col-q.yaml"
grep -q "must differ from --out and --questions" "$TMP/lc.err"
mkdir -p "$TMP/lin-real/sub"
ln -s "$TMP/lin-real/sub" "$TMP/lin-dotdot-link"
set +e
run_evidex discover --name LineageCheck --ddl "$TMP/lin-schema.sql" \
    -o "$TMP/lin-real/inv.yaml" --questions "$TMP/lin-real/q.yaml" --lineage "$TMP/lin-dotdot-link/../inv.yaml" >"$TMP/ldd.out" 2>"$TMP/ldd.err"
ldd_code=$?
set -e
test "$ldd_code" -eq 1
test ! -e "$TMP/lin-real/inv.yaml"
grep -q "must differ from --out and --questions" "$TMP/ldd.err"
ln -s "$TMP/lineage-flow.json" "$TMP/lin-flow-link.json"
set +e
run_evidex sarif --lineage "$TMP/lin-flow-link.json" -o "$TMP/lin-sl.sarif" "$TMP/lin-report.json" >"$TMP/lsl.out" 2>"$TMP/lsl.err"
lsl_code=$?
set -e
test "$lsl_code" -eq 1
test ! -e "$TMP/lin-sl.sarif"
printf '%s\n' '{"format":"evidex-lineage/1","code_flows":"bad"}' > "$TMP/lin-bad-flows.json"
set +e
run_evidex sarif --lineage "$TMP/lin-bad-flows.json" -o "$TMP/lin-bf.sarif" "$TMP/lin-report.json" >"$TMP/lbf.out" 2>"$TMP/lbf.err"
lbf_code=$?
set -e
test "$lbf_code" -eq 1
grep -q "code_flows must be an array" "$TMP/lbf.err"
set +e
run_evidex sarif --lineage "$TMP/lineage-flow.json" -o "$TMP/lineage-flow.json" "$TMP/lin-report.json" >"$TMP/lco.out" 2>"$TMP/lco.err"
lco_code=$?
set -e
test "$lco_code" -eq 1
grep -q "must differ from -o" "$TMP/lco.err"

run_evidex discover --name CheckBriefs --ddl tests/fixtures/discover/hr_schema.sql \
    -o "$TMP/brief-inv.yaml" --questions "$TMP/brief-q.yaml" --briefs "$TMP/briefs.json" >/dev/null
run_evidex discover --name CheckBriefs --ddl tests/fixtures/discover/hr_schema.sql \
    --answers tests/fixtures/discover/answers.yaml \
    -o "$TMP/brief-inv-ans.yaml" --questions "$TMP/brief-q-ans.yaml" --briefs "$TMP/briefs-ans.json" >/dev/null
"$PY" - "$TMP/briefs.json" "$TMP/briefs-ans.json" <<'PY'
import json, sys
doc1 = json.load(open(sys.argv[1]))
doc2 = json.load(open(sys.argv[2]))
assert doc1["format"] == "evidex-evidence-briefs/1", doc1
assert len(doc1["briefs"]) > 0, doc1
assert doc1["structure_only"] is True, doc1
assert doc1["briefs"] == doc2["briefs"], "human answers leaked into evidence briefs"
PY
set +e
run_evidex discover --name CheckBriefs --ddl tests/fixtures/discover/hr_schema.sql \
    -o "$TMP/partial-inv.yaml" --questions "$TMP/partial-q.yaml" --briefs "$TMP" >"$TMP/bd.out" 2>"$TMP/bd.err"
bd_code=$?
set -e
test "$bd_code" -eq 1
test ! -e "$TMP/partial-inv.yaml"
test ! -e "$TMP/partial-q.yaml"

ln -s "$TMP" "$TMP/link-tmp"
set +e
run_evidex discover --name CheckBriefs --ddl tests/fixtures/discover/hr_schema.sql \
    -o "$TMP/col-inv.yaml" --questions "$TMP/col-q.yaml" --briefs "$TMP/link-tmp/col-inv.yaml" >"$TMP/bc.out" 2>"$TMP/bc.err"
bc_code=$?
set -e
test "$bc_code" -eq 1
test ! -e "$TMP/col-inv.yaml"
test ! -e "$TMP/col-q.yaml"
grep -q "must differ from --out and --questions" "$TMP/bc.err"

mkdir -p "$TMP/b-real/sub"
ln -s "$TMP/b-real/sub" "$TMP/b-link"
set +e
run_evidex discover --name CheckBriefs --ddl tests/fixtures/discover/hr_schema.sql \
    -o "$TMP/b-real/inv.yaml" --questions "$TMP/b-real/q.yaml" --briefs "$TMP/b-link/../inv.yaml" >"$TMP/bp.out" 2>"$TMP/bp.err"
bp_code=$?
set -e
test "$bp_code" -eq 1
test ! -e "$TMP/b-real/inv.yaml"
test ! -e "$TMP/b-real/q.yaml"
grep -q "must differ from --out and --questions" "$TMP/bp.err"

ln -s "$TMP/b-dangling-target.json" "$TMP/b-out-dangling.yaml"
set +e
run_evidex discover --name CheckBriefs --ddl tests/fixtures/discover/hr_schema.sql \
    -o "$TMP/b-out-dangling.yaml" --questions "$TMP/b-dg-q.yaml" --briefs "$TMP/b-dangling-target.json" >"$TMP/bdg.out" 2>"$TMP/bdg.err"
bdg_code=$?
set -e
test "$bdg_code" -eq 1
test ! -e "$TMP/b-dangling-target.json"
test ! -e "$TMP/b-dg-q.yaml"
grep -q "must differ from --out and --questions" "$TMP/bdg.err"

ln -s "$TMP/briefs.json" "$TMP/briefs-link.json"
set +e
run_evidex discover --name CheckBriefs --ddl tests/fixtures/discover/hr_schema.sql \
    -o "$TMP/sl-inv.yaml" --questions "$TMP/sl-q.yaml" --briefs "$TMP/briefs-link.json" >"$TMP/bs.out" 2>"$TMP/bs.err"
bs_code=$?
set -e
test "$bs_code" -eq 1
test ! -e "$TMP/sl-inv.yaml"
test ! -e "$TMP/sl-q.yaml"

run_evidex bundle --help | grep -q -- "--bundle-seq"
run_evidex bundle --help | grep -q -- "--pack-currency-digest"
run_evidex verify --help | grep -q -- "--max-age-days"
run_evidex verify --help | grep -q -- "--expect-history-tip"
run_evidex verify --help | grep -q -- "--require-lexproof"

run_evidex evaluate --opa "$TMP/fake-opa" --pack packs/eu-gdpr.yaml --inventory "$TMP/inv.yaml" -o "$TMP/b4a-report.json" >/dev/null
run_evidex bundle --report "$TMP/b4a-report.json" --inventory "$TMP/inv.yaml" --pack packs/eu-gdpr.yaml \
    --history "$TMP/h.jsonl" --key "$TMP/test-key.pem" \
    --bundle-seq 3 --pack-currency-digest -o "$TMP/b4a-bundle" >/dev/null
"$PY" - "$TMP/b4a-bundle/manifest.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
assert m["format"] == "evidex-bundle/1", m["format"]
assert m["bundle_seq"] == 3, m
assert m["pack_currency_digest"].startswith("sha256:") and len(m["pack_currency_digest"]) == 71, m
assert "made_on" in m and "created_at" not in m, m
assert m["signature"]["algorithm"] == "ed25519" and "signature_alg" not in m, m
PY
TIP="$("$PY" - "$TMP/h.jsonl" <<'PY'
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
print(lines[-1]["hash"])
PY
)"
run_evidex verify --public-key "$TMP/test-key.pem.pub" --max-age-days 7 \
    --expect-history-tip "$TIP" "$TMP/b4a-bundle" | grep -q "signature checked"
set +e
run_evidex verify --expect-history-tip "sha256:0000000000000000000000000000000000000000000000000000000000000000" \
    "$TMP/b4a-bundle" >"$TMP/b4a-tip.out" 2>"$TMP/b4a-tip.err"
b4a_tip_code=$?
set -e
test "$b4a_tip_code" -eq 1
set +e
run_evidex verify --require-lexproof "$TMP/b4a-bundle" >"$TMP/b4a-lp.out" 2>"$TMP/b4a-lp.err"
b4a_lp_code=$?
set -e
test "$b4a_lp_code" -eq 1

# Check stub unsigned Lexproof release.json fails native lexproof-core verification
mkdir -p "$TMP/b4a-lp-bundle"
cp -R "$TMP/b4a-bundle/." "$TMP/b4a-lp-bundle/"
rm -f "$TMP/b4a-lp-bundle/manifest.sig"
mkdir -p "$TMP/b4a-lp-bundle/lexproof"
printf '{"pack":"eu-gdpr","version":"1"}\n' > "$TMP/b4a-lp-bundle/lexproof/release.json"
"$PY" - "$TMP/b4a-lp-bundle" <<'PY'
import hashlib, json, pathlib, sys
from evidex.lexproof import release_id as compute_release_id
root = pathlib.Path(sys.argv[1])
rel = root / "lexproof" / "release.json"
sha = "sha256:" + hashlib.sha256(rel.read_bytes()).hexdigest()
rel_doc = json.loads(rel.read_text())
rel_id = compute_release_id(rel_doc)
m = json.loads((root / "manifest.json").read_text())
m.pop("signature", None)
m["files"].append({"role": "lexproof", "name": "lexproof/release.json", "sha256": sha})
m["lexproof"] = {"dir": "lexproof", "release_id": rel_id}
(root / "manifest.json").write_text(json.dumps(m, indent=2))
PY
set +e
run_evidex verify --require-lexproof "$TMP/b4a-lp-bundle" >"$TMP/b4a-lp-stub.out" 2>"$TMP/b4a-lp-stub.err"
b4a_lp_stub_code=$?
set -e
test "$b4a_lp_stub_code" -eq 1
grep -q "lexproof: the verifier could not check it" "$TMP/b4a-lp-stub.out"

# Check native lexproof export -> bundle --lexproof -> verify (reports unsigned/unreviewed INVALID) -> doctor
cat > "$TMP/lp-src.txt" <<'TXT'
Where personal data relating to a data subject are collected from the data subject, the controller shall, at the time when personal data are obtained, provide the data subject with all of the following information:
TXT
run_evidex lexproof export --pack packs/eu-gdpr.yaml --source-file "$TMP/lp-src.txt" --out "$TMP/lp-dir" | grep -q "1 citation(s) written"
test -f "$TMP/lp-dir/citations.json"
test -f "$TMP/lp-dir/release.json"
run_evidex bundle --report "$TMP/b4a-report.json" --inventory "$TMP/inv.yaml" --pack packs/eu-gdpr.yaml \
    --history "$TMP/h.jsonl" --lexproof "$TMP/lp-dir" -o "$TMP/b4a-lp-exported" >/dev/null
set +e
run_evidex verify --require-lexproof "$TMP/b4a-lp-exported" >"$TMP/b4a-lp-exp.out" 2>"$TMP/b4a-lp-exp.err"
b4a_lp_exp_code=$?
set -e
test "$b4a_lp_exp_code" -eq 1
grep -q "lexproof: INVALID;" "$TMP/b4a-lp-exp.out"
EVIDEX_LEXPROOF_DIR="$TMP/lp-dir" run_evidex doctor >"$TMP/b4a-lp-doc.out" 2>&1 || true
grep -q "Lexproof records:" "$TMP/b4a-lp-doc.out"

run_evidex validate --help | grep -q -- "--check-output-leaks"
run_evidex verify --help | grep -q -- "--check-output-leaks"
run_evidex validate --check-output-leaks inventory "$TMP/inv.yaml" | grep -q "regex/entropy lint only — never an anonymization or re-identification certification"

SECRET_AWS="AKIA""CHECKTEST0123456"
SECRET_GH="ghp_""CheckSecretTokenValue0123456789abcde"
cat > "$TMP/inv-leak.yaml" <<YAML
system: {name: "LeakCheck"}
data_categories: []
stores:
  - id: s3
    type: object_store
    provenance:
      source: iac
      locator: "infra/s3.tf:1"
      collector: "$SECRET_AWS $SECRET_GH"
      confidence: high
YAML
set +e
run_evidex validate --check-output-leaks inventory "$TMP/inv-leak.yaml" >"$TMP/lk.out" 2>"$TMP/lk.err"
lk_code=$?
set -e
test "$lk_code" -eq 1
grep -q "rule=aws_access_key_id" "$TMP/lk.err"
grep -q "rule=github_token" "$TMP/lk.err"
if grep -q "$SECRET_AWS" "$TMP/lk.out" "$TMP/lk.err"; then
    echo "check: leak lint echoed AWS canary value" >&2
    exit 1
fi
if grep -q "$SECRET_GH" "$TMP/lk.out" "$TMP/lk.err"; then
    echo "check: leak lint echoed GitHub canary value" >&2
    exit 1
fi

echo "check ok"
