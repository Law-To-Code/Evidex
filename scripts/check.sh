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

echo "check ok"
