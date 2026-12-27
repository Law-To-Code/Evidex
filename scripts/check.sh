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

# Also check unsigned bundle with realistic Lexproof release.json (no literal release_id field)
mkdir -p "$TMP/b4a-lp-bundle"
cp -R "$TMP/b4a-bundle/." "$TMP/b4a-lp-bundle/"
rm -f "$TMP/b4a-lp-bundle/manifest.sig"
mkdir -p "$TMP/b4a-lp-bundle/lexproof"
printf '{"pack":"eu-gdpr","version":"1"}\n' > "$TMP/b4a-lp-bundle/lexproof/release.json"
"$PY" - "$TMP/b4a-lp-bundle" <<'PY'
import hashlib, json, pathlib, sys
from evidex._canon import canonical_bytes
root = pathlib.Path(sys.argv[1])
rel = root / "lexproof" / "release.json"
sha = "sha256:" + hashlib.sha256(rel.read_bytes()).hexdigest()
rel_doc = json.loads(rel.read_text())
body = {k: v for k, v in rel_doc.items() if k != "signature"}
rel_id = hashlib.sha256(canonical_bytes(body)).hexdigest()
m = json.loads((root / "manifest.json").read_text())
m.pop("signature", None)
m["files"].append({"role": "lexproof", "name": "lexproof/release.json", "sha256": sha})
m["lexproof"] = {"dir": "lexproof", "release_id": rel_id}
(root / "manifest.json").write_text(json.dumps(m, indent=2))
PY
run_evidex verify --require-lexproof "$TMP/b4a-lp-bundle" | grep -q "external Lexproof verifier did NOT run"

echo "check ok"
