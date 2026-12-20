"""`evidex demo`: run the whole tool once on HireFlow, the made-up recruitment app in benchmark/.

HireFlow has five planted GDPR problems. The demo reads its files, fills in the answers its
(made-up) data protection officer gave, runs the GDPR rules and writes the report, so a new
user sees every step and its output in one command.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from evidex._files import dump_yaml
from evidex.setup import SetupError, default_pack, hireflow_dir

DEMO_CASE = "as-read"


def run_demo(out: str | Path, opa: str | None = None, say: Callable[[str], None] = print) -> Path:
    """Write the demo's files to `out` and return the path of the HTML report."""
    import datetime as dt

    from evidex.bench import case_answers, load_benchmark
    from evidex.discover.run import discover
    from evidex.eval import evaluate, find_opa
    from evidex.packs import load_pack
    from evidex.report.html import render_html
    from evidex.scope import questions_document

    folder, pack_path = hireflow_dir(), default_pack()
    if folder is None or pack_path is None:
        raise SetupError(
            "The demo needs the example app and the GDPR rule pack, which come with Evidex. "
            "They are missing from this install: reinstall Evidex."
        )
    binary = find_opa(opa)
    bench = load_benchmark(folder)
    case = next(c for c in bench["cases"] if c["id"] == DEMO_CASE)
    run_date = dt.date.fromisoformat(str(bench["run_date"]))
    src = bench["sources"]

    def paths(key: str) -> list[str]:
        return [str(folder / p) for p in src.get(key, [])]

    sources = {
        "ddl": paths("ddl"),
        "code": paths("code"),
        "iac": paths("iac"),
        "ui": paths("ui"),
        "store": src.get("store"),
        "scanned_on": run_date.isoformat(),
        "version": str(bench["system"].get("version") or ""),
    }
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    name = bench["system"]["name"]

    say(f"Step 1 of 3: reading {name}'s database plan, code, cloud settings and web pages")
    draft, questions = discover(name, **sources)
    _write_yaml(out / "draft-inventory.yaml", draft)
    _write_yaml(out / "questions.yaml", questions_document(questions))
    found = {
        "kinds of personal data": len(draft["data_categories"]),
        "outside services": len(draft.get("flows", [])),
        "automated decisions": len(draft.get("automated_decisions", [])),
        "forms": len(draft.get("collection_points", [])),
    }
    say("  Found " + ", ".join(f"{n} {what}" for what, n in found.items()) + ".")
    say(f"  {len(questions)} questions are left that only a person at the company can answer.")

    say("Step 2 of 3: adding the answers from HireFlow's data protection officer (made up)")
    answers = out / "answers.yaml"
    answers.write_text(
        "# Made-up answers for the HireFlow demo. On your own system, a person at your company\n"
        "# answers the questions in questions.yaml in a file like this one.\n"
        + dump_yaml(case_answers(bench, case), sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    inv, left = discover(name, answers=[str(answers)], **sources)
    _write_yaml(out / "inventory.yaml", inv)
    say(f"  {len(left)} questions are still open.")

    say("Step 3 of 3: checking the system against the GDPR rules")
    report = evaluate(inv, [(load_pack(pack_path), str(pack_path))], on=run_date, opa=binary)
    (out / "report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    html = out / "report.html"
    html.write_text(render_html(report), encoding="utf-8")
    for c in report["summary_by_law"].values():
        say(
            f"  Rules failed: {c['failed']}. Need a person to review: {c['needs_review']}. "
            f"Passed: {c['passed']}. Do not apply: {c['not_applicable']}."
        )
    say("")
    say(f"Done. Open {html} in your web browser to read the report.")
    say("To run the same steps yourself, see 'Run the same steps yourself' in docs/quickstart.md.")
    return html


def _write_yaml(path: Path, doc: object) -> None:
    path.write_text(dump_yaml(doc, sort_keys=False, allow_unicode=True, width=100), encoding="utf-8")
