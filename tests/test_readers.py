"""The code, infrastructure and template readers, and how their findings reach the questions."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest
import yaml

from evidex.cli import main
from evidex.discover.findings import UNRESOLVED_CALL
from evidex.discover.readers.forms import read_forms
from evidex.discover.readers.hcl import HclError, parse_hcl
from evidex.discover.readers.python_code import read_python
from evidex.discover.readers.terraform import read_terraform
from evidex.discover.run import discover
from evidex.inventory import validate_inventory
from evidex.scope import AnswerError, apply_answers, findings_to_confirm, questions

HIREFLOW = Path(__file__).resolve().parent.parent / "benchmark" / "hireflow"
DDL = str(HIREFLOW / "app" / "db" / "schema.sql")


def write(root: Path, name: str, text: str) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return path


# ---------------------------------------------------------------- HCL


def test_hcl_parses_blocks_lists_objects_and_heredocs():
    blocks = parse_hcl(
        textwrap.dedent(
            """
            # comment
            resource "aws_s3_bucket" "b" {
              bucket = "x-${var.env}"   // interpolation stays text
              tags   = { team = "hr", "cost" = 1, }
              list   = ["a", "b"]
              flag   = true
              policy = <<EOF
            {"Effect": "Allow"}
            EOF
              lifecycle_rule {
                expiration { days = 30 }
              }
            }
            """
        )
    )
    (b,) = blocks
    assert (b.type, b.labels, b.line) == ("resource", ["aws_s3_bucket", "b"], 3)
    assert b.get("tags") == {"team": "hr", "cost": 1}
    assert b.get("list") == ["a", "b"] and b.get("flag") is True
    assert '"Effect": "Allow"' in b.get("policy")
    assert b.children("lifecycle_rule")[0].children("expiration")[0].get("days") == 30


def test_hcl_reports_broken_files():
    with pytest.raises(HclError):
        parse_hcl('resource "a" {')


# ---------------------------------------------------------------- Terraform


def test_terraform_on_the_test_app():
    found = read_terraform(HIREFLOW / "infra")
    stores = {s.id: s for s in found.stores}
    assert stores["cv_bucket"].public is True and "public-read" in stores["cv_bucket"].notes["public"]
    assert stores["cv_bucket"].country == "DE"  # the provider block in database.tf covers the folder
    db = stores["hireflow_db"]
    assert (db.region, db.country, db.encryption_at_rest, db.public) == ("eu-central-1", "DE", True, False)


def test_terraform_policies_overrides_and_other_clouds(tmp_path):
    write(
        tmp_path,
        "main.tf",
        """
        variable "region" { default = "eu-west-1" }
        provider "aws" { region = var.region }
        resource "aws_s3_bucket" "open" { bucket = "o" }
        resource "aws_s3_bucket_policy" "open" {
          bucket = aws_s3_bucket.open.id
          policy = jsonencode({Statement = [{Effect = "Allow", Principal = "*", Action = "s3:GetObject"}]})
        }
        resource "aws_s3_bucket_lifecycle_configuration" "open" {
          bucket = aws_s3_bucket.open.id
          rule {
            status = "Enabled"
            expiration { days = 90 }
          }
        }
        resource "aws_s3_bucket" "closed" {
          bucket = "c"
          acl    = "public-read"
        }
        resource "aws_s3_bucket_public_access_block" "closed" {
          bucket                  = aws_s3_bucket.closed.id
          block_public_acls       = true
          block_public_policy     = true
          ignore_public_acls      = true
          restrict_public_buckets = true
        }
        resource "aws_db_instance" "plain" { engine = "mysql" }
        resource "google_storage_bucket" "g" {
          location = "EUROPE-WEST3"
          lifecycle_rule {
            action { type = "Delete" }
            condition { age = 30 }
          }
        }
        resource "google_storage_bucket_iam_member" "g" {
          bucket = google_storage_bucket.g.name
          member = "allUsers"
          role   = "roles/storage.objectViewer"
        }
        resource "azurerm_storage_account" "a" { location = "westeurope" }
        resource "azurerm_storage_container" "a" {
          storage_account_name  = azurerm_storage_account.a.name
          container_access_type = "blob"
        }
        """,
    )
    s = {x.id: x for x in read_terraform(tmp_path).stores}
    assert (s["open"].public, s["open"].ttl_days, s["open"].country) == (True, 90, "IE")
    assert s["open"].encryption_at_rest is True  # S3 default since January 2023
    assert s["closed"].public is False
    assert (s["plain"].encryption_at_rest, s["plain"].public) == (False, False)
    assert (s["g"].public, s["g"].ttl_days, s["g"].country) == (True, 30, "DE")
    assert (s["a"].public, s["a"].country) == (True, "NL")


# ---------------------------------------------------------------- Python code


def test_python_reader_on_the_test_app():
    found = read_python(HIREFLOW / "app", {"cv_files", "candidates"})
    flows = {f.id: f for f in found.flows}
    assert flows["cvparse.example"].host == "api.cvparse.example"
    assert "cv" in flows["cvparse.example"].fields
    decisions = {d.id: d for d in found.decisions}
    assert decisions["screening.screen"].human_review_step is False
    assert decisions["review_queue.shortlist"].human_review_step is None  # a person is involved
    (job,) = found.deletions
    assert (job.tables, job.after_days) == (["cv_files"], 183)


def test_python_reader_skips_internal_hosts_tests_and_unknown_urls(tmp_path):
    write(
        tmp_path,
        "svc.py",
        """
        import requests, httpx
        from urllib.parse import urljoin
        BASE = "https://hooks.vendor.example"
        def a(user):
            requests.get("http://localhost:8000/x")
            requests.post("http://10.0.0.4/y", json={"email": user.email})
            httpx.post(urljoin(BASE, "/in"), json={"email": user.email, "name": user.name})
            requests.post(settings.URL, data={"x": 1})
        """,
    )
    write(tmp_path, "tests/test_svc.py", 'import requests\nrequests.get("https://other.example/")\n')
    flows = read_python(tmp_path).flows
    assert [(f.id, sorted(f.fields)) for f in flows] == [("hooks.vendor.example", ["email", "name"])]


def test_python_reader_sees_sql_deletes(tmp_path):
    write(
        tmp_path,
        "jobs.py",
        """
        from datetime import timedelta
        KEEP = timedelta(days=30)
        def purge(db, now):
            db.execute("DELETE FROM interviews WHERE held_at < %s", (now - KEEP,))
        """,
    )
    (job,) = read_python(tmp_path, {"interviews"}).deletions
    assert (job.tables, job.after_days) == (["interviews"], 30)


def test_python_reader_follows_calls_across_files(tmp_path):
    write(
        tmp_path,
        "app/config.py",
        """
        import os
        PARSER_URL = os.getenv("PARSER_URL", "https://api.parser.example/v1")
        """,
    )
    write(
        tmp_path,
        "app/net.py",
        """
        import requests
        def send(url, payload):
            return requests.post(url, json=payload, timeout=5)
        """,
    )
    write(
        tmp_path,
        "app/jobs/upload.py",
        """
        from ..config import PARSER_URL
        from app.net import send
        def parse(candidate):
            return send(PARSER_URL, {"cv": candidate.cv, "email": candidate.email})
        def score(candidate):
            return send("https://scoring.vendor.example/score", {"name": candidate.name})
        def ping():
            return send("http://localhost:9000/health", {})
        """,
    )
    found = read_python(tmp_path)
    flows = {f.id: f for f in found.flows}
    assert sorted(flows) == ["parser.example", "scoring.vendor.example"]
    assert flows["parser.example"].host == "api.parser.example"
    assert sorted(flows["parser.example"].fields) == ["cv", "email"]
    # The flow points at the line in the caller, where the data and the address meet.
    assert flows["parser.example"].locator.endswith("upload.py:5")
    assert flows["scoring.vendor.example"].locator.endswith("upload.py:7")
    assert found.unresolved == []  # the localhost call is internal, not unknown


def test_python_reader_follows_client_classes_and_lists_unknown_addresses(tmp_path):
    write(
        tmp_path,
        "svc/settings.py",
        """
        class Settings:
            MAIL_API = "https://api.mailer.example"
        """,
    )
    write(
        tmp_path,
        "svc/mail.py",
        """
        import os
        import httpx
        import redis
        from svc.settings import Settings
        class Mailer:
            def __init__(self):
                self.client = httpx.Client(base_url=Settings.MAIL_API)
                self.cache = redis.Redis()
            def welcome(self, user):
                self.cache.get(user.id)
                return self.client.post("/send", json={"to": user.email})
        def hook(event):
            httpx.post(os.environ["HOOK_URL"], json={"id": event.id})
        """,
    )
    found = read_python(tmp_path)
    assert [(f.id, sorted(f.fields)) for f in found.flows] == [("mailer.example", ["email", "to"])]
    (line,) = found.unresolved
    assert "mail.py:14" in line and "environment variable" in line


def test_python_reader_follows_a_score_through_a_helper(tmp_path):
    write(
        tmp_path,
        "screen.py",
        """
        def passes(app):
            return app.score >= 0.7
        def screen(app):
            if not passes(app):
                app.status = "rejected"
        """,
    )
    (decision,) = read_python(tmp_path).decisions
    assert decision.human_review_step is False
    assert "passes()" in decision.score


def test_unknown_addresses_reach_the_recipients_question(tmp_path):
    write(
        tmp_path,
        "app/hook.py",
        """
        import os, requests
        def notify(app):
            requests.post(os.environ["ATS_URL"], json={"id": app.id})
        """,
    )
    inv, _ = discover("T", ddl=[DDL], code=[str(tmp_path / "app")], store="t_db")
    not_seen = inv["coverage"]["not_seen"]
    assert any(line.startswith(UNRESOLVED_CALL) and "hook.py:4" in line for line in not_seen)
    (q,) = [q for q in questions(inv) if q.id == "recipients"]
    assert "could not work out" in q.note and "hook.py:4" in q.note


# ---------------------------------------------------------------- templates


def test_form_reader_on_the_test_app():
    forms = {f.id: f for f in read_forms(HIREFLOW / "app" / "templates").forms}
    assert forms["apply"].notice_link is None and forms["apply"].page_complete
    assert [n for n, _ in forms["apply"].fields][:2] == ["first_name", "last_name"]
    assert forms["contact"].notice_link == "/privacy"


def test_form_reader_follows_layouts_and_marks_missing_ones(tmp_path):
    write(
        tmp_path,
        "base.html",
        '<footer><a href="/datenschutz">Datenschutz</a></footer>{% block body %}{% endblock %}',
    )
    write(
        tmp_path,
        "join.html",
        '{% extends "base.html" %}<form><input name="email"><input type="hidden" name="csrf"></form>',
    )
    write(tmp_path, "lost.html", '{% extends "missing.html" %}<form id="lost"><input name="email"></form>')
    forms = {f.id: f for f in read_forms(tmp_path).forms}
    assert forms["join"].notice_link == "/datenschutz"
    assert [n for n, _ in forms["join"].fields] == ["email"]
    assert forms["lost"].notice_link is None and not forms["lost"].page_complete


# ---------------------------------------------------------------- inventory and questions


def _hireflow():
    inv, _ = discover(
        "HireFlow",
        ddl=[DDL],
        code=[str(HIREFLOW / "app")],
        iac=[str(HIREFLOW / "infra")],
        ui=[str(HIREFLOW / "app" / "templates")],
        store="hireflow_db",
    )
    validate_inventory(inv)
    return inv


def _answer(inv, answers):
    out = apply_answers(
        inv, {"answered_by": "Owner", "answered_on": "2026-12-14", "answers": answers}, "a.yaml"
    )
    validate_inventory(out)
    return out


def test_readers_fill_the_inventory_without_confirming_anything():
    inv = _hireflow()
    db = next(s for s in inv["stores"] if s["id"] == "hireflow_db")
    assert db["country"] == "DE" and "database.tf" in db["found_fields"]["encryption_at_rest"]
    bucket = next(s for s in inv["stores"] if s["id"] == "cv_bucket")
    assert bucket["holds_personal_data"] is None and bucket["provenance"]["source"] == "iac"
    items = inv["flows"] + inv["automated_decisions"] + inv["deletion_jobs"] + inv["collection_points"]
    assert items and all(x["provenance"]["confirmed_by"] is None for x in items)
    assert "iac-terraform" in inv["coverage"]["collectors_run"]
    ids = {q.id for q in questions(inv)}
    # the database is fully described by its Terraform file, so it is not asked again
    assert "store.hireflow_db" not in ids
    assert {"store.cv_bucket", "flow.cvparse.example", "decision.screening.screen", "confirm_findings"} <= ids


def test_confirm_findings_lists_and_confirms_everything():
    inv = _hireflow()
    lines = findings_to_confirm(inv)
    assert any(line.startswith("form:apply:") for line in lines)
    out = _answer(inv, {"confirm_findings": "none"})
    assert all(x["provenance"]["confirmed_by"] for x in out["flows"] + out["collection_points"])
    assert findings_to_confirm(out) == []
    assert "confirm_findings" not in {q.id for q in questions(out)}


def test_rejecting_findings():
    inv = _hireflow()
    out = _answer(
        inv,
        {"confirm_findings": {"reject": ["store:cv_bucket", "flow:cvparse.example", "store:hireflow_db"]}},
    )
    assert "cv_bucket" not in {s["id"] for s in out["stores"]}  # known only from the reader
    db = next(s for s in out["stores"] if s["id"] == "hireflow_db")
    assert db.get("country") is None and db.get("encryption_at_rest") is None  # unknown again, never "false"
    assert "cvparse.example" not in {f["id"] for f in out["flows"]}
    # a store the owner has described stays, with the reader's facts unknown again
    out = _answer(
        inv,
        {
            "store.cv_bucket": {"data_categories": ["cv_document"]},
            "confirm_findings": {"reject": ["store:cv_bucket"]},
        },
    )
    bucket = next(s for s in out["stores"] if s["id"] == "cv_bucket")
    assert bucket.get("public") is None and bucket["holds_personal_data"] is True
    with pytest.raises(AnswerError, match="unknown items"):
        _answer(inv, {"confirm_findings": {"reject": ["flow:nowhere"]}})


def test_answers_fill_what_the_readers_could_not_see():
    inv = _hireflow()
    out = _answer(
        inv,
        {
            "flow.cvparse.example": {"destination_country": "IN", "mechanism": None},
            "decision.screening.screen": {
                "significant_effect": True,
                "contest_channel": False,
                "exception_claimed": None,
            },
            "store.cv_bucket": {"country": "DE", "data_categories": ["cv_document"]},
        },
    )
    ids = {q.id for q in questions(out)}
    assert not {"flow.cvparse.example", "decision.screening.screen", "store.cv_bucket"} & ids
    with pytest.raises(AnswerError, match="no such flow"):
        _answer(inv, {"flow.nowhere": {"destination_country": "IN"}})


def test_cli_discover_with_readers(tmp_path, capsys):
    out, qs = tmp_path / "inv.yaml", tmp_path / "q.yaml"
    args = [
        "discover",
        "--name",
        "HireFlow",
        "--ddl",
        DDL,
        "--code",
        str(HIREFLOW / "app"),
        "--iac",
        str(HIREFLOW / "infra"),
        "--ui",
        str(HIREFLOW / "app" / "templates"),
        "--store",
        "hireflow_db",
        "-o",
        str(out),
        "--questions",
        str(qs),
    ]
    assert main(args) == 0, capsys.readouterr().err
    text = capsys.readouterr().out
    assert (
        "in the files: 2 outside service(s), 2 automated decision(s), 1 deletion job(s), 2 form(s); "
        "none confirmed yet" in text
    )
    assert main(["validate", "inventory", str(out)]) == 0
    doc = yaml.safe_load(qs.read_text())
    assert all("example_answer" in q for q in doc["questions"])
    answers = tmp_path / "answers.yaml"
    answers.write_text(
        yaml.safe_dump(
            {
                "answered_by": "Test owner",
                "answered_on": "2026-12-14",
                "answers": {"confirm_findings": "none"},
            }
        )
    )
    assert main([*args, "--answers", str(answers)]) == 0, capsys.readouterr().err
    assert "; all confirmed" in capsys.readouterr().out


# ---------------------------------------------------------------- rules on reader facts


def test_rules_on_unconfirmed_reader_facts(opa):
    from evidex.eval import evaluate
    from evidex.packs import load_pack

    pack_path = HIREFLOW.parent.parent / "packs" / "eu-gdpr.yaml"
    inv = _answer(
        _hireflow(),
        {"org.establishments": [{"country": "DE", "role": "head_office"}], "org.role": "controller"},
    )
    report = evaluate(inv, [(load_pack(pack_path), pack_path)], opa=opa)
    rows = {f["rule_id"]: f for f in report["findings"]}
    # Nobody has said what the public bucket holds: the rule looks at it, but cannot fail on it.
    a32 = rows["eu-gdpr/A32"]
    assert a32["result"] == "needs_review"
    assert any(
        "Anyone can read cv_bucket without signing in. It is not known whether it holds personal data." in r
        for r in a32["review_reasons"]
    )
    # The form without a privacy link raises the notice gap, but nobody confirmed it yet.
    a13 = rows["eu-gdpr/A13"]
    assert a13["result"] == "needs_review" and "These form pages have no link to it: apply" in a13["gap"]
    # Confirmed, the same form fails the rule.
    report = evaluate(
        _answer(inv, {"confirm_findings": "none"}), [(load_pack(pack_path), pack_path)], opa=opa
    )
    a13 = next(f for f in report["findings"] if f["rule_id"] == "eu-gdpr/A13")
    assert a13["result"] == "failed"
