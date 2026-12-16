"""Discovery: collectors, classifier, value detectors, questions and answers."""

import sqlite3

import pytest
import yaml

from evidex.cli import main
from evidex.core import data_categories, obligation_types
from evidex.discover import Column
from evidex.discover.classify import by_name
from evidex.discover.detect import PatternDetector, PresidioDetector
from evidex.discover.models import read_models
from evidex.discover.run import discover
from evidex.discover.sql_ddl import read_ddl
from evidex.discover.sqlite import read_sqlite
from evidex.inventory import validate_inventory
from evidex.scope import AnswerError, apply_answers, questions

DDL = "tests/fixtures/discover/hr_schema.sql"
MODELS = "tests/fixtures/discover/models.py"
ANSWERS = "tests/fixtures/discover/answers.yaml"


@pytest.fixture(autouse=True)
def _in_root(root, monkeypatch):
    monkeypatch.chdir(root)


def cats_of(inv):
    return {c["id"]: c for c in inv["data_categories"]}


def col(name, table="t"):
    return Column(table, name, "text", "x:1", "schema", "sql-ddl", "s")


# ---------------------------------------------------------------- collectors


def test_ddl_reader_finds_columns_with_lines_and_skips_constraints():
    found = read_ddl(DDL)
    names = {(c.table, c.name) for c in found.columns}
    assert ("candidates", "lastName") in names  # quoted identifier
    assert ("health_declarations", "medical_notes") in names  # backtick quoting
    assert ("candidates", "background_check_result") in names  # ALTER TABLE ... ADD COLUMN
    assert ("candidates", "tax_id") in names  # ALTER TABLE ... ADD
    assert not {n for _, n in names} & {"CONSTRAINT", "FOREIGN", "PRIMARY", "uq_national"}
    email = next(c for c in found.columns if c.name == "email")
    assert email.locator == f"{DDL}:6"
    assert email.type == "varchar(255)"


def test_ddl_reader_ignores_comments_and_strings(tmp_path):
    sql = tmp_path / "x.sql"
    sql.write_text(
        "-- CREATE TABLE ghost (email TEXT);\n"
        "CREATE TABLE t (note TEXT DEFAULT 'a, CREATE TABLE fake (phone TEXT)',\n"
        "  /* passport TEXT, */ x INT);\n"
    )
    found = read_ddl(sql)
    assert [(c.table, c.name) for c in found.columns] == [("t", "note"), ("t", "x")]


def test_model_reader_reads_sqlalchemy_and_django():
    found = read_models(MODELS)
    got = {(c.table, c.name) for c in found.columns}
    assert {("interviewers", "full_name"), ("interviewers", "ip_address")} <= got
    assert ("candidate_references", "religion") in got  # Django Meta.db_table
    assert not any(c.name == "__tablename__" for c in found.columns)
    assert all(c.source == "code" for c in found.columns)


def make_db(path):
    con = sqlite3.connect(path)
    con.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, contact TEXT, memo TEXT, joined TEXT, n INTEGER)"
    )
    rows = [
        ("an@example.com", "card 4111 1111 1111 1111", "2024-03-01 10:22:33", 1),
        ("+49 30 1234 5678", "IBAN DE89 3704 0044 0532 0130 00", "2024-03-02", 2),
        ("bo@example.org", "nothing here", "2024-03-03 08:00:00", 3),
    ]
    con.executemany("INSERT INTO users (contact, memo, joined, n) VALUES (?, ?, ?, ?)", rows)
    con.commit()
    con.close()


def test_sqlite_reads_schema_without_sampling_by_default(tmp_path):
    db = tmp_path / "app.db"
    make_db(db)
    found = read_sqlite(db)
    assert {c.name for c in found.columns} == {"id", "contact", "memo", "joined", "n"}
    assert found.sampled == {} and found.entity_hits == {}


def test_sqlite_sampling_keeps_counts_never_values(tmp_path):
    db = tmp_path / "app.db"
    make_db(db)
    found = read_sqlite(db, sample=10, detector=PatternDetector())
    assert ("users", "id") not in found.sampled  # integer key not sampled
    assert found.entity_hits[("users", "contact")] == {"EMAIL_ADDRESS": 2, "PHONE_NUMBER": 1}
    assert found.entity_hits[("users", "memo")] == {"CREDIT_CARD": 1, "IBAN_CODE": 1}
    assert ("users", "joined") not in found.entity_hits  # timestamps are not phone numbers
    assert ("users", "n") not in found.sampled  # integer column not sampled


def test_sampled_values_never_reach_the_inventory(tmp_path):
    db = tmp_path / "app.db"
    make_db(db)
    inv, _ = discover("App", sqlite=[str(db)], sample=10)
    text = yaml.safe_dump(inv)
    for secret in ("an@example.com", "4111", "DE89", "912 345"):
        assert secret not in text
    cats = cats_of(inv)
    assert cats["financial"]["evidence"][0]["collector"] == "sqlite+values"
    assert any(e["confidence"] == "high" for e in cats["contact_details"]["evidence"])
    assert "values:patterns" in inv["coverage"]["collectors_run"]


def test_sqlite_is_opened_read_only(tmp_path):
    db = tmp_path / "app.db"
    make_db(db)
    before = db.read_bytes()
    read_sqlite(db, sample=5, detector=PatternDetector())
    assert db.read_bytes() == before


# ---------------------------------------------------------------- classifier


@pytest.mark.parametrize(
    ("name", "table", "expected"),
    [
        ("tax_id", "t", {"government_id"}),  # longest match wins over "tax"
        ("contact_name", "t", {"name"}),
        ("dateOfBirth", "t", {"date_of_birth"}),
        ("name", "candidates", {"name"}),
        ("name", "jobs", set()),
        ("page_count", "t", set()),  # "age" is not a token of "page"
        ("zip", "t", {"contact_details"}),
        ("status", "t", set()),
    ],
)
def test_names_map_to_categories(name, table, expected):
    assert {c for c, _ in by_name(col(name, table))} == expected


def test_generic_words_are_low_confidence():
    assert by_name(col("notes")) == [("interview_notes", "low")]
    assert by_name(col("interview_notes")) == [("interview_notes", "medium")]


def test_catalogue_is_law_neutral(root):
    text = (root / "src" / "evidex" / "core" / "data_categories.yaml").read_text()
    body = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    import re

    assert not re.search(r"\b(GDPR|Art\.?|Article|sensitive|special)\b", body)
    assert len(data_categories()) >= 25


# ---------------------------------------------------------------- inventory, questions, answers


def test_discover_builds_a_valid_inventory_with_evidence():
    inv, open_qs = discover("HireFlow", ddl=[DDL], models=[MODELS], scanned_on="2026-12-14")
    validate_inventory(inv)
    cats = cats_of(inv)
    expected = {"name", "contact_details", "date_of_birth", "government_id", "health"}
    expected |= {"criminal_record", "cv_document", "assessment_result", "religion_or_belief"}
    assert expected <= set(cats)
    for cat in inv["data_categories"]:
        for e in cat["evidence"]:
            assert e["confirmed_by"] is None  # leads, not findings
            assert e["confidence"] in {"medium", "low"}  # names alone never give high
    assert "applications.status" in inv["coverage"]["unclassified_columns"]
    assert any("no samples were read" in s for s in inv["coverage"]["not_seen"])
    assert inv["coverage"]["open_questions"] == [q.id for q in open_qs]


def test_questions_are_few_law_neutral_and_feed_core_types():
    inv, open_qs = discover("HireFlow", ddl=[DDL], models=[MODELS])
    assert len(open_qs) <= 15
    known = obligation_types()
    import re

    for q in open_qs:
        assert set(q.feeds) <= set(known), q.id
        assert q.text.endswith("?"), q.id
        assert not re.search(r"\b(GDPR|Art\.?|Article|lawful basis)\b", q.text), q.id


def test_answers_become_confirmed_facts_and_close_questions():
    before, _ = discover("HireFlow", ddl=[DDL], models=[MODELS])
    inv, open_qs = discover("HireFlow", ddl=[DDL], models=[MODELS], answers=[ANSWERS])
    validate_inventory(inv)
    assert inv["organisation"]["establishments"] == [{"country": "US", "role": "head_office"}]
    assert inv["organisation"]["answered"] == {"by": "Test DPO", "on": "2026-12-14"}
    store = next(s for s in inv["stores"] if s["id"] == "hr_schema")
    assert store["encryption_at_rest"] is True and store["confirmed"]["source"] == "user_answer"
    cv = cats_of(inv)["cv_document"]
    assert cv["retention"]["provenance"]["confirmed_by"] == "Test DPO (2026-12-14)"
    assert inv["flows"][0]["provenance"]["locator"] == "answers.yaml#recipients"
    # the rejected guess is gone; the real interview notes column stays, now confirmed
    notes = cats_of(inv)["interview_notes"]["evidence"]
    assert [e["locator"] for e in notes] == [f"{DDL}:24 (applications.interview_notes)"]
    assert notes[0]["confirmed_by"] == "Test DPO (2026-12-14)"
    closed = set(before["coverage"]["open_questions"]) - set(inv["coverage"]["open_questions"])
    assert {
        "org.establishments",
        "org.role",
        "recipients",
        "automated_decisions",
        "confirm_categories",
    } <= closed
    assert "retention" in inv["coverage"]["open_questions"]  # other categories still have no period


def test_answers_need_who_and_when():
    inv, _ = discover("HireFlow", ddl=[DDL])
    with pytest.raises(AnswerError, match="answered_by"):
        apply_answers(inv, {"answers": {"org.role": "controller"}}, "a.yaml")


def test_unknown_answer_ids_are_rejected():
    inv, _ = discover("HireFlow", ddl=[DDL])
    with pytest.raises(AnswerError, match="unknown question"):
        apply_answers(
            inv, {"answered_by": "x", "answered_on": "2026-12-14", "answers": {"org.size": 3}}, "a.yaml"
        )


def test_a_collector_can_add_but_never_clear():
    """Running a second source that sees nothing new never removes a category found by the first."""
    one, _ = discover("HireFlow", ddl=[DDL], store="db")
    both, _ = discover("HireFlow", ddl=[DDL], models=[MODELS], store="db")
    assert set(cats_of(one)) <= set(cats_of(both))
    assert [s["id"] for s in both["stores"]] == ["db"]
    assert len(questions(both)) == len(both["coverage"]["open_questions"])


def test_presidio_adapter_maps_results():
    class FakeResult:
        def __init__(self, entity_type, score):
            self.entity_type, self.score = entity_type, score

    class FakeEngine:
        def analyze(self, text, language):
            return [FakeResult("PERSON", 0.85), FakeResult("LOCATION", 0.2)] if "Nguyen" in text else []

    det = PresidioDetector(engine=FakeEngine())
    assert det.analyze(["Nguyen Van A", "n/a"]) == {"PERSON": 1}


# ---------------------------------------------------------------- command line


def test_cli_discover_writes_inventory_and_questions(tmp_path, capsys):
    out, qs = tmp_path / "inv.yaml", tmp_path / "q.yaml"
    code = main(
        [
            "discover",
            "--name",
            "HireFlow",
            "--ddl",
            DDL,
            "--answers",
            ANSWERS,
            "-o",
            str(out),
            "--questions",
            str(qs),
        ]
    )
    assert code == 0, capsys.readouterr().err
    assert main(["validate", "inventory", str(out)]) == 0
    doc = yaml.safe_load(qs.read_text())
    assert doc["questions"] and all("example_answer" in q for q in doc["questions"])


def test_cli_discover_needs_a_source(capsys):
    assert main(["discover", "--name", "X"]) == 1
    assert "at least one" in capsys.readouterr().err


def _answer(inv, answers):
    return apply_answers(inv, {"answered_by": "x", "answered_on": "2026-12-14", "answers": answers}, "a.yaml")


def test_notice_question_lists_the_core_items():
    from evidex.core import notice_items

    _, open_qs = discover("HireFlow", ddl=[DDL])
    q = next(q for q in open_qs if q.id == "notice")
    assert all(item in q.note for item in notice_items())


def test_notice_answer_becomes_a_confirmed_document():
    inv, _ = discover("HireFlow", ddl=[DDL])
    notice = {
        "path_or_url": "https://example.com/privacy",
        "shown_before_submit": True,
        "items_present": ["recipients"],
    }
    inv = _answer(inv, {"notice": notice})
    validate_inventory(inv)
    doc = inv["documents"][0]
    assert doc["kind"] == "notice" and doc["items_present"] == ["recipients"]
    assert doc["provenance"]["confirmed_by"] == "x (2026-12-14)"
    assert "notice" not in [q.id for q in questions(inv)]


def test_notice_answer_none_records_no_notice():
    inv, _ = discover("HireFlow", ddl=[DDL])
    inv = _answer(inv, {"notice": "none"})
    assert "documents" not in inv and "notice" in inv["coverage"]["answered"]


def test_notice_answer_rejects_unknown_items():
    inv, _ = discover("HireFlow", ddl=[DDL])
    with pytest.raises(AnswerError, match="unknown items"):
        _answer(inv, {"notice": {"items_present": ["privacy_stuff"]}})


def test_store_answer_records_public_access():
    inv, _ = discover("HireFlow", ddl=[DDL])
    inv = _answer(inv, {"store.hr_schema": {"country": "DE", "public": False}})
    assert next(s for s in inv["stores"] if s["id"] == "hr_schema")["public"] is False


def test_other_stores_answer_adds_a_confirmed_store_linked_to_its_data():
    inv, _ = discover("HireFlow", ddl=[DDL])
    store = {
        "id": "cv_bucket",
        "type": "object_store",
        "country": "DE",
        "public": True,
        "data_categories": ["cv_document"],
    }
    inv = _answer(inv, {"other_stores": [store]})
    validate_inventory(inv)
    added = next(s for s in inv["stores"] if s["id"] == "cv_bucket")
    assert added["public"] is True and added["confirmed"]["confirmed_by"] == "x (2026-12-14)"
    assert "cv_bucket" in next(c for c in inv["data_categories"] if c["id"] == "cv_document")["stores"]


def test_other_stores_answer_rejects_unknown_data_and_duplicate_ids():
    inv, _ = discover("HireFlow", ddl=[DDL])
    with pytest.raises(AnswerError, match="no data category"):
        _answer(inv, {"other_stores": [{"id": "b", "data_categories": ["shoe_size"]}]})
    with pytest.raises(AnswerError, match="new id"):
        _answer(inv, {"other_stores": [{"id": "hr_schema"}]})
