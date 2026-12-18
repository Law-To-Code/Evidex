"""Checked explanations: every sentence cites the pack's quote word for word, in any script."""

from __future__ import annotations

import copy
import unicodedata
from pathlib import Path

import pytest
import yaml
from _reports import recount, row, sample_report

from evidex._records import RecordError
from evidex.cli import main
from evidex.explain import (
    apply_explanations,
    check_file,
    normalise,
    problems,
    read_explanation,
    sentence_count,
)
from evidex.packs import load_pack
from evidex.report import validate_report
from evidex.report.html import render_html

ROOT = Path(__file__).resolve().parent.parent
GDPR = ROOT / "packs" / "eu-gdpr.yaml"

# Test text only, made up for these tests in the style of a law; not a quote of any real law.
VI_QUOTE = "Bên kiểm soát dữ liệu phải thông báo cho chủ thể dữ liệu về mục đích xử lý trước khi thu thập."
KM_QUOTE = "អ្នកគ្រប់គ្រងទិន្នន័យត្រូវជូនដំណឹងដល់ម្ចាស់ទិន្នន័យអំពីគោលបំណងនៃការដំណើរការ។"
TEST_PACK = {
    "pack": {"id": "test-sea"},
    "rules": [
        {
            "id": "test-sea/VI-1",
            "citation": {"article": "13", "quotes": [{"ref": "13(1)", "text": VI_QUOTE}]},
        },
        {"id": "test-sea/KM-1", "citation": {"article": "20", "clause": "1", "quote": KM_QUOTE}},
        {"id": "test-sea/NONE", "citation": {"article": "1"}},
    ],
}


def doc(rule, claims, language="en"):
    return {
        "evidex_explanation": 1,
        "rule": rule,
        "language": language,
        "written_by": "Test",
        "claims": claims,
    }


def claim(text, *cites):
    return {"text": text, "cites": [{"ref": r, "quote": q} for r, q in cites]}


def write(tmp_path, d, name="x.yaml"):
    p = tmp_path / name
    p.write_text(yaml.safe_dump(d, allow_unicode=True), encoding="utf-8")
    return p


@pytest.fixture(scope="module")
def gdpr():
    return load_pack(GDPR)


def test_an_english_explanation_citing_the_gdpr_pack_passes(gdpr):
    d = doc(
        "eu-gdpr/A13",
        [
            claim(
                "When you collect data from a person, you must tell them why you will use it.",
                ("13(1)(c)", "the purposes of the processing for which the personal data are intended"),
            ),
            claim(
                "You must also say who will receive it, if anyone.",
                ("13(1)(e)", "the recipients or categories of recipients of the personal data, if any;"),
            ),
        ],
    )
    assert problems(d, gdpr) == []


def test_words_not_in_the_quote_are_refused(gdpr):
    d = doc(
        "eu-gdpr/A13",
        [claim("You must tell them.", ("13(1)(c)", "the purposes of processing personal data"))],
    )
    assert any("not in the pack's quote" in p for p in problems(d, gdpr))


def test_a_quote_from_another_paragraph_is_refused(gdpr):
    d = doc(
        "eu-gdpr/A13",
        [claim("Say who receives it.", ("13(1)(c)", "the recipients or categories of recipients"))],
    )
    assert any("not in the pack's quote of 13(1)(c)" in p for p in problems(d, gdpr))


def test_an_unknown_ref_is_refused_and_the_known_ones_named(gdpr):
    d = doc("eu-gdpr/A13", [claim("Say it.", ("13(9)", "the purposes of the processing"))])
    found = problems(d, gdpr)
    assert any("no quote for '13(9)'" in p and "13(1)(c)" in p for p in found)


def test_each_claim_is_one_sentence_and_cites_something(gdpr):
    q = ("13(1)(c)", "the purposes of the processing for which the personal data are intended")
    d = doc("eu-gdpr/A13", [claim("Tell them why. Then tell them who.", q), claim("No cite here.")])
    found = problems(d, gdpr)
    assert any("claims[0]: must be one sentence" in p for p in found)
    assert any("claims[1]: cites nothing" in p for p in found)


def test_left_out_words_and_tiny_quotes_are_refused(gdpr):
    d = doc(
        "eu-gdpr/A13",
        [
            claim("Tell them.", ("13(1)(c)", "the purposes [...] intended")),
            claim("Tell them.", ("13(1)(c)", "the purposes")),
        ],
    )
    found = problems(d, gdpr)
    assert any("may not leave words out" in p for p in found)
    assert any("too short" in p for p in found)


def test_a_single_quote_is_cited_by_article_or_article_and_clause(gdpr):
    q = "kept in a form which permits identification of data subjects for no longer than is necessary"
    for ref in ("5", "5(1)(e)"):
        assert (
            problems(doc("eu-gdpr/A5-1-e", [claim("Keep data only as long as needed.", (ref, q))]), gdpr)
            == []
        )


def test_a_rule_not_in_the_pack_or_without_quotes_is_refused(gdpr):
    assert "not in the rule pack" in problems(doc("eu-gdpr/A99", [claim("x.")]), gdpr)[0]
    assert "quotes no text" in problems(doc("test-sea/NONE", [claim("x.")]), TEST_PACK)[0]


def test_vietnamese_typed_decomposed_matches_the_pack():
    nfd_text = unicodedata.normalize("NFD", "Bên kiểm soát phải cho biết mục đích trước khi thu thập.")
    nfd_quote = unicodedata.normalize("NFD", "phải thông báo cho chủ thể dữ liệu về mục đích xử lý")
    assert nfd_quote != unicodedata.normalize("NFC", nfd_quote)
    d = doc("test-sea/VI-1", [claim(nfd_text, ("13(1)", nfd_quote))], language="vi")
    assert problems(d, TEST_PACK) == []


def test_vietnamese_with_a_changed_tone_mark_is_refused():
    # "thong bao" with a different mark on one letter is a different word.
    d = doc(
        "test-sea/VI-1",
        [claim("Phải báo trước.", ("13(1)", "phải thông bảo cho chủ thể dữ liệu"))],
        language="vi",
    )
    assert any("not in the pack's quote" in p for p in problems(d, TEST_PACK))


def test_khmer_with_zero_width_spaces_matches_and_khan_ends_a_sentence():
    with_zwsp = "\u200b".join(["អ្នកគ្រប់គ្រងទិន្នន័យ", "ត្រូវជូនដំណឹង", "ដល់ម្ចាស់ទិន្នន័យ"])
    ok = doc("test-sea/KM-1", [claim("ត្រូវប្រាប់ម្ចាស់ទិន្នន័យ។", ("20(1)", with_zwsp))], language="km")
    assert problems(ok, TEST_PACK) == []
    two = doc("test-sea/KM-1", [claim("ត្រូវប្រាប់។ ហើយត្រូវលុប។", ("20", with_zwsp))], language="km")
    assert any("must be one sentence" in p for p in problems(two, TEST_PACK))
    no_space = doc("test-sea/KM-1", [claim("ត្រូវប្រាប់។ហើយត្រូវលុប។", ("20", with_zwsp))], language="km")
    assert any("must be one sentence" in p for p in problems(no_space, TEST_PACK))


def test_khmer_joiners_are_kept_so_a_changed_word_does_not_match():
    changed = "អ្នកគ្រប់គ្រង\u200dទិន្នន័យ"  # a zero-width joiner inside the word changes how it is read
    d = doc("test-sea/KM-1", [claim("ត្រូវប្រាប់។", ("20", changed))], language="km")
    assert any("not in the pack's quote" in p for p in problems(d, TEST_PACK))


@pytest.mark.parametrize(
    ("text", "n"),
    [
        ("One sentence.", 1),
        ("See Art. 13 of the law.", 1),
        ("Version 5.1 applies.", 1),
        ("e.g. this one.", 1),
        ("Two. Sentences.", 2),
        ("Why? Because.", 2),
        ("你好。再见。", 2),
        ("No full stop at the end", 1),
    ],
)
def test_sentence_count(text, n):
    assert sentence_count(text) == n


def test_normalise_collapses_space_and_drops_only_breaking_marks():
    assert normalise("a \u00a0\n b\u200bc\ufeff") == "a bc"
    assert "\u200c" in normalise("a\u200cb")


def test_the_file_shape_is_checked(tmp_path):
    with pytest.raises(RecordError, match="language"):
        read_explanation(write(tmp_path, doc("eu-gdpr/A13", [claim("x.")], language="Vietnamese")))
    bad = doc("eu-gdpr/A13", [claim("x.")])
    bad["model_temperature"] = 0
    with pytest.raises(RecordError, match="unknown key"):
        read_explanation(write(tmp_path, bad))
    with pytest.raises(RecordError, match="at least one claim"):
        read_explanation(write(tmp_path, doc("eu-gdpr/A13", [])))


def test_a_checked_explanation_shows_under_its_row_and_never_changes_the_result(tmp_path, gdpr):
    q = ("13(1)(c)", "the purposes of the processing for which the personal data are intended")
    path = write(tmp_path, doc("eu-gdpr/A13", [claim("Tell people why you use their data.", q)]))
    r = sample_report()
    before = copy.deepcopy(r["summary_by_law"])
    result = row(r, "eu-gdpr/A13")["result"]
    apply_explanations(r, [check_file(path, gdpr)])
    validate_report(recount(r))
    assert r["summary_by_law"] == before and row(r, "eu-gdpr/A13")["result"] == result
    html = render_html(r)
    assert "Explanation by Test" in html and "A lawyer has not checked" in html
    assert "Tell people why you use their data." in html


def test_check_file_refuses_with_every_problem(tmp_path, gdpr):
    path = write(tmp_path, doc("eu-gdpr/A13", [claim("One. Two.", ("13(1)(c)", "not the law at all here"))]))
    with pytest.raises(RecordError) as exc:
        check_file(path, gdpr)
    assert "one sentence" in str(exc.value) and "not in the pack's quote" in str(exc.value)


def test_the_explain_command(tmp_path, capsys):
    q = ("13(1)(c)", "the purposes of the processing for which the personal data are intended")
    good = write(tmp_path, doc("eu-gdpr/A13", [claim("Tell people why.", q)]), "good.yaml")
    bad = write(
        tmp_path,
        doc("eu-gdpr/A13", [claim("Tell people why.", ("13(1)(c)", "made up words here"))]),
        "bad.yaml",
    )
    assert main(["explain", str(good), "--pack", str(GDPR)]) == 0
    assert "a lawyer still has to judge" in capsys.readouterr().out
    assert main(["explain", str(bad), "--pack", str(GDPR)]) == 1
    assert "refused" in capsys.readouterr().err


def test_a_quote_that_cuts_a_word_is_refused():
    pack = {
        "pack": {"id": "test-sea"},
        "rules": [
            {
                "id": "test-sea/EN-1",
                "citation": {"article": "2", "quote": "Unlawful processing of personal data is forbidden."},
            }
        ],
    }
    cut = doc("test-sea/EN-1", [claim("Processing is allowed.", ("2", "lawful processing of personal data"))])
    assert any("inside a word" in p for p in problems(cut, pack))
    whole = doc("test-sea/EN-1", [claim("It is banned.", ("2", "Unlawful processing of personal data"))])
    assert problems(whole, pack) == []
    vi = doc("test-sea/VI-1", [claim("Phải thông báo.", ("13(1)", VI_QUOTE[1:40]))], "vi")
    assert any("inside a word" in p for p in problems(vi, TEST_PACK))
    # Khmer has no spaces between words, so a word's edge cannot be checked; the quote is kept.
    km = doc("test-sea/KM-1", [claim("ត្រូវជូនដំណឹង។", ("20", KM_QUOTE[3:30]))], "km")
    assert problems(km, TEST_PACK) == []
