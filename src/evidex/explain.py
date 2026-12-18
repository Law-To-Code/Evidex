"""Checked explanations: text from anywhere, an AI model included, kept only if every sentence
cites the law's own words as the rule pack quotes them.

Evidex calls no AI. A person or another tool writes an explanation file; Evidex checks it and
refuses it unless each claim is one sentence and cites at least one quote that is found, word
for word, in the quote the pack holds for that part of the law. It does not judge whether a
sentence is a fair reading of the quote: a lawyer does. It only makes sure nothing is cited that
the law, as the pack quotes it, does not say.

    evidex_explanation: 1
    rule: eu-gdpr/A13
    language: vi
    written_by: "Model name and version, or a person"
    prompt_sha256: null          # optional: the hash of the prompt, for repeatability
    claims:
      - text: "Khi thu thập dữ liệu, bên kiểm soát phải cho người dùng biết mục đích xử lý."
        cites:
          - ref: "13(1)(c)"
            quote: "the purposes of the processing for which the personal data are intended"

Text is compared after Unicode NFC normalisation, so Vietnamese typed in decomposed form (NFD)
matches the pack. Runs of white space count as one space, and invisible marks that only help line
breaking (zero-width space, word joiner, byte order mark) are ignored, since Khmer text often
carries zero-width spaces between words. Zero-width joiners and non-joiners are kept: they change
how some scripts are read. See docs/explanations.md.
"""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path
from typing import Any

from evidex._records import RecordError, items, known, read_record_file, text

FORMAT_KEY, FORMAT = "evidex_explanation", 1
KEYS = (FORMAT_KEY, "rule", "language", "written_by", "prompt_sha256", "claims", "note")
CLAIM_KEYS = ("text", "cites")
CITE_KEYS = ("ref", "quote")

# A quote shorter than this (in characters, not counting spaces) says too little to show what
# the claim rests on, unless it is the whole of the pack's quote.
MIN_QUOTE_CHARS = 12

_DROP = dict.fromkeys(map(ord, "\u200b\u2060\ufeff"))
_SPACE = re.compile(r"\s+")
# Sentence ends: Latin, Devanagari danda, Khmer khan and bariyoosan, CJK full stop, Arabic
# question mark, Ethiopic full stop.
_ENDS = ".!?\u0964\u17d4\u17d5\u3002\u061f\u1362"
_END_RE = re.compile(rf"[{re.escape(_ENDS)}]+")
# Short forms whose full stop does not end a sentence.
_ABBREV = {
    "art",
    "arts",
    "e.g",
    "i.e",
    "no",
    "nos",
    "para",
    "paras",
    "p",
    "pp",
    "cf",
    "etc",
    "vs",
    "ch",
    "sec",
}
_LANG = re.compile(r"^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$")


def normalise(s: str) -> str:
    """The form both sides are compared in."""
    return _SPACE.sub(" ", unicodedata.normalize("NFC", s).translate(_DROP)).strip()


def sentence_count(s: str) -> int:
    """How many sentences the text holds, by its sentence-ending marks."""
    s = normalise(s)
    count, start = 0, 0
    for m in _END_RE.finditer(s):
        end = m.end()
        rest = s[end:]
        mark = m.group()
        if mark == "." or set(mark) <= {"."}:
            before = s[start : m.start()].split(" ")[-1].lower() if s[start : m.start()] else ""
            # 5.1, 13.2(a): a full stop between digits; Art. 13: a short form.
            if (before and before[-1:].isdigit() and rest[:1].isdigit()) or before.rstrip(".") in _ABBREV:
                continue
            if rest and not rest.startswith(" "):
                continue
        if rest.strip():
            count += 1
            start = end
        else:
            break
    return count + 1 if s else 0


def _no_space_script(ch: str) -> bool:
    """Scripts written without spaces between words (Khmer, Thai, Lao, Myanmar, Chinese, Japanese),
    where a word's edge cannot be seen from the characters alone."""
    o = ord(ch)
    return (
        0x0E00 <= o <= 0x0EFF  # Thai, Lao
        or 0x1000 <= o <= 0x109F  # Myanmar
        or 0x1780 <= o <= 0x17FF  # Khmer
        or 0x19E0 <= o <= 0x19FF  # Khmer symbols
        or 0x3040 <= o <= 0x30FF  # Japanese kana
        or 0x3400 <= o <= 0x9FFF  # Chinese characters
    )


def _cuts_a_word(outside: str, inside: str) -> bool:
    return (
        outside.isalnum() and inside.isalnum() and not (_no_space_script(outside) or _no_space_script(inside))
    )


def whole_words(quote: str, source: str) -> bool:
    """True if the quote appears in the source at least once without starting or ending mid-word."""
    at = source.find(quote)
    while at != -1:
        end = at + len(quote)
        before = source[at - 1] if at else ""
        after = source[end] if end < len(source) else ""
        if not (before and _cuts_a_word(before, quote[0])) and not (after and _cuts_a_word(after, quote[-1])):
            return True
        at = source.find(quote, at + 1)
    return False


def source_quotes(rule: dict[str, Any]) -> dict[str, str]:
    """ref -> the pack's quote, for every quote the rule's citation holds."""
    c = rule.get("citation") or {}
    out = {}
    if c.get("quote"):
        out[str(c["article"])] = c["quote"]
        if c.get("clause"):
            # Clause "1(e)" of Article 5 is written 5(1)(e).
            head, _, rest = str(c["clause"]).partition("(")
            out[f"{c['article']}({head}){'(' + rest if rest else ''}"] = c["quote"]
    for q in c.get("quotes") or []:
        out[str(q["ref"])] = q["text"]
    return out


def read_explanation(path: str | Path) -> dict[str, Any]:
    """Read the file and check its shape. Whether the cites hold is `problems()`."""
    doc = read_record_file(path, FORMAT_KEY, FORMAT)
    where = str(path)
    known(doc, KEYS, where)
    text(doc, "rule", where)
    lang = text(doc, "language", where)
    if not _LANG.match(lang or ""):
        raise RecordError(f"{where}: language: {lang!r} is not a language tag such as en, vi or km")
    text(doc, "written_by", where)
    claims = items(doc, "claims", where)
    if not claims:
        raise RecordError(f"{where}: claims: give at least one claim")
    for n, claim in enumerate(claims):
        w = f"{where}: claims[{n}]"
        known(claim, CLAIM_KEYS, w)
        if not isinstance(claim.get("text"), str) or not claim["text"].strip():
            raise RecordError(f"{w}: text: give the sentence as text")
        for m, cite in enumerate(items(claim, "cites", w)):
            cw = f"{w}: cites[{m}]"
            known(cite, CITE_KEYS, cw)
            text(cite, "ref", cw)
            if not isinstance(cite.get("quote"), str) or not cite["quote"].strip():
                raise RecordError(f"{cw}: quote: give the quoted words as text")
    return doc


def problems(doc: dict[str, Any], pack: dict[str, Any]) -> list[str]:
    """Every reason to refuse the explanation. Empty means every claim is backed as required."""
    rule = next((r for r in pack["rules"] if r["id"] == doc["rule"]), None)
    if rule is None:
        return [f"rule {doc['rule']} is not in the rule pack {pack['pack']['id']}"]
    sources = {ref: normalise(t) for ref, t in source_quotes(rule).items()}
    if not sources:
        return [f"rule {doc['rule']} quotes no text of the law, so nothing can be cited"]
    out = []
    for n, claim in enumerate(doc["claims"]):
        where = f"claims[{n}]"
        found = sentence_count(claim["text"])
        if found != 1:
            out.append(f"{where}: must be one sentence; it reads as {found}. Split it into separate claims.")
        cites = claim.get("cites") or []
        if not cites:
            out.append(f"{where}: cites nothing; every sentence must cite the law's text")
        for m, cite in enumerate(cites):
            cw = f"{where}.cites[{m}]"
            ref = str(cite["ref"]).strip()
            quote = normalise(cite["quote"])
            if ref not in sources:
                out.append(f"{cw}: the pack has no quote for {ref!r}; it has {', '.join(sorted(sources))}")
                continue
            if "[...]" in quote or "\u2026" in quote or "..." in quote:
                out.append(f"{cw}: a cited quote may not leave words out ([...] or ...); cite each part")
                continue
            if quote not in sources[ref]:
                out.append(f"{cw}: these words are not in the pack's quote of {ref}, word for word")
                continue
            if not whole_words(quote, sources[ref]):
                out.append(
                    f"{cw}: the quote starts or ends inside a word of the pack's quote of {ref} "
                    "(for example 'lawful' inside 'unlawful'); quote whole words"
                )
                continue
            if len(quote.replace(" ", "")) < MIN_QUOTE_CHARS and quote != sources[ref]:
                out.append(
                    f"{cw}: too short to show what the claim rests on; quote at least "
                    f"{MIN_QUOTE_CHARS} characters, or the whole of {ref}"
                )
    return out


def check_file(path: str | Path, pack: dict[str, Any]) -> dict[str, Any]:
    """The explanation, ready for a report, or RecordError with every problem."""
    doc = read_explanation(path)
    found = problems(doc, pack)
    if found:
        raise RecordError(f"{path}: refused:\n  - " + "\n  - ".join(found))
    return {
        "rule_id": doc["rule"],
        "language": doc["language"],
        "written_by": str(doc["written_by"]),
        "claims": [
            {
                "text": normalise(c["text"]),
                "cites": [{"ref": str(x["ref"]), "quote": normalise(x["quote"])} for x in c["cites"]],
            }
            for c in doc["claims"]
        ],
    }


def apply_explanations(report: dict[str, Any], checked: list[dict[str, Any]]) -> dict[str, Any]:
    """Show checked explanations under their rows (in place, and returned). Results never change."""
    rows = {f["rule_id"]: f for f in report["findings"]}
    for e in checked:
        row = rows.get(e["rule_id"])
        if row is None:
            raise RecordError(f"explanation for {e['rule_id']}: no row in this report has that rule")
        entry = {k: v for k, v in e.items() if k != "rule_id"}
        row.setdefault("explanations", []).append(entry)
    return report
