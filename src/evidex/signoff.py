"""Sign-off steps: an ordered approval of a rule pack or an impact assessment.

The claim "a lawyer reviewed this pack" is only worth something if it can be checked. A sign-off
record names the file it covers (with its hash), the steps in order, and the role each step
needs. Evidex enforces what other tools leave to trust:

- steps are decided in order; a later step cannot be decided before an earlier one is approved;
- the person who decides a step must give the role that step needs;
- no person decides two steps, and the person who started the flow decides none, so at least
  two different people approve;
- one rejection rejects the whole flow, and nothing can be decided after it;
- a skipped step is not an approval: the flow is then not approved;
- the file must still have the hash it had when the flow started; if it changed, the approval
  covers another version and does not count.

A record that breaks one of these rules is refused, not shown as a state.

File format (YAML):

    evidex_signoff: 1
    subject:
      kind: rule_pack                 # rule_pack, impact_assessment or other
      title: "GDPR rule pack 0.3"
      file: ../packs/eu-gdpr.yaml     # relative to this record
      sha256: "sha256:..."            # the file's hash when the flow started
    started_by: "Sam Ortiz"
    started_on: 2026-12-18
    steps:
      - {id: legal, role: lawyer}
      - {id: dpo, role: dpo}
    decisions:
      - {step: legal, by: "Dana Lee", role: lawyer, decision: approved, date: 2026-12-19}

States: approved, rejected, not_approved (a step was skipped), in_progress, subject_changed and
subject_missing.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import os
from pathlib import Path
from typing import Any

from evidex._records import RecordError, date, items, known, read_record_file, text, write_yaml

FMT_KEY, FORMAT = "evidex_signoff", 1
TOP_KEYS = (FMT_KEY, "subject", "started_by", "started_on", "steps", "decisions", "notes")
SUBJECT_KEYS = ("kind", "title", "file", "sha256")
STEP_KEYS = ("id", "role", "note")
DECISION_KEYS = ("step", "by", "role", "decision", "date", "note")
KINDS = ("rule_pack", "impact_assessment", "other")
DECISIONS = ("approved", "rejected", "skipped")
HEADER = "# Sign-off record. Add decisions with `evidex signoff decide`.\n"
STATES = ("approved", "rejected", "not_approved", "in_progress", "subject_changed", "subject_missing")


def file_hash(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _person(name: str) -> str:
    import unicodedata

    return " ".join(unicodedata.normalize("NFC", name).split()).casefold()


def load_signoff(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    doc = read_record_file(path, FMT_KEY, FORMAT)
    where = str(path)
    known(doc, TOP_KEYS, where)
    subj = doc.get("subject")
    if not isinstance(subj, dict):
        raise RecordError(f"{where}: subject: give kind, title, file and sha256")
    known(subj, SUBJECT_KEYS, f"{where}: subject")
    kind = text(subj, "kind", f"{where}: subject")
    if kind not in KINDS:
        raise RecordError(f"{where}: subject: kind: use one of {', '.join(KINDS)}")
    sha = text(subj, "sha256", f"{where}: subject")
    if not sha.startswith("sha256:") or len(sha) != 71 or any(c not in "0123456789abcdef" for c in sha[7:]):
        raise RecordError(f"{where}: subject: sha256: give 'sha256:' and 64 hex digits")
    started_by = text(doc, "started_by", where)
    started_on = date(doc, "started_on", where)

    steps, ids = [], set()
    for i, s in enumerate(items(doc, "steps", where)):
        at = f"{where}: steps[{i}]"
        known(s, STEP_KEYS, at)
        sid = text(s, "id", at)
        if sid in ids:
            raise RecordError(f"{at}: step {sid} is listed twice")
        ids.add(sid)
        steps.append({"id": sid, "role": text(s, "role", at)})
    if len(steps) < 2:
        raise RecordError(f"{where}: steps: give at least two steps, so two different people approve")

    decisions, people = [], {_person(started_by): "started the flow"}
    order = [s["id"] for s in steps]
    for i, d in enumerate(items(doc, "decisions", where)):
        at = f"{where}: decisions[{i}]"
        known(d, DECISION_KEYS, at)
        sid = text(d, "step", at)
        if sid not in ids:
            raise RecordError(f"{at}: step {sid} is not one of the steps ({', '.join(order)})")
        if i >= len(steps) or order[i] != sid:
            want = order[i] if i < len(steps) else "none"
            raise RecordError(f"{at}: step {sid} is decided out of order; the next step is {want}")
        if decisions and decisions[-1]["decision"] == "rejected":
            raise RecordError(f"{at}: the flow was rejected at step {decisions[-1]['step']}; nothing follows")
        by, role = text(d, "by", at), text(d, "role", at)
        step = steps[i]
        if role != step["role"]:
            raise RecordError(f"{at}: step {sid} needs the role {step['role']}, not {role}")
        if _person(by) in people:
            raise RecordError(f"{at}: {by} already {people[_person(by)]}; each step needs a different person")
        decision = text(d, "decision", at)
        if decision not in DECISIONS:
            raise RecordError(f"{at}: decision: use one of {', '.join(DECISIONS)}")
        on = date(d, "date", at)
        if on < started_on or (decisions and on < dt.date.fromisoformat(decisions[-1]["date"])):
            raise RecordError(f"{at}: date {on} is before the step or flow before it")
        people[_person(by)] = f"decided step {sid}"
        decisions.append(
            {
                "step": sid,
                "by": by,
                "role": role,
                "decision": decision,
                "date": on.isoformat(),
                "note": text(d, "note", at, required=False),
            }  # fmt: skip
        )
    return {
        "path": where,
        "subject": {
            "kind": kind,
            "title": text(subj, "title", f"{where}: subject"),
            "file": text(subj, "file", f"{where}: subject"),
            "sha256": sha,
        },  # fmt: skip
        "started_by": started_by,
        "started_on": started_on.isoformat(),
        "steps": steps,
        "decisions": decisions,
    }


def status(so: dict[str, Any], subject_path: Path | None = None) -> dict[str, Any]:
    """The flow's state. `subject_path` is where the subject file is; by default, from the record."""
    path = subject_path or (Path(so["path"]).parent / so["subject"]["file"])
    now = file_hash(path) if path.is_file() else None
    done = {d["step"]: d for d in so["decisions"]}
    if any(d["decision"] == "rejected" for d in so["decisions"]):
        state = "rejected"
    elif any(d["decision"] == "skipped" for d in so["decisions"]):
        state = "not_approved"
    elif len(done) < len(so["steps"]):
        state = "in_progress"
    elif now is None:
        state = "subject_missing"
    elif now != so["subject"]["sha256"]:
        state = "subject_changed"
    else:
        state = "approved"
    pending = [s["id"] for s in so["steps"] if s["id"] not in done]
    decs = so["decisions"]
    if state == "approved":
        said = "approved by " + ", ".join(f"{d['by']} ({d['role']})" for d in decs)
    elif state == "rejected":
        d = next(d for d in decs if d["decision"] == "rejected")
        said = f"rejected at step {d['step']} by {d['by']}"
    elif state == "not_approved":
        skipped = ", ".join(d["step"] for d in decs if d["decision"] == "skipped")
        said = f"not approved: step {skipped} was skipped, and a skipped step is not an approval"
    elif state == "in_progress":
        said = f"waiting on step {pending[0]}"
    elif state == "subject_changed":
        said = "the file changed after the flow started, so the approval covers another version"
    else:
        said = "the file it covers cannot be found"
    return {
        "kind": so["subject"]["kind"],
        "title": so["subject"]["title"],
        "subject_sha256": so["subject"]["sha256"],
        "state": state,
        "steps": len(so["steps"]),
        "decided": len(done),
        "people": [d["by"] for d in so["decisions"] if d["decision"] == "approved"],
        "text": f"{so['subject']['title']}: {said}.",
    }


def start(out: Path, subject: Path, kind: str, title: str, roles: list[str], by: str, on: dt.date) -> None:
    if out.exists():
        raise RecordError(f"{out}: already exists; a flow is started once")
    if kind not in KINDS:
        raise RecordError(f"kind: use one of {', '.join(KINDS)}")
    if len(roles) < 2:
        raise RecordError("give at least two roles, so two different people approve")
    rel = os.path.relpath(Path(subject).resolve(), out.resolve().parent)
    doc = {
        FMT_KEY: FORMAT,
        "subject": {
            "kind": kind,
            "title": title,
            "file": Path(rel).as_posix(),
            "sha256": file_hash(Path(subject)),
        },
        "started_by": by,
        "started_on": on.isoformat(),
        "steps": [{"id": f"step{i + 1}", "role": r} for i, r in enumerate(roles)],
        "decisions": [],
    }
    write_yaml(out, doc, header=HEADER)
    load_signoff(out)


def decide(path: Path, step: str, by: str, role: str, decision: str, on: dt.date, note: str | None) -> dict:
    """Append one decision. The record is checked again with it, so a broken rule refuses it."""
    load_signoff(path)
    raw = read_record_file(path, FMT_KEY, FORMAT)
    if not isinstance(raw.get("decisions"), list):
        raw["decisions"] = []
    raw["decisions"].append(
        {"step": step, "by": by, "role": role, "decision": decision, "date": on.isoformat()}
        | ({"note": note} if note else {})
    )
    import contextlib
    import stat
    import tempfile

    from evidex._files import dump_yaml

    mode = stat.S_IMODE(path.stat().st_mode)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(HEADER + dump_yaml(raw, sort_keys=False, allow_unicode=True, width=100))
            fh.flush()
            os.fsync(fh.fileno())
        so = load_signoff(tmp)
        tmp.replace(path)
    except RecordError as exc:
        with contextlib.suppress(OSError):
            if fd != -1:
                os.close(fd)
            tmp.unlink()
        raise RecordError(str(exc).replace(str(tmp), str(path))) from None
    except BaseException:
        with contextlib.suppress(OSError):
            if fd != -1:
                os.close(fd)
            tmp.unlink()
        raise
    return so
