"""Settings constants, exit codes and result types shared by `evidex run` and its helpers."""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

FORMAT = 1
EXIT_OK, EXIT_ERROR, EXIT_PERSON, EXIT_WORSE = 0, 1, 2, 3
FAIL_ON = ("new-failures", "worse", "any-change", "failures", "never")
QUESTIONS = ("any", "new")
SOURCE_LISTS = ("ddl", "sqlite", "models", "code", "iac", "ui", "postgres", "postgres_env", "sites")
SOURCE_KEYS = (
    *SOURCE_LISTS,
    "store",
    "sample",
    "detector",
    "spacy_model",
    "site_delay",
    "site_pages",
    "site_ca",
)
TOP_KEYS = (
    "evidex_run",
    "system",
    "root",
    "sources",
    "answers",
    "packs",
    "date",
    "output",
    "baseline",
    "fail_on",
    "questions",
    "signing",
    "acceptances",
    "imports",
    "retention",
    "duties",
)
SIGNING_KEYS = ("key_env", "key_file", "required")
_SECRET_NAME = re.compile(r"pass(word|wd|phrase)?$|secret|token|private|credential|api_?key", re.IGNORECASE)
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PASSWORD_IN_CONN = re.compile(r"(^|\s)(password|sslpassword)\s*=|://[^/@\s]*:[^/@\s]*@", re.IGNORECASE)


class RunError(ValueError):
    """The run could not start or finish. The message never holds a secret."""


@dataclass
class RunSettings:
    path: Path
    text: str
    name: str
    version: str | None
    root: Path
    sources: dict[str, Any]
    answers: list[Path]
    acceptances: list[Path]
    imports: Path | None
    packs: list[Path]
    date: dt.date | None
    output: Path
    baseline: Path | None
    fail_on: str
    questions: str
    key_env: str | None
    key_file: Path | None
    sign_required: bool
    retention: Path | None = None
    duties: Path | None = None

    @property
    def live(self) -> list[str]:
        """The live sources, named so a reader can tell them apart, without a secret."""
        s = self.sources
        return (
            [f"PostgreSQL {c}" for c in s["postgres"]]
            + [f"PostgreSQL from ${n}" for n in s["postgres_env"]]
            + [f"website {u}" for u in s["sites"]]
        )


@dataclass
class RunResult:
    status: int
    folder: Path
    summary: dict[str, Any] = field(default_factory=dict)


ACCEPTANCE_STATES = (
    "accepted",
    "expired",
    "lapsed",
    "not_yet_given",
    "not_needed",
    "no_such_rule",
    "duplicate",
)
# Acceptance states that only a person can settle: decide again, or remove a record.
NEEDS_A_PERSON = ("expired", "lapsed", "not_yet_given", "duplicate")


STATUS_TEXT = {
    EXIT_OK: "done, nothing needs a person",
    EXIT_PERSON: "a person needs to answer or confirm something",
    EXIT_WORSE: "stopped by fail_on",
}
