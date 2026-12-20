"""Shared types for the scoping questions and answers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Question:
    id: str
    text: str
    feeds: tuple[str, ...]  # core obligation types this answer is needed for
    example: Any
    note: str = ""
    about: tuple[str, ...] = field(default_factory=tuple)  # locators the question is about


class AnswerError(ValueError):
    pass
