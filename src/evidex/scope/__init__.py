"""Scoping and short questions: what the tool cannot see in code or schema.

`questions(inventory)` lists what is still unknown, worded without naming any law. Each
question has an id, the core obligation types it feeds, and an example answer. The user
answers in a YAML file; `apply_answers` writes each answer into the inventory as a fact with
source `user_answer`, the name of whoever answered and the date, so a rule can rely on it.

A question goes away once it is answered. Unanswered questions are kept in
`coverage.open_questions`, and a rule that needs one of them goes to review.
"""

from __future__ import annotations

from evidex.scope.answers import _confirm as _confirm
from evidex.scope.answers import _confirm_findings as _confirm_findings
from evidex.scope.answers import _listed as _listed
from evidex.scope.answers import _none as _none
from evidex.scope.answers import _note_short_form as _note_short_form
from evidex.scope.answers import _pick as _pick
from evidex.scope.answers import _prov as _prov
from evidex.scope.answers import apply_answers as apply_answers
from evidex.scope.answers import apply_answers_carefully as apply_answers_carefully
from evidex.scope.models import AnswerError as AnswerError
from evidex.scope.models import Question as Question
from evidex.scope.questions import _LINE as _LINE
from evidex.scope.questions import _forms_note as _forms_note
from evidex.scope.questions import _found_items as _found_items
from evidex.scope.questions import _hint as _hint
from evidex.scope.questions import _unconfirmed as _unconfirmed
from evidex.scope.questions import finding_statements as finding_statements
from evidex.scope.questions import findings_to_confirm as findings_to_confirm
from evidex.scope.questions import guess_statements as guess_statements
from evidex.scope.questions import questions as questions
from evidex.scope.questions import questions_document as questions_document
