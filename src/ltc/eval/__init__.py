"""Evaluator (planned, step 4).

Runs each rule's Rego predicates through Open Policy Agent and combines them in
one fixed order:

1. not_applicable if applies_when is false;
2. failed if any failed_if holds on confirmed facts;
3. needs_review if any judgement predicate holds or a needed fact is missing;
4. passed only if passed_if holds and nothing above fired.

A check that returns unclear or not_run always leads to needs_review.
"""
