"""evidex: a data protection compliance evidence tool.

The tool reads a software system, writes a data inventory, runs versioned
rule packs (one per law) against it, and reports, rule by rule, whether it
found evidence of the control (passed), the exact gap (failed), or a
question for a lawyer (needs_review).

Its report is evidence for a lawyer or DPO to assess. It is not legal advice
and does not say that a system complies with any law.
"""

__version__ = "0.1.0.dev0"
