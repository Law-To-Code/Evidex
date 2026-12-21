# Findings from other tools

Security scanners, secret scanners and dependency checkers already find things that bear on a
rule such as GDPR Art 32 (security of processing). Evidex can carry their findings as evidence
next to the rule, under one rule of its own: **a person links each finding, and a linked finding
never changes a result.**

## The steps

1. Export the other tool's findings as SARIF 2.1 (most scanners can).
2. Add them as candidates:

   ```
   evidex import-findings add semgrep.sarif --imports imports.yaml
   ```

   Run it again after each scan. A finding keeps its id from scan to scan (the tool's own
   fingerprint when it gives one), so links survive. A finding that the newest scan of its tool
   no longer shows is marked "not in the last scan", and keeps its link for a person to remove.
3. A person who knows both the finding and the rule links it:

   ```
   evidex import-findings link imp-0123456789abcdef --rule eu-gdpr/A32 \
       --by "Sam Lee" --role "Security lead" --note "Plain HTTP to a vendor"
   ```

   `evidex import-findings list` shows them all; `unlink` makes one a candidate again.
4. Use the file when you evaluate:

   ```
   evidex evaluate --inventory inventory.yaml --imports imports.yaml
   ```

   or put `imports: imports.yaml` in the settings for `evidex run`. Add `--imports imports.yaml`
   to `evidex bundle` so the evidence bundle shows who linked what; a bundle whose report shows
   linked findings is refused without it.

## What it never does

- **It never changes a result.** A linked finding appears under its row as "Findings from other
  tools linked to this rule". The counts stay the same.
- **It never links on its own.** Every finding starts as a candidate. A link needs a name, a role
  and a date. A file edited by hand with a link but no person is refused.
- **It never imports Evidex's own SARIF**, so a report cannot support itself. Fields in a SARIF
  result that start with `evidex` are left out, with a note.
- Text from the other tool is cut to 500 characters and stripped of control characters, and the
  web page escapes it.
