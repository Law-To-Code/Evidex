# What a reader read, what it could not read, and what a rule never decides

Three things in the report keep "passed" from being read as more than it is.

## Scan counts

`coverage.scans` has one entry for each reader run: how many tables, files or pages it read, how
many of those held nothing it looks for, and how many it could not read. "Held nothing" means the
reader looked and found none of what it looks for. That is different from never looking (the
blind spots, listed under "What each reader cannot see") and from failing to look (below). The
web page shows the counts in "How much each reader read".

## Read failures

`coverage.read_failures` lists every file, folder, table or page a reader tried to read and
could not: a file it was not allowed to open, a Python file that does not parse, a folder it
could not list, a folder that does not exist, a database table it could not describe, a web page
that answered with a server error or did not answer, or a site whose certificate could not be
checked.

A failure changes results in one direction only:

- a rule that **would pass** on what that reader saw goes to **needs review**, with the reason
  "a reader could not read part of the system", because the pass could rest on what it missed;
- a failure **stays a failure**. A failed read never hides a gap.

Which rules a reader's failure touches is written in `src/evidex/core/blind_spots.yaml`
(`if_it_fails`). For example, a template that cannot be read touches the notice and consent
checks, not the encryption checks. A reader with no entry touches every check.

Values that could not be sampled from a column are not read failures; they are listed under
"What this run did not look at". Pages left out because of robots.txt or the page limit are
blind spots, not failures.

## What a rule does not decide

Every row that applies lists `not_assessed`: the questions of law the rule never answers, from a
fixed list in `src/evidex/core/not_assessed.yaml`. For example, the GDPR Art 32 rule never
decides whether the security measures are appropriate to the risk. The web page shows them as
"What this rule does not decide" under each row.

The lists in the GDPR pack are marked for the lawyer to confirm.

## PostgreSQL: is there a record of who read the data?

When Evidex reads a live PostgreSQL database it also reads the logging settings
(`log_statement`, `log_min_duration_statement`, `shared_preload_libraries` and, when present,
`pgaudit.log`). "What this run did not look at" then says whether reads of tables are logged at
all. Evidex reads settings, never the logs, so it cannot say that a log is kept, protected or
reviewed.
