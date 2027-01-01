# Shadow-mode rule distillation

Confirmed history records what a person confirmed. `evidex distill` can turn that history into
candidate token rules and check whether a candidate is safe to promote. Candidate rules are
written in shadow mode: `mode: shadow`, `active: false`, `auto_apply: false`. Active rules and
the `packs/` folder are never changed.

## Propose candidate rules

```sh
evidex distill propose \
  --history confirmations.jsonl \
  --inventory inventory.yaml \
  --holdout-cases holdout-cases.yaml \
  -o candidate.yaml
```

`propose` reads the hash-chained confirmation history and groups confirmed facts into Stage-1
(column token) and Stage-2 (table token plus column token) rules. Withdrawn facts and facts that
an imported finding influenced are left out.

Flags:

- `--history FILE` is required. The file must be a valid hash-chained history.
- `--inventory FILE` gives each fact its table, column and category.
- `--answers FILE` marks answers that an imported finding influenced, and records their authors.
- `--holdout FILE` excludes holdout ids from a list, a benchmark `cases.yaml`, or an object with a `holdout` list.
- `--holdout-cases FILE` excludes the ids of a holdout cases file and binds the candidate to the case content. It cannot be used with `--holdout` or `--benchmark`.
- `--benchmark FILE` takes holdout ids from a benchmark `cases.yaml`.
- `--allow-empty-holdout` lets `propose` run with no holdout ids. It prints a note.
- `--pack FILE` records the pack's SHA-256 in the candidate versions block.
- `--min-support N` sets how many confirmed facts a rule needs (default 1).
- `-o OUT` writes the candidate YAML. Without it, the candidate goes to stdout.

`propose` fails with exit 2 when no holdout id is excluded, unless you pass
`--allow-empty-holdout`.

## Holdout digest kinds

A candidate records `holdout_digest` and `holdout_digest_kind`.

- `ids` means the digest covers only the normalized, sorted holdout ids. `--holdout` and `--benchmark` produce this kind.
- `cases` means the digest covers the normalized content of each case: id, table, column and expected category, sorted by id. `--holdout-cases` produces this kind.

Use `--holdout-cases` when you can. A `cases` digest changes when anyone edits the table, column
or expected category of a case. An `ids` digest does not. When `check-promote` sees an `ids`
candidate next to `--holdout-cases`, it prints a warning and recommends proposing again with
`--holdout-cases`.

## Write a holdout report

```sh
evidex distill holdout-report \
  --candidate candidate.yaml \
  --holdout-cases holdout-cases.yaml \
  -o holdout-report.json
```

`holdout-report` loads the candidate, checks its `semantic_digest`, checks that the candidate's
`holdout_digest` matches the cases (using the candidate's kind), and evaluates the candidate rules
against the cases. It writes a JSON report with `ok`, `cases`, `planted_recall`,
`candidate_semantic_digest`, `holdout_digest`, `holdout_digest_kind`, `metrics_v2`, up to 20
mismatches and a notice. `ok` is true only when no case mismatches and planted recall is 1.0. The
`metrics_v2` brake state is `observing` when `ok` is true and `pausing` otherwise. The command
exits 0 when `ok` is true and 1 when it is false. It writes the report before it exits. Input
problems such as a mismatched digest, a symlinked or unreadable file, or an edited candidate
exit 1 before any report is written.

The report is evidence for a person to review. It is not a promotion.

## Check promotion

```sh
evidex distill check-promote \
  --candidate candidate.yaml \
  --signoff signoffs/candidate.yaml \
  --history confirmations.jsonl \
  --holdout-report holdout-report.json \
  --holdout-cases holdout-cases.yaml
```

`check-promote` refuses a candidate unless all of these gates pass:

- The candidate declares `mode: shadow`, `active: false` and `auto_apply: false`.
- Its `semantic_digest` matches the rules in the file. `check-promote` recomputes the digest; whitespace, comments, key order and formatting do not change it. A missing action is not treated as `classify`.
- Its `stage1_rules` and `stage2_rules` contain at least one and at most 500 rules in total.
- `--history` is a valid, intact, non-empty hash chain, and the candidate's `source_history_tip` matches the chain's last hash. Every rule cites confirmed, non-withdrawn history entries whose facts match the rule's category.
- `--holdout-report` passes: `ok` is true, `planted_recall` is at least 1.0, `metrics_v2.brake_state` is `observing`, `metrics_v2.holdout_mismatches` is 0, at least one case was evaluated, and the report's `candidate_semantic_digest` and `holdout_digest` match the candidate.
- With `--holdout-cases`, the cases must match the candidate's `holdout_digest` under its kind, and the candidate rules must reach recall 1.0 with no mismatches on the cases.
- Every rule uses action `classify`. Another action needs `--allow-protection-reduction`, and an empty or missing action is always refused.
- Rules do not remap or shadow another candidate rule or a rule in `--baseline-rules`.
- `--signoff` names an approved sign-off bound to this exact candidate file. Approvers are different people, and no approver is an author, confirmer or recorder of the cited facts. Names are compared after normalization.

Flags:

- `--candidate FILE`, `--signoff FILE` and `--history FILE` are required.
- `--holdout-report FILE` supplies the report from `holdout-report`.
- `--holdout-cases FILE` evaluates the candidate against the cases directly.
- `--baseline-rules FILE` checks semantic precedence against an existing rule set.
- `--allow-protection-reduction` permits a non-classify action only with signed approval. It never permits a missing action.

When all gates pass, `check-promote` prints `promotion checks passed` and exits 0. It never edits
active rules or `packs/`.

## What this does not do

- The holdout evaluation covers only the candidate's Stage-1 and Stage-2 token rules. It does not run the full classifier or score whole reports.
- The report and the history are evidence for a person to review, not legal advice. A passing gate does not prove compliance.
- Candidate rules are never auto-applied. Promotion is a separate, explicit change by a person.
- Evidex does not verify who a person is. A sign-off name is what someone typed. Keep candidates, reports and sign-offs in version control or a signed bundle so later edits show up.
