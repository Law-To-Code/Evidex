# Sign-off steps

"A lawyer reviewed this rule pack" is only worth something if it can be checked. A sign-off
record names the file it covers, with its hash, and the steps it must pass through, in order,
each with the role it needs.

Evidex enforces the rules, and refuses a record that breaks one:

- Steps are decided in order. A later step cannot be decided before an earlier one.
- The person who decides a step gives the role that step needs.
- No person decides two steps, and the person who started the flow decides none. So at least
  two different people approve. (Names are compared ignoring case and extra spaces.)
- One rejection rejects the whole flow. Nothing can be decided after it.
- A skipped step is not an approval. A flow with a skipped step is `not_approved`.
- The approval covers only the version of the file it was given. If the file changes, the flow
  is `subject_changed`.

States: `approved`, `rejected`, `not_approved`, `in_progress`, `subject_changed`,
`subject_missing`.

## Use it

```sh
evidex signoff start --subject packs/eu-gdpr.yaml --kind rule_pack --title "GDPR pack 0.3" \
  --roles lawyer,dpo --by "Sam Ortiz" -o signoffs/gdpr-pack.yaml
evidex signoff decide signoffs/gdpr-pack.yaml --step step1 --by "Dana Lee" --role lawyer --approve
evidex signoff decide signoffs/gdpr-pack.yaml --step step2 --by "Kim Tran" --role dpo --approve
evidex signoff check signoffs/gdpr-pack.yaml
evidex evaluate ... --signoff signoffs/gdpr-pack.yaml --out report.json
evidex bundle ... --signoff signoffs/gdpr-pack.yaml --out bundle/
```

`--kind` is `rule_pack`, `impact_assessment` or `other`. In a bundle, an approved rule pack
sign-off must cover the very pack file in the bundle; a sign-off of another version is refused.

## What it does not do

- Evidex does not check who a person is. A name is what someone typed. Keep the record in
  version control or in a signed bundle, so that a later edit shows up.
- A sign-off never changes a result, and it does not yet set `pack_signed_off` on the findings.
- Which role may sign off a rule pack or an impact assessment under a given law (for example
  whether a DPO must approve a DPIA) is **to check** with a lawyer; the roles are what the company chose.
