# Continuity plan and end of life

A security team will ask what happens if the people who keep Evidex stop. This page answers that. The owner of the repository fills in the names marked "to fill in"; until then, this plan is incomplete.

## Who keeps Evidex

- The code lives in the GitHub organisation **Law-To-Code**, repository `Law-To-Code/Evidex`, under the Apache 2.0 licence. Anyone may fork it and carry on.
- Maintainers: **to fill in** (at least two people with admin rights, so one person's absence does not lock the project).
- Rule pack reviewers: **to fill in** (the lawyer or lawyers who sign off each pack).

## If a maintainer stops

1. A second admin of the organisation adds the successor as a maintainer and removes the departing maintainer's access to GitHub, the PyPI project (once there is one) and any signing keys.
2. Release signing uses GitHub's own short-lived identity (Sigstore, trusted publishing), so there is no long-lived signing key to hand over.
3. The successor reads [docs/releasing.md](releasing.md), this page and the [threat model](threat-model.md), and makes the next release only after the CI dry run passes.

If no admin is left, the code stays usable: every release is on GitHub with its checksums, and the licence lets anyone fork it.

## If a rule pack reviewer stops

The pack stays as it is, and its sign-off stays valid only for the text of the law it was signed for. When the law changes, the pack is marked out of date (see [Is the rule pack up to date?](pack-currency.md)) and stays that way until a new reviewer signs it off. No pack is ever marked as signed off without a named person.

## End of life

If Evidex is no longer kept:

- The repository README will say so at the top, with the date of the last release. The repository will be archived on GitHub (read-only), not deleted.
- At least six months' notice will be given in the README and the release notes before the last release, if that is possible.
- Reports and bundles already made stay checkable: `evidex verify` needs only the bundle and, for signed bundles, the public key. The last release stays installable from its files and checksums.
- Rule packs stop being updated. Every report made with them after the law changes will show the pack as out of date, because the currency check uses the pack's own dates and needs nothing from us.

## What Evidex never depends on

No server run by the project, no account, no licence key. That is what lets the plan above hold.
