# The fix plan

The fix plan is a list of things to fix, made from the report and kept from run to run. Each rule that failed or needs review gets one item. A person adds an owner, a reviewer and a due date. Evidex keeps the rest.

## Make and update the plan

```sh
evidex plan update --report report.json            # writes fix-plan.yaml
evidex plan set eu-gdpr/A22 --owner "Sam Ortiz" --reviewer "Dana Lee" --due 2027-01-31
evidex plan list
```

Run `evidex plan update` after every check with the newest report. It:

- opens an item for each rule that failed or needs review;
- **closes an item only when a later report shows its rule passed or does not apply**, and records which report closed it;
- **reopens** an item when the problem comes back, or when someone closed it by editing the file with no report to show for it;
- leaves an item open when its rule is missing from the report (the law was not checked, or the rule was renamed), and says so in its history;
- refuses a report older than the last one it used.

The owner and the reviewer must be different people. Each item's id is the finding id from the report (`f-` and 16 characters), which stays the same from run to run.

If a rule has an accepted risk, the item shows `accepted_until` with the review date. The item stays open: an accepted risk is not a fix.

## Export

```sh
evidex plan export --format csv -o fix-plan.csv      # for a spreadsheet
evidex plan export --format github -o issues.json    # what the GitHub issues would say
```

Items past their due date are marked overdue (as of `--date`, which defaults to today).

## Keep GitHub issues in step

```sh
evidex plan sync-github --repo your-org/your-repo               # shows what it would do; sends nothing
GITHUB_TOKEN=... evidex plan sync-github --repo your-org/your-repo --apply
```

With `--apply` it creates one issue per item, updates it when the item changes, and closes or reopens it when the item does. It finds its own issues by a hidden marker in the issue text and the label `evidex-plan`, so the next run updates the same issue rather than making a new one. The token needs permission to write issues. This is the only command besides `get-opa` and the live readers that uses the network, and it talks only to the GitHub API (and any HTTPS proxy configured in the environment).
