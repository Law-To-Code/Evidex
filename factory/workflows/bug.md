---
name: Fix a bug
does: from a report to a fix that holds
starts: something doesn't do what it should, like a report, a failed check or an error in the logs
done: the cause is gone, a test holds it, and it was seen working where it broke
---
# Fix a bug

**When people can't work because of it:** first undo the change that caused it, or make the smallest safe repair. The full fix and its test come
right after, the same day.

## 1. See it fail
- By: builder

Reproduce it, and write a test that fails because of it. Can't be reproduced? Say what you tried, and never guess a fix.

## 2. Fix
- By: builder
- Asks: the person, when the fix changes what the product promises

Find the cause, not the place where it shows, and look for the same mistake elsewhere. Make the smallest change that removes the cause. Is it
the second problem of this kind? Change the design that keeps producing it. Then run the check.

## 3. Review
- By: reviewer
- Next: fix, when a finding breaks something
- Next: merge, when nothing is open

As on [its page](review.md).

## 4. Merge
- By: lead
- Asks: the person, when it touches something under "Ask first" in `AGENTS.md`
- Next: end

Look where it broke that it works now. Only then is it closed.
