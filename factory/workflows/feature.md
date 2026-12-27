---
name: Build a feature
does: from a wish to a merged feature
starts: a person says what they want
done: a person can use it, the check holds its rules, a second agent found nothing open, and it is merged
---
# Build a feature

## 1. Agree
- By: lead
- Asks: the person, once, for what it can't settle itself, with its best guess for each

Write the result wanted, and what won't be done, where the work is tracked. After that, no more questions: what was agreed stays agreed.

## 2. Build
- By: builder

The lead cuts it into parts that can be built apart. Each part gets a fresh session, its own worktree, and a branch from the feature's branch.
A part that works goes into the feature's branch right away, without a review or a full check of its own.

## 3. Try
- By: builder
- Next: review, when it works from start to end
- Next: build, when something is missing or broken

Try the whole thing on the feature's branch, the way a person would. Expect to find problems here. Then run the full check, once.

## 4. Review
- By: reviewer
- Next: build, when a finding breaks something
- Next: merge, when nothing is open

As on [its page](review.md): once for the whole feature, by a session that wrote none of it.

## 5. Merge
- By: lead
- Asks: the person, when it touches something under "Ask first" in `AGENTS.md`
- Next: end

See it work where it runs, and tell the person in a few lines: what changed, how it was tried, what is open.
