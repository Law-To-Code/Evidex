# Confirmation history

A finding that rests on "Dara confirmed this on 3 March" is only as strong as the proof that
nobody changed that confirmation later. Answer files can be edited between runs. The
confirmation history is a file that cannot be edited without the change showing.

Each time you record, Evidex compares the confirmations in the inventory with the history and
appends one entry for each fact that is new (`confirmed`), different (`changed`) or no longer
confirmed (`withdrawn`). Each entry holds who confirmed the fact, on which day, when it was
recorded, a hash of the confirmed value, and the hash of the entry before it. Nothing already in
the file is ever rewritten.

```sh
evidex history record --inventory inventory.yaml --history confirmations.jsonl --by "Sam"
evidex history verify confirmations.jsonl --inventory inventory.yaml
evidex history show confirmations.jsonl --fact stores/s3_cvs/confirmed
```

`verify` checks every link of the chain: an entry changed, removed, moved or added in the
middle breaks it. With `--inventory`, it also checks that the inventory's confirmations are the
ones the history holds now, so a confirmation edited without being recorded shows up.

## In a bundle

```sh
evidex bundle ... --history confirmations.jsonl --out bundle/
```

The bundle refuses a history whose chain is broken, or that does not hold the inventory's
confirmations as they are. `evidex verify` checks the chain again.

## What it proves, and what it does not

- It proves the order of the entries and that none was changed or removed afterwards.
- It holds hashes of values, not the values, so it holds no personal data.
- It does not prove who wrote an entry or when. A person with the file can write a whole new
  chain. Keep the end of the chain somewhere else as well: in a signed bundle, or in version
  control. The last hash that `verify` prints is what to compare.
- "Confirmed by" is the name a person gave. Evidex does not check identities.
