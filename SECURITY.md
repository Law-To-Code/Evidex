# Security policy

## Reporting a problem

Please do not report a security problem in a public issue, pull request or discussion.

Report it privately through GitHub instead: open the repository's **Security** tab and choose **Report a vulnerability**. Only the maintainers can see the report.

Please include:

- what the problem is and what an attacker could do with it;
- the Evidex version or commit, and how you ran it;
- the smallest set of steps or files that shows it. Use made-up data, never real personal data.

## What happens next

The maintainers aim to confirm they have your report within 7 days, and to agree a fix and a disclosure date with you. Evidex is an early test version kept by a small team, so this is a goal, not a promise. Once a fix is released, the advisory names you unless you ask not to be named.

## Supported versions

Evidex is pre-alpha. Only the newest commit on the `main` branch and, once releases start, the newest release get fixes.

## What counts

Problems in Evidex itself, for example:

- a scanned file, database or website that makes Evidex run code, write outside the report path, or change what it scans;
- a way round the network block, or a rule pack that can reach the network or read environment variables;
- a report that runs a script or loads something from the internet when opened;
- data values from the scanned system appearing in a report, error message or evidence bundle;
- `evidex verify` accepting a bundle that was changed, or a signature it should refuse;
- a release file that does not match its signature, checksum or build record.

Not in scope: a wrong legal result (please open a normal issue, since a rule pack is reviewed in the open); problems in a dependency that are already public (report them to that project); and problems that need someone who can already change your Evidex install or your rule packs.

## How releases are protected

Releases are built on GitHub's own machines by the public workflow in `.github/workflows/release.yml`, from a tag. Each release comes with SHA-256 checksums and a software bill of materials. Once the repository is public, it will also come with a Sigstore signature and a GitHub build record (attestation) for each file. [docs/releasing.md](docs/releasing.md) says how to check them.
