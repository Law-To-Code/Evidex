# Releasing Evidex

A release is built by [the release workflow](../.github/workflows/release.yml) on GitHub's machines, from a tag. Nobody builds release files on their own computer. The workflow:

1. checks that the tag (for example `v0.1.0`) matches `version` in `pyproject.toml`;
2. runs the full test suite with OPA;
3. builds the wheel and the source archive, and checks that the wheel installs on its own and runs `evidex doctor` and `evidex demo` with the GDPR pack and HireFlow it carries;
4. writes a software bill of materials (SBOM) in CycloneDX format, listing exactly what `requirements.lock` installs;
5. writes `SHA256SUMS`;
6. once the repository is public, records how each file was built (a GitHub attestation, which is signed with Sigstore), attaches the SBOM to the wheel, and signs the wheel and source archive with Sigstore;
7. makes a **draft** GitHub release with all the files, for a person to check and publish;
8. uploads to PyPI only when the repository variable `PUBLISH_TO_PYPI` is `true`, using PyPI trusted publishing, so no password or token is stored anywhere.

Step 6 waits for a public repository because GitHub attestations need a public repository on most plans, and a Sigstore signature goes into a public log that shows the repository name and tag. While the repository is private, a release still has checksums and an SBOM.

To try a build without releasing anything, open **Actions > Release > Run workflow**. The files appear as a download on the run's page.

## Making a release

1. Set `version` in `pyproject.toml` and in `CITATION.cff` to the new version (a test checks they match), and merge to `main`.
2. Tag that commit and push the tag: `git tag v0.1.0 && git push origin v0.1.0`.
3. When the workflow finishes, open the draft under **Releases**, check the files and notes, and publish it.

## Checking a release

Anyone can check that a file came from this repository's release workflow and was not changed.

With the checksums:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

With the GitHub attestation (needs the [GitHub CLI](https://cli.github.com/)):

```sh
gh attestation verify evidex-0.1.0-py3-none-any.whl --repo Law-To-Code/Evidex
```

With the Sigstore signature (`pip install sigstore`):

```sh
python -m sigstore verify github evidex-0.1.0-py3-none-any.whl \
  --bundle evidex-0.1.0-py3-none-any.whl.sigstore.json \
  --repository Law-To-Code/Evidex --ref refs/tags/v0.1.0 --trigger push
```

Packages installed from PyPI through trusted publishing also carry PyPI's own attestations, shown on the project's PyPI page.

For evidence-bundle freshness (`--max-age-days`, `--expect-history-tip`, `bundle_seq`, `pack_currency_digest`) and hybrid PQ crypto-agility limits, see [docs/threat-model.md](threat-model.md#5-reports-and-evidence-bundles).

## Set up once, by a maintainer

These steps are done in GitHub's and PyPI's own settings. They are not done by the workflow.

- **Private security reports:** in the repository's **Settings > Advanced Security** (or **Code security**), turn on **Private vulnerability reporting**, which [SECURITY.md](../SECURITY.md) relies on.
- **PyPI:** on pypi.org, add a *pending trusted publisher* for the project `evidex` with owner `Law-To-Code`, repository `Evidex`, workflow `release.yml` and environment `pypi`. In the repository's **Settings > Environments**, create an environment named `pypi`, ideally with a required reviewer. Then set the repository variable `PUBLISH_TO_PYPI` to `true`.
- **OpenSSF Best Practices badge:** apply at bestpractices.dev once the repository is public. This policy, the signed releases and the CI security checks cover several of its questions.

## Before the first PyPI release

The workflow names each GitHub Action by its version tag. Pinning each one to a full commit hash is safer, and is worth doing before the first release.
