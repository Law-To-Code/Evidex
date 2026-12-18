#!/usr/bin/env bash
# Builds the release files into dist/: wheel, source archive, SBOM and SHA256SUMS.
# The release workflow and the CI dry run both call this script, so the build code a release
# depends on runs on every push, long before the first tag. Nothing here signs, uploads or
# publishes anything.
#
# A check that cannot run is a failure, not a skip: the script stops on the first error, and
# `evidex doctor` fails when OPA is missing.
set -euo pipefail

rm -rf dist
python -m build --outdir dist .

# Install the wheel in a clean environment from the locked, hash-checked dependencies only.
rm -rf /tmp/wheel-check
python -m venv /tmp/wheel-check
/tmp/wheel-check/bin/pip install -q --require-hashes -r requirements.lock
/tmp/wheel-check/bin/pip install -q --no-deps dist/*.whl
# Run from another folder, so the wheel's own copy of the rule pack and HireFlow is used.
(cd /tmp && /tmp/wheel-check/bin/evidex doctor && /tmp/wheel-check/bin/evidex demo --out /tmp/wheel-demo)
test -s /tmp/wheel-demo/report.json

# The software bill of materials lists exactly what requirements.lock installs, plus Evidex.
rm -rf /tmp/sbom-env
python -m venv --without-pip /tmp/sbom-env
python -m pip --python /tmp/sbom-env/bin/python install -q --require-hashes -r requirements.lock
python -m pip --python /tmp/sbom-env/bin/python install -q --no-deps dist/*.whl
VERSION=$(ls dist/*.whl | sed -E 's/.*evidex-([^-]+)-.*/\1/')
cyclonedx-py environment --pyproject pyproject.toml --of JSON --output-reproducible \
  -o "dist/evidex-${VERSION}.cdx.json" /tmp/sbom-env/bin/python
test -s "dist/evidex-${VERSION}.cdx.json"

(cd dist && sha256sum -- * > SHA256SUMS && sha256sum -c --quiet SHA256SUMS)
echo "Release files for ${VERSION} built and checked:"
ls -l dist
