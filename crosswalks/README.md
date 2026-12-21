# Crosswalks

Crosswalk files between laws go here, one file per pair, named `<from>__<to>.yaml` (for example
`eu-gdpr__vn-pdpl.yaml`). The format and the checks are in [docs/crosswalks.md](../docs/crosswalks.md).

No crosswalk ships yet. Each link has to be checked by a lawyer before it can be marked reviewed;
until then every report shows it as a lead, not a legal opinion. The tests load every file here, so
a link to an article that does not exist fails the build.
