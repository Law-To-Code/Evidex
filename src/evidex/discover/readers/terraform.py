"""Read storage buckets and databases from Terraform files, without running Terraform.

What it understands:

- AWS: `aws_s3_bucket` with its `_acl`, `_public_access_block`, `_policy`,
  `_server_side_encryption_configuration` and `_lifecycle_configuration` resources (and the
  older inline arguments); `aws_db_instance` and `aws_rds_cluster`.
- Google Cloud: `google_storage_bucket` with `_iam_member`, `_iam_binding` and `_acl`;
  `google_sql_database_instance`.
- Azure: `azurerm_storage_account` with `azurerm_storage_container`.

Regions come from the resource, its provider block, or a variable's default, and become a
country through `evidex/core/regions.yaml`. Values set by functions, modules or other files are
left unknown. A platform default is used only where the provider documents it, and the note
says so: S3 encrypts new objects by default since January 2023, Google Cloud and Azure
storage always encrypt at rest, RDS `storage_encrypted` and `publicly_accessible` default
to false.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from evidex.core import regions
from evidex.discover._ids import slug
from evidex.discover.readers import Findings, StoreFinding, finish_files, problem, walk
from evidex.discover.readers.hcl import Block, Expr, HclError, parse_hcl

PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}
GCS_PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}
GCS_PUBLIC_ACLS = {"publicRead", "publicReadWrite", "authenticatedRead"}


def _refers(value: Any, rtype: str, label: str) -> bool:
    text = str(value)
    return f"{rtype}.{label}." in text or text == f"{rtype}.{label}" or f"${{{rtype}.{label}." in text


class _Module:
    """All Terraform files of one directory, as Terraform reads them together."""

    def __init__(self, files: list[tuple[Path, list[Block]]]):
        self.resources: list[tuple[Path, Block]] = []
        self.variables: dict[str, Any] = {}
        self.locals: dict[str, Any] = {}
        self.providers: dict[str, list[Block]] = {}
        for path, blocks in files:
            for b in blocks:
                if b.type == "resource" and len(b.labels) == 2:
                    self.resources.append((path, b))
                elif b.type == "variable" and b.labels:
                    self.variables[b.labels[0]] = b.get("default")
                elif b.type == "locals":
                    self.locals.update(b.attrs)
                elif b.type == "provider" and b.labels:
                    self.providers.setdefault(b.labels[0], []).append(b)

    def resolve(self, value: Any) -> Any:
        """A literal, or a var./local. reference with a literal behind it; otherwise None."""
        for _ in range(5):
            if isinstance(value, Expr):
                text = value.text
            elif (
                isinstance(value, str)
                and value.startswith("${")
                and value.endswith("}")
                and value.count("${") == 1
            ):
                text = value[2:-1].strip()
            else:
                return None if isinstance(value, str) and "${" in value else value
            if text.startswith("var.") and text[4:] in self.variables:
                value = self.variables[text[4:]]
            elif text.startswith("local.") and text[6:] in self.locals:
                value = self.locals[text[6:]]
            else:
                return None
        return None

    def of_type(self, rtype: str) -> list[tuple[Path, Block]]:
        return [(p, b) for p, b in self.resources if b.labels[0] == rtype]

    def attached(
        self, rtype: str, target_type: str, label: str, key: str = "bucket"
    ) -> list[tuple[Path, Block]]:
        return [(p, b) for p, b in self.of_type(rtype) if _refers(b.get(key), target_type, label)]

    def provider_region(self, name: str, res: Block) -> Any:
        alias = str(res.get("provider") or "")
        wanted = alias.split(".", 1)[1] if alias.startswith(f"{name}.") else None
        for p in self.providers.get(name, []):
            if self.resolve(p.get("alias")) == wanted:
                return self.resolve(p.get("region"))
        return None


def _where(path: Path, line: int) -> str:
    return f"{path}:{line}"


def _region(provider: str, region: Any) -> tuple[str | None, str | None]:
    if not isinstance(region, str) or not region:
        return None, None
    key = region.lower().replace(" ", "")
    return region, regions()[provider].get(key)


def _aws_buckets(mod: _Module) -> list[StoreFinding]:
    out = []
    for path, b in mod.of_type("aws_s3_bucket"):
        label = b.labels[1]
        region, country = _region("aws", mod.resolve(b.get("region")) or mod.provider_region("aws", b))
        f = StoreFinding(slug(label), "object_store", _where(path, b.line), "aws", region, country)
        if region:
            f.notes["region"] = f"{_where(path, b.line)}: region {region}"
        acl, acl_at = mod.resolve(b.get("acl")), f.locator
        for p, r in mod.attached("aws_s3_bucket_acl", "aws_s3_bucket", label):
            acl, acl_at = mod.resolve(r.get("acl")) or acl, _where(p, r.line)
        if acl in PUBLIC_ACLS:
            f.public, f.notes["public"] = True, f"{acl_at}: ACL {acl}"
        for p, r in mod.attached("aws_s3_bucket_policy", "aws_s3_bucket", label):
            text = str(r.get("policy")).replace(" ", "").replace('"', "").replace("=", ":")
            if "Effect:Allow" in text and ("Principal:*" in text or "AWS:*" in text):
                f.public, f.notes["public"] = True, f"{_where(p, r.line)}: bucket policy allows anyone"
        for p, r in mod.attached("aws_s3_bucket_public_access_block", "aws_s3_bucket", label):
            keys = (
                "block_public_acls",
                "ignore_public_acls",
                "block_public_policy",
                "restrict_public_buckets",
            )
            if all(mod.resolve(r.get(k)) is True for k in keys):
                f.public, f.notes["public"] = False, f"{_where(p, r.line)}: all public access blocked"
        sse = mod.attached("aws_s3_bucket_server_side_encryption_configuration", "aws_s3_bucket", label)
        if sse or b.children("server_side_encryption_configuration"):
            where = _where(sse[0][0], sse[0][1].line) if sse else f.locator
            f.encryption_at_rest, f.notes["encryption_at_rest"] = (
                True,
                f"{where}: server-side encryption configured",
            )
        else:
            f.encryption_at_rest = True
            f.notes["encryption_at_rest"] = (
                "no setting found; S3 encrypts new objects by default since January 2023"
            )
        days = [
            mod.resolve(e.get("days"))
            for _, r in mod.attached("aws_s3_bucket_lifecycle_configuration", "aws_s3_bucket", label)
            for rule in r.children("rule")
            if mod.resolve(rule.get("status")) == "Enabled"
            for e in rule.children("expiration")
        ] + [
            mod.resolve(e.get("days"))
            for rule in b.children("lifecycle_rule")
            if mod.resolve(rule.get("enabled")) is True
            for e in rule.children("expiration")
        ]
        days = [d for d in days if isinstance(d, int) and not isinstance(d, bool)]
        if days:
            f.ttl_days, f.notes["ttl_days"] = min(days), f"{f.locator}: objects expire after {min(days)} days"
        _aws_lock(mod, b, label, f)
        out.append(f)
    return out


def _aws_lock(mod: _Module, b: Block, label: str, f: StoreFinding) -> None:
    """S3 Object Lock default retention, and legal holds on objects in the bucket."""
    rules = [
        (_where(p, r.line), rule)
        for p, r in mod.attached("aws_s3_bucket_object_lock_configuration", "aws_s3_bucket", label)
        for rule in r.children("rule")
    ] + [(f.locator, rule) for c in b.children("object_lock_configuration") for rule in c.children("rule")]
    for where, rule in rules:
        for d in rule.children("default_retention"):
            mode = mod.resolve(d.get("mode"))
            days, years = mod.resolve(d.get("days")), mod.resolve(d.get("years"))
            days, years = (
                int(v) if isinstance(v, str) and v.strip().isascii() and v.strip().isdigit() else v
                for v in (days, years)
            )
            n = (
                days
                if isinstance(days, int) and not isinstance(days, bool)
                else years * 365
                if isinstance(years, int) and not isinstance(years, bool)
                else None
            )
            f.erasure_lock = {"kind": "object_lock", "mode": str(mode or "unknown"), "days": n}
            length = f"{n} days" if n is not None else "a length that could not be read"
            f.notes["erasure_lock"] = f"{where}: object lock {mode or ''} for {length}".replace("  ", " ")
    holds = [
        _where(p, r.line)
        for p, r in mod.attached("aws_s3_object", "aws_s3_bucket", label)
        if str(mod.resolve(r.get("object_lock_legal_hold_status")) or "").upper() == "ON"
    ]
    if holds:
        f.erasure_lock = {**(f.erasure_lock or {"kind": "legal_hold", "mode": "legal_hold", "days": None})}
        f.erasure_lock["legal_hold"] = True
        f.notes["erasure_lock"] = f"{holds[0]}: legal hold on an object in the bucket"


def _gcs_lock(mod: _Module, b: Block, f: StoreFinding) -> None:
    """A Cloud Storage retention policy (locked or not), and a default event-based hold."""
    for rp in b.children("retention_policy"):
        secs = mod.resolve(rp.get("retention_period"))
        if isinstance(secs, str) and secs.strip().isascii() and secs.strip().isdigit():
            secs = int(secs)
        locked = mod.resolve(rp.get("is_locked")) is True
        # A policy whose length cannot be read is still a lock: it is kept with no days, so the
        # retention comparison says its length is unknown instead of seeing no lock at all.
        days = -(-secs // 86400) if isinstance(secs, int) and not isinstance(secs, bool) else None
        f.erasure_lock = {
            "kind": "retention_policy",
            "mode": "locked" if locked else "unlocked",
            "days": days,
        }
        length = f"{days} days" if days is not None else "a length that could not be read"
        f.notes["erasure_lock"] = f"{f.locator}: retention policy of {length}" + (
            ", locked" if locked else ""
        )
    if mod.resolve(b.get("default_event_based_hold")) is True:
        f.erasure_lock = {
            **(f.erasure_lock or {"kind": "legal_hold", "mode": "event_based_hold", "days": None})
        }
        f.erasure_lock["legal_hold"] = True
        f.notes["erasure_lock"] = f"{f.locator}: new objects are held until the hold is released"


def _aws_databases(mod: _Module) -> list[StoreFinding]:
    out = []
    for rtype in ("aws_db_instance", "aws_rds_cluster"):
        for path, b in mod.of_type(rtype):
            region, country = _region("aws", mod.resolve(b.get("region")) or mod.provider_region("aws", b))
            f = StoreFinding(
                slug(b.labels[1]), "relational_database", _where(path, b.line), "aws", region, country
            )
            if region:
                f.notes["region"] = f"{f.locator}: region {region}"
            enc = mod.resolve(b.get("storage_encrypted"))
            if "storage_encrypted" not in b.attrs:
                f.encryption_at_rest, f.notes["encryption_at_rest"] = (
                    False,
                    f"{f.locator}: storage_encrypted not set; it defaults to false",
                )
            elif isinstance(enc, bool):
                f.encryption_at_rest, f.notes["encryption_at_rest"] = (
                    enc,
                    f"{f.locator}: storage_encrypted = {str(enc).lower()}",
                )
            pub = mod.resolve(b.get("publicly_accessible"))
            if rtype == "aws_db_instance" and "publicly_accessible" not in b.attrs:
                f.public, f.notes["public"] = (
                    False,
                    f"{f.locator}: publicly_accessible not set; it defaults to false",
                )
            elif isinstance(pub, bool):
                f.public, f.notes["public"] = pub, f"{f.locator}: publicly_accessible = {str(pub).lower()}"
            out.append(f)
    return out


def _gcp(mod: _Module) -> list[StoreFinding]:
    out = []
    for path, b in mod.of_type("google_storage_bucket"):
        label = b.labels[1]
        region, country = _region("gcp", mod.resolve(b.get("location")))
        f = StoreFinding(
            slug(label), "object_store", _where(path, b.line), "gcp", region and region.lower(), country
        )
        if region:
            f.notes["region"] = f"{f.locator}: location {region}"
        f.encryption_at_rest = True
        f.notes["encryption_at_rest"] = "Google Cloud Storage always encrypts data at rest"
        for rtype, key in (
            ("google_storage_bucket_iam_member", "member"),
            ("google_storage_bucket_iam_binding", "members"),
        ):
            for p, r in mod.attached(rtype, "google_storage_bucket", label):
                members = r.get(key)
                members = members if isinstance(members, list) else [members]
                if {mod.resolve(m) for m in members} & GCS_PUBLIC_MEMBERS:
                    f.public, f.notes["public"] = True, f"{_where(p, r.line)}: access granted to all users"
        for p, r in mod.attached("google_storage_bucket_acl", "google_storage_bucket", label):
            if mod.resolve(r.get("predefined_acl")) in GCS_PUBLIC_ACLS:
                f.public, f.notes["public"] = (
                    True,
                    f"{_where(p, r.line)}: predefined ACL {r.get('predefined_acl')}",
                )
        if mod.resolve(b.get("public_access_prevention")) == "enforced":
            f.public, f.notes["public"] = False, f"{f.locator}: public access prevention enforced"
        ages = [
            mod.resolve(c.get("age"))
            for rule in b.children("lifecycle_rule")
            if any(mod.resolve(a.get("type")) == "Delete" for a in rule.children("action"))
            for c in rule.children("condition")
        ]
        ages = [a for a in ages if isinstance(a, int) and not isinstance(a, bool)]
        _gcs_lock(mod, b, f)
        if ages:
            f.ttl_days, f.notes["ttl_days"] = (
                min(ages),
                f"{f.locator}: objects deleted after {min(ages)} days",
            )
        out.append(f)
    for path, b in mod.of_type("google_sql_database_instance"):
        region, country = _region("gcp", mod.resolve(b.get("region")))
        f = StoreFinding(
            slug(b.labels[1]), "relational_database", _where(path, b.line), "gcp", region, country
        )
        if region:
            f.notes["region"] = f"{f.locator}: region {region}"
        f.encryption_at_rest = True
        f.notes["encryption_at_rest"] = "Cloud SQL always encrypts data at rest"
        for s in b.children("settings"):
            for ip in s.children("ip_configuration"):
                for net in ip.children("authorized_networks"):
                    if mod.resolve(net.get("value")) == "0.0.0.0/0":
                        f.public, f.notes["public"] = True, f"{_where(path, net.line)}: open to any address"
        out.append(f)
    return out


def _azure(mod: _Module) -> list[StoreFinding]:
    out = []
    for path, b in mod.of_type("azurerm_storage_account"):
        label = b.labels[1]
        region, country = _region("azure", mod.resolve(b.get("location")))
        f = StoreFinding(slug(label), "object_store", _where(path, b.line), "azure", region, country)
        if region:
            f.notes["region"] = f"{f.locator}: location {region}"
        f.encryption_at_rest = True
        f.notes["encryption_at_rest"] = "Azure Storage always encrypts data at rest"
        if mod.resolve(b.get("allow_nested_items_to_be_public")) is False:
            f.public, f.notes["public"] = False, f"{f.locator}: public access to containers turned off"
        for key in ("storage_account_name", "storage_account_id"):
            for p, r in mod.attached("azurerm_storage_container", "azurerm_storage_account", label, key):
                if mod.resolve(r.get("container_access_type")) in ("blob", "container"):
                    f.public = True
                    f.notes["public"] = (
                        f"{_where(p, r.line)}: container access type {r.get('container_access_type')}"
                    )
        out.append(f)
    return out


def read_terraform(root: str | Path) -> Findings:
    """Read every .tf file under root, one Terraform module per directory."""
    found = Findings(readers_run=["iac-terraform"])
    by_dir: dict[Path, list[tuple[Path, list[Block]]]] = {}
    errors: list[str] = []
    paths = walk(root, (".tf",), errors)
    bad: list[tuple[Path, Exception]] = []
    for path in paths:
        found.files_read += 1
        try:
            by_dir.setdefault(path.parent, []).append((path, parse_hcl(path.read_text(encoding="utf-8"))))
        except (HclError, UnicodeDecodeError, OSError) as exc:
            found.unreadable.append(f"{path}: {exc if isinstance(exc, HclError) else problem(exc)}")
            bad.append((path, exc))
    for files in by_dir.values():
        mod = _Module(files)
        found.stores += _aws_buckets(mod) + _aws_databases(mod) + _gcp(mod) + _azure(mod)
    return finish_files(found, "iac-terraform", paths, bad, errors)
