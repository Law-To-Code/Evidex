"""Reading and checking an `evidex run` settings file."""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any

import yaml

from evidex.run_types import (
    _ENV_NAME,
    _PASSWORD_IN_CONN,
    _SECRET_NAME,
    FAIL_ON,
    FORMAT,
    QUESTIONS,
    SIGNING_KEYS,
    SOURCE_KEYS,
    SOURCE_LISTS,
    TOP_KEYS,
    RunError,
    RunSettings,
)


def load_settings(path: str | Path) -> RunSettings:
    """Read and check a run settings file. Every path in it is relative to the file's folder,
    except the sources, which are relative to `root`."""
    path = Path(path)
    from evidex._files import MAX_DOCUMENT_BYTES, YamlTooLarge, load_yaml

    try:
        if path.stat().st_size > MAX_DOCUMENT_BYTES:
            raise RunError(f"{path}: file is larger than {MAX_DOCUMENT_BYTES:,} bytes")
        text = path.read_text(encoding="utf-8")
        doc = load_yaml(text)
    except OSError as exc:
        raise RunError(f"{path}: cannot read the run settings ({exc.strerror or exc})") from exc
    except (yaml.YAMLError, YamlTooLarge) as exc:
        raise RunError(f"{path}: not valid YAML ({exc})") from exc
    if not isinstance(doc, dict):
        raise RunError(f"{path}: the run settings must be a mapping; see docs/automatic-runs.md")
    where = path.name
    _no_secrets(doc, where)
    _known(doc, TOP_KEYS, where)
    if doc.get("evidex_run", FORMAT) != FORMAT:
        raise RunError(f"{where}: evidex_run: this version of Evidex reads settings format {FORMAT}")
    base = path.resolve().parent

    system = doc.get("system")
    if not isinstance(system, dict) or not str(system.get("name") or "").strip():
        raise RunError(f"{where}: system: give the system's name, e.g. system: {{name: HireFlow}}")
    _known(system, ("name", "version"), f"{where}: system")
    version = system.get("version")

    raw = doc.get("sources")
    if not isinstance(raw, dict):
        raise RunError(f"{where}: sources: list at least one source, e.g. sources: {{code: [app]}}")
    _known(raw, SOURCE_KEYS, f"{where}: sources")
    sources: dict[str, Any] = {}
    for key in SOURCE_LISTS:
        sources[key] = _strings(raw.get(key), f"{where}: sources.{key}")
    if not any(sources[k] for k in SOURCE_LISTS):
        raise RunError(f"{where}: sources: list at least one source (ddl, code, iac, ui, postgres, sites...)")
    for conn in sources["postgres"]:
        if _PASSWORD_IN_CONN.search(conn):
            raise RunError(
                f"{where}: sources.postgres: a connection string holds a password. Keep it out of "
                "the settings: use PGPASSWORD, or postgres_env with the name of a secret variable"
            )
    for name in sources["postgres_env"]:
        if not _ENV_NAME.match(name):
            raise RunError(f"{where}: sources.postgres_env: {name!r} is not an environment variable name")
    for url in sources["sites"]:
        if "@" in url.split("//", 1)[-1].split("/", 1)[0]:
            raise RunError(f"{where}: sources.sites: an address holds a user name or password; remove it")
    sources["store"] = raw.get("store")
    sources["sample"] = _int(raw.get("sample", 0), f"{where}: sources.sample", 0, 10_000)
    sources["detector"] = raw.get("detector", "patterns")
    if sources["detector"] not in ("patterns", "presidio"):
        raise RunError(f"{where}: sources.detector: use patterns or presidio")
    sources["spacy_model"] = raw.get("spacy_model")
    raw_delay = raw.get("site_delay", 1.0)
    if isinstance(raw_delay, bool):
        raise RunError(f"{where}: sources.site_delay: give a number of seconds from 0.2 to 60")
    try:
        sources["site_delay"] = float(raw_delay)
    except (TypeError, ValueError, OverflowError) as exc:
        raise RunError(f"{where}: sources.site_delay: give a number of seconds from 0.2 to 60") from exc
    if not 0.2 <= sources["site_delay"] <= 60:
        raise RunError(f"{where}: sources.site_delay: give a number of seconds from 0.2 to 60")
    sources["site_pages"] = _int(raw.get("site_pages", 20), f"{where}: sources.site_pages", 1, 200)
    root = (base / str(doc.get("root") or ".")).resolve()
    if not root.is_dir():
        raise RunError(f"{where}: root: {root} is not a folder")
    sources["site_ca"] = str((root / raw["site_ca"]).resolve()) if raw.get("site_ca") else None

    answers = [base / p for p in _strings(doc.get("answers"), f"{where}: answers")]
    acceptances = [base / p for p in _strings(doc.get("acceptances"), f"{where}: acceptances")]
    imports = doc.get("imports")
    if imports is not None and (not isinstance(imports, str) or not imports.strip()):
        raise RunError(f"{where}: imports: give the path of one imported findings file")
    retention = doc.get("retention")
    if retention is not None and (not isinstance(retention, str) or not retention.strip()):
        raise RunError(f"{where}: retention: give the path of one retention schedule file")
    duties = doc.get("duties")
    if duties is not None and (not isinstance(duties, str) or not duties.strip()):
        raise RunError(f"{where}: duties: give the path of one periodic duties file")
    packs = [base / p for p in _strings(doc.get("packs"), f"{where}: packs")]
    date = doc.get("date")
    if date is not None:
        try:
            date = dt.date.fromisoformat(str(date))
        except ValueError as exc:
            raise RunError(f"{where}: date: use YYYY-MM-DD, or leave it out to check today's law") from exc
    fail_on = str(doc.get("fail_on", "new-failures"))
    if fail_on not in FAIL_ON:
        raise RunError(f"{where}: fail_on: use one of {', '.join(FAIL_ON)}")
    questions = str(doc.get("questions", "any"))
    if questions not in QUESTIONS:
        raise RunError(f"{where}: questions: use any (every open question needs a person) or new")

    signing = doc.get("signing") or {}
    if not isinstance(signing, dict):
        raise RunError(f"{where}: signing: give key_env or key_file")
    _known(signing, SIGNING_KEYS, f"{where}: signing")
    key_env = signing.get("key_env")
    if key_env is not None and not _ENV_NAME.match(str(key_env)):
        raise RunError(f"{where}: signing.key_env: {key_env!r} is not an environment variable name")
    key_file = base / signing["key_file"] if signing.get("key_file") else None
    if key_env and key_file:
        raise RunError(f"{where}: signing: give key_env or key_file, not both")
    required = signing.get("required", bool(key_env or key_file))
    if not isinstance(required, bool):
        raise RunError(f"{where}: signing.required: use true or false")

    return RunSettings(
        path=path,
        text=text,
        name=str(system["name"]).strip(),
        version=str(version) if version is not None else None,
        root=root,
        sources=sources,
        answers=answers,
        acceptances=acceptances,
        imports=base / imports if imports else None,
        packs=packs,
        date=date,
        output=(base / str(doc.get("output") or "evidex-runs")).resolve(),
        baseline=(base / doc["baseline"]).resolve() if doc.get("baseline") else None,
        fail_on=fail_on,
        questions=questions,
        key_env=str(key_env) if key_env else None,
        key_file=key_file,
        sign_required=required,
        retention=base / retention if retention else None,
        duties=base / duties if duties else None,
    )


def _known(doc: dict[str, Any], keys: tuple[str, ...], where: str) -> None:
    unknown = sorted(set(doc) - set(keys))
    if unknown:
        raise RunError(f"{where}: unknown setting(s) {', '.join(map(str, unknown))}; use {', '.join(keys)}")


def _strings(value: Any, where: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(x, str) and x.strip() for x in value):
        raise RunError(f"{where}: give a list of text values")
    return [x.strip() for x in value]


def _int(value: Any, where: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise RunError(f"{where}: give a whole number from {low} to {high}")
    return value


def _no_secrets(node: Any, where: str, path: str = "") -> None:
    """Refuse a settings file that holds anything named like a secret. Names of environment
    variables (key_env, postgres_env) are fine: they are where the secret is, not the secret."""
    if isinstance(node, dict):
        for k, v in node.items():
            here = f"{path}.{k}" if path else str(k)
            if _SECRET_NAME.search(str(k)) and v not in (None, "", []):
                raise RunError(
                    f"{where}: {here}: the run settings must not hold passwords or keys. Put the "
                    "secret in an environment variable (a CI secret) and name the variable instead"
                )
            _no_secrets(v, where, here)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _no_secrets(v, where, f"{path}[{i}]")
    elif isinstance(node, str) and "PRIVATE KEY-----" in node:
        raise RunError(f"{where}: {path}: holds a private key. Put it in a CI secret and use signing.key_env")
