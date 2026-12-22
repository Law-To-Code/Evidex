"""Keep one GitHub issue per fix-plan item, so a team can track fixes where it already works.

Each issue's body starts with a hidden marker that holds the item's stable id, so the next run
finds the same issue and updates it instead of opening a new one. An item that closes in the
plan closes its issue; an item that reopens reopens it. Issues without the marker are never
touched.

`evidex plan sync-github` shows what it would do and changes nothing unless you add --apply.
With --apply it uses the GitHub REST API, with a token from an environment variable (default
GITHUB_TOKEN), and opens connections only to the API host (and a proxy the environment names).
"""

from __future__ import annotations

import json
import re
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, urlsplit

API = "https://api.github.com"
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
MANAGED = ("overdue",)  # labels Evidex adds and takes off; the sync label is the other one
_MARKER = re.compile(r"<!-- evidex-plan-item: (f-[0-9a-f]{16}) -->")


class SyncError(RuntimeError):
    """The sync could not finish. The message never holds the token."""


def default_opener() -> Callable:
    """The real opener. Call it only inside `only_to(allowed_hosts())`."""
    return urllib.request.urlopen


def check_repo(repo: str) -> str:
    if not _REPO.match(repo) or ".." in repo:
        raise SyncError(f"{repo!r} is not a repository name; use owner/name")
    return repo


MAX_RESPONSE_BYTES = 10_000_000


def _call(opener: Callable, method: str, url: str, token: str, body: dict | None = None) -> Any:
    if urlsplit(url).scheme != "https":
        raise SyncError("the GitHub API address must start with https://")
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)  # noqa: S310 - https only, checked above
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    req.add_header("User-Agent", "evidex-plan-sync")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with opener(req, timeout=30) as resp:  # nosec B310 - the scheme is checked above
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
    except OSError as exc:
        code = getattr(exc, "code", None)
        why = f"GitHub answered {code}" if code else f"could not reach GitHub ({type(exc).__name__})"
        raise SyncError(f"{method} {urlsplit(url).path}: {why}") from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise SyncError(f"{method} {urlsplit(url).path}: GitHub response exceeded {MAX_RESPONSE_BYTES} bytes")
    return json.loads(raw) if raw else None


def existing_issues(repo: str, token: str, label: str, opener: Callable, api: str = API) -> dict[str, dict]:
    """The repository's issues that carry an Evidex marker, by item id."""
    found: dict[str, dict] = {}
    page = 1
    while True:
        url = f"{api}/repos/{repo}/issues?state=all&labels={quote(label, safe='')}&per_page=100&page={page}"
        batch = _call(opener, "GET", url, token) or []
        for issue in batch:
            if "pull_request" in issue:
                continue
            m = _MARKER.search(issue.get("body") or "")
            if m and m.group(1) not in found:
                found[m.group(1)] = issue
        if len(batch) < 100 or page >= 50:
            return found
        page += 1


def plan_actions(payloads: list[dict[str, Any]], existing: dict[str, dict]) -> list[dict[str, Any]]:
    """What to do for each item: create, update, close, reopen, or nothing."""
    out = []
    for p in payloads:
        issue = existing.get(p["id"])
        if issue is None:
            if p["state"] == "open":
                out.append({"action": "create", "id": p["id"], "number": None, "payload": p})
            continue
        have_labels = sorted(
            lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in issue.get("labels", [])
        )
        # Evidex sets its own label and "overdue"; any other label the team added is kept.
        want_labels = sorted((set(have_labels) - set(MANAGED) - {p["labels"][0]}) | set(p["labels"]))
        same = (
            issue.get("title") == p["title"]
            and (issue.get("body") or "") == p["body"]
            and issue.get("state") == p["state"]
            and want_labels == have_labels
        )
        if same:
            continue
        if issue.get("state") != p["state"]:
            action = "close" if p["state"] == "closed" else "reopen"
        else:
            action = "update"
        out.append(
            {
                "action": action,
                "id": p["id"],
                "number": issue["number"],
                "payload": p,
                # A PATCH with labels replaces them all, so send the team's labels too.
                "labels": want_labels,
            }
        )
    return out


def apply_actions(
    actions: list[dict[str, Any]], repo: str, token: str, opener: Callable, api: str = API
) -> list[dict[str, Any]]:
    done = []
    for a in actions:
        p = a["payload"]
        if a["action"] == "create":
            body = {"title": p["title"], "body": p["body"], "labels": p["labels"]}
            made = _call(opener, "POST", f"{api}/repos/{repo}/issues", token, body)
            a = {**a, "number": (made or {}).get("number")}
        else:
            labels = a.get("labels", p["labels"])
            body = {"title": p["title"], "body": p["body"], "labels": labels, "state": p["state"]}
            _call(opener, "PATCH", f"{api}/repos/{repo}/issues/{a['number']}", token, body)
        done.append(a)
    return done


def allowed_hosts(api: str = API) -> list[tuple[str, int]]:
    """The API host, and the proxy for https that the environment names, if any."""
    u = urlsplit(api)
    hosts = [(u.hostname or "", u.port or 443)]
    proxy = urllib.request.getproxies().get("https")
    if proxy:
        p = urlsplit(proxy if "://" in proxy else "http://" + proxy)
        if p.hostname:
            hosts.append((p.hostname, p.port or (443 if p.scheme == "https" else 80)))
    return hosts
