"""Shared HTTP helper (made up). Nothing is planted here: it sends whatever its callers pass."""

import requests


def upload(url: str, files: dict, timeout: int = 30) -> dict:
    return requests.post(url, files=files, timeout=timeout).json()
