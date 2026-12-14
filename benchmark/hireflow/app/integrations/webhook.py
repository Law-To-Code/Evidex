"""Applicant-tracking webhook (made up). Near miss: nothing is planted here.

The address is set only when the system runs, so no reader can see where this goes. The
reader must list the call for a person to answer, not drop it.
"""

import os

import requests


def notify(application_id: str) -> None:
    requests.post(os.environ["ATS_WEBHOOK_URL"], json={"application_id": application_id}, timeout=10)
