"""Transactional e-mail (made up). Near miss: nothing is planted here.

The e-mail service is hosted in Ireland, inside the EEA, so no transfer safeguard is needed.
"""

import requests

MAIL_API = "https://api.mailservice.example/v3/send"


def send_email(to: str, template: str, first_name: str = "") -> None:
    requests.post(MAIL_API, json={"to": to, "template": template, "first_name": first_name}, timeout=10)
