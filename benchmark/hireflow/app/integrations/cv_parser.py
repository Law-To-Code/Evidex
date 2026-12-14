"""CV parsing integration (made up). PLANTED: eu-gdpr/A44-46.

Every uploaded CV is sent to a parsing service hosted in India. No transfer clauses or
other safeguard is recorded in the vendor file.
"""

import requests

PARSER_URL = "https://api.cvparse.example/v2/parse"  # vendor hosts in ap-south-1 (Mumbai)


def parse(cv_bytes: bytes) -> dict:
    return requests.post(PARSER_URL, files={"cv": cv_bytes}, timeout=30).json()
