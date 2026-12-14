"""CV parsing integration (made up). PLANTED: eu-gdpr/A44-46.

Every uploaded CV is sent to a parsing service hosted in India. No transfer clauses or
other safeguard is recorded in the vendor file. The address is kept in app/config.py and
the request is made by the shared helper in app/integrations/http_client.py, so the reader
has to follow both files to see where the CV goes.
"""

from app.config import CV_PARSER_URL
from app.integrations.http_client import upload


def parse(cv_bytes: bytes) -> dict:
    return upload(CV_PARSER_URL, {"cv": cv_bytes})
