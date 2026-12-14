"""HireFlow settings (made up)."""

import os

# The CV parser's address can be changed per environment; the default is the vendor's API,
# hosted in ap-south-1 (Mumbai).
CV_PARSER_URL = os.getenv("CV_PARSER_URL", "https://api.cvparse.example/v2/parse")
