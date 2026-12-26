"""Where the ARGUS API is, and whether it answers."""

import os

import requests

API_URL = os.environ.get("ARGUS_API_URL", "http://localhost:8080").rstrip("/")


def api_is_up() -> bool:
    try:
        return requests.get(f"{API_URL}/health", timeout=2).ok
    except requests.RequestException:
        return False
