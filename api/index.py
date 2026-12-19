"""
Vercel Serverless Function entrypoint for PhishGuard.
Exports the Flask WSGI application instance (`app`) from the project root.
"""

from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import app  # noqa: E402, F401
