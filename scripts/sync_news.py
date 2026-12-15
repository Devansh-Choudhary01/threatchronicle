"""Portable one-shot entry point for a future OS or cloud scheduler."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from news_admin import main


if __name__ == '__main__':
    raise SystemExit(main(['sync']))
