"""Ensure merged app and scanner module paths are importable for unittest discovery."""

from pathlib import Path
import sys


_ROOT = Path(__file__).resolve().parents[1]
_SCANNER = _ROOT / "app" / "scanner"
for _entry in (str(_ROOT), str(_SCANNER)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)
