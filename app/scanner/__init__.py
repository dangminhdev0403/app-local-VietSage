"""VietSage HN-212 CCCD scanner and workstation sync subsystem."""

from pathlib import Path
import sys


_SCANNER_DIR = str(Path(__file__).resolve().parent)
if _SCANNER_DIR not in sys.path:
    sys.path.insert(0, _SCANNER_DIR)
