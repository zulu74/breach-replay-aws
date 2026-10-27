"""Breach Replay attack harness: replays real-world breach steps against YOUR sandbox
and measures what the detection and response pipeline did about them."""
import sys
from pathlib import Path

# The harness reuses the Lambda code (catalog, store) so numbers and names can never drift.
_SRC = str(Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

__version__ = "1.0.0"
