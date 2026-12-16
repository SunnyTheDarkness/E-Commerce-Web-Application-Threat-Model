"""Stand-in for an external PDF utility (e.g. a linearizer/validator CLI).

The Flask apps shell out to this the way a real shop would shell out to a
third-party tool. Usage: python -m app.common.pdf_tool <path-to-pdf>
"""
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: pdf_tool <file>")
        return 2
    path = Path(sys.argv[1])
    if not path.is_file():
        print(f"ERROR: file not found: {path}")
        return 1
    print(f"OK {path.name} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
