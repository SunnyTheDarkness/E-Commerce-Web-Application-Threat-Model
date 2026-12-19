"""C03: shell-free execution and path sandboxing for invoice downloads.

Layer 1: filename allow-list (only invoice_<number>.pdf).
Layer 2: the external tool is started with an argument LIST and shell=False,
         so no shell ever parses the filename.
Layer 3: the resolved path must stay inside data/invoices/.
"""
import re
import subprocess
import sys

from app.common.db import ROOT
from app.common.invoices import INVOICE_DIR

FILENAME = re.compile(r"invoice_(\d{1,9})\.pdf")


class InvalidInvoice(ValueError):
    """Raised for any filename or path that is not a real invoice."""


def safe_invoice_path(name: str):
    """Return (order_id, resolved_path) or raise InvalidInvoice."""
    match = FILENAME.fullmatch(name or "")
    if not match:
        raise InvalidInvoice("filename not allowed")
    path = (INVOICE_DIR / name).resolve()
    if not path.is_relative_to(INVOICE_DIR.resolve()) or not path.is_file():
        raise InvalidInvoice("outside sandbox or missing")
    return int(match.group(1)), path


def validate_with_tool(path) -> bool:
    result = subprocess.run(
        [sys.executable, "-m", "app.common.pdf_tool", str(path)],
        shell=False,
        capture_output=True,
        text=True,
        timeout=10,
        cwd=ROOT,
    )
    return result.returncode == 0
