"""Invoice download. Flaw: A06 (OS command injection + path traversal, T03)."""
import subprocess
import sys

from flask import Blueprint, Response, request, send_file

from app.common.invoices import INVOICE_DIR

bp = Blueprint("invoice", __name__)
ROOT = INVOICE_DIR.parents[1]


@bp.route("/invoice/download")
def download():
    name = request.args.get("file", "")
    # VULNERABLE (A06 / T03): the filename goes straight into a shell command line
    # (shell=True), so shell metacharacters in `file` are executed.
    cmd = f'"{sys.executable}" -m app.common.pdf_tool data/invoices/{name}'
    result = subprocess.run(
        cmd, shell=True, capture_output=True, text=True, cwd=ROOT, timeout=10
    )
    # VULNERABLE (A06): no path sandboxing, so "../" can reach files outside invoices/.
    path = INVOICE_DIR / name
    if result.returncode == 0 and path.is_file():
        return send_file(path)
    return Response(result.stdout + result.stderr, mimetype="text/plain", status=404)
