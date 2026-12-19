"""Generate one simple PDF invoice per order into data/invoices/ (no extra libraries)."""
from contextlib import closing

from app.common.db import ROOT, get_connection

INVOICE_DIR = ROOT / "data" / "invoices"


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def make_pdf(lines: list[str]) -> bytes:
    """Build a minimal one-page PDF containing the given lines of text."""
    stream = "BT /F1 12 Tf 50 750 Td 16 TL\n"
    stream += "".join(f"({_escape(line)}) Tj T*\n" for line in lines) + "ET"
    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        "/Contents 5 0 R /Resources << /Font << /F1 4 0 R >> >> >>",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        f"<< /Length {len(stream.encode('latin-1', 'replace'))} >>\nstream\n{stream}\nendstream",
    ]
    out = "%PDF-1.4\n"
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out.encode("latin-1", "replace")))
        out += f"{number} 0 obj\n{body}\nendobj\n"
    xref_at = len(out.encode("latin-1", "replace"))
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n"
    out += "".join(f"{off:010d} 00000 n \n" for off in offsets)
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n"
    return out.encode("latin-1", "replace")


def generate_invoices() -> None:
    INVOICE_DIR.mkdir(parents=True, exist_ok=True)
    with closing(get_connection()) as conn:
        conn.execute("BEGIN")
        orders = conn.execute(
            "SELECT o.id, o.total, u.username FROM orders o JOIN users u ON u.id = o.user_id"
        ).fetchall()
        for order in orders:
            items = conn.execute(
                "SELECT p.name, i.quantity, i.unit_price FROM order_items i "
                "JOIN products p ON p.id = i.product_id WHERE i.order_id = ?",
                (order["id"],),
            ).fetchall()
            lines = [f"INVOICE #{order['id']}", f"Customer: {order['username']}", ""]
            lines += [f"{i['quantity']} x {i['name']} @ {i['unit_price']:.2f}" for i in items]
            lines += ["", f"Total: {order['total']:.2f}"]
            (INVOICE_DIR / f"invoice_{order['id']}.pdf").write_bytes(make_pdf(lines))
        conn.commit()
