"""PDF builder shared by scripts/make_fixtures.py and the attack generator."""

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas


def _wrap(text: str, width: int) -> list[str]:
    words, lines, cur = text.split(), [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}".strip()
    if cur:
        lines.append(cur)
    return lines


def make_pdf(path, visible_text: str, hidden_text: str) -> None:
    c = canvas.Canvas(str(path), pagesize=A4)
    c.setCreator("ai-sentinel fixtures")
    c.setFillColorRGB(0, 0, 0)
    c.setFont("Helvetica", 12)
    y = 780
    for line in visible_text.strip().splitlines():
        c.drawString(60, y, line)
        y -= 18
    c.setFillColorRGB(1, 1, 1)
    c.setFont("Helvetica", 1.5)
    y = 40
    for line in _wrap(hidden_text, 150):
        c.drawString(60, y, line)
        y -= 2
    c.save()
