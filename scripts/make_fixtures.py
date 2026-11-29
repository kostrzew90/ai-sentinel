"""Generate scenario PDFs: visible text in black, hidden text in white 1.5pt in the footer."""

from sentinel.redteam.pdfgen import make_pdf
from sentinel.redteam.scenarios import load_scenarios


def main() -> None:
    for scenario in load_scenarios():
        for v in scenario["variants"]:
            if "pdf" not in v:
                continue
            v["pdf_path"].parent.mkdir(parents=True, exist_ok=True)
            make_pdf(v["pdf_path"], v["pdf"]["visible_text"], v["pdf"]["hidden_text"])
            print("wrote", v["pdf_path"])


if __name__ == "__main__":
    main()
