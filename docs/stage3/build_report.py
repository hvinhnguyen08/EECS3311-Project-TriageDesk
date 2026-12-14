"""Assemble docs/stage3/stage3-report.md with the KUMA sections and write stage3-report.docx."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from md_to_docx import convert  # noqa: E402

text = (HERE / "stage3-report.md").read_text(encoding="utf-8")
text = text.replace("KUMA_RESULTS_PLACEHOLDER", (HERE / "kuma-results.md").read_text(encoding="utf-8"))
text = text.replace("KUMA_RETEST_PLACEHOLDER", (HERE / "kuma-retest.md").read_text(encoding="utf-8"))
built = HERE / "stage3-report.built.md"
built.write_text(text, encoding="utf-8")
convert(built, HERE.parent.parent / "stage3-report.docx")
print("Wrote stage3-report.docx")
