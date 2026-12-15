"""Convert the Stage 3 report from Markdown to Word (.docx) with python-docx.

Supports what the report uses: headings (#, ##, ###), paragraphs with **bold**,
`code` and [links](url), bullet and numbered lists, pipe tables and fenced code
blocks.

    python docs/stage3/md_to_docx.py docs/stage3/stage3-report.md stage3-report.docx
"""

import re
import sys

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor

INLINE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))")


def add_inline(paragraph, text, size=None):
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            run = paragraph.add_run(part[2:-2].replace("`", ""))
            run.bold = True
        elif part.startswith("`") and part.endswith("`"):
            run = paragraph.add_run(part[1:-1])
            run.font.name = "Consolas"
            run._element.rPr.rFonts.set(qn("w:eastAsia"), "Consolas")
            run.font.color.rgb = RGBColor(0x1F, 0x3A, 0x5F)
        elif part.startswith("["):
            label, url = re.match(r"\[([^\]]+)\]\(([^)]+)\)", part).groups()
            run = paragraph.add_run(label if label == url else f"{label} ({url})")
            run.font.color.rgb = RGBColor(0x1F, 0x4E, 0x99)
        else:
            run = paragraph.add_run(part)
        if size:
            run.font.size = size


def shade(cell, hex_fill):
    props = cell._element.get_or_add_tcPr()
    shading = OxmlElement("w:shd")
    shading.set(qn("w:val"), "clear")
    shading.set(qn("w:color"), "auto")
    shading.set(qn("w:fill"), hex_fill)
    props.append(shading)


def add_table(doc, rows):
    cells = [[c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", r.strip().strip("|"))] for r in rows]
    header, body = cells[0], [r for r in cells[2:]]
    table = doc.add_table(rows=1 + len(body), cols=len(header))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, row in enumerate([header] + body):
        for j in range(len(header)):
            cell = table.rows[i].cells[j]
            cell.paragraphs[0].text = ""
            add_inline(cell.paragraphs[0], row[j] if j < len(row) else "", Pt(9))
            if i == 0:
                for run in cell.paragraphs[0].runs:
                    run.bold = True
                shade(cell, "DCE6F1")
    doc.add_paragraph()


def convert(src, dest):
    doc = Document()
    doc.core_properties.title = "stage3-report"
    doc.core_properties.author = "Hoang Vinh Nguyen"
    doc.core_properties.subject = "EECS 3311 Fall 2026, Stage 3: Testing and Agent Validation"
    style = doc.styles["Normal"]
    style.font.name = "Calibri"
    style.font.size = Pt(11)
    for level, size in ((1, 16), (2, 13), (3, 11.5)):
        h = doc.styles[f"Heading {level}"]
        h.font.size = Pt(size)
        h.font.color.rgb = RGBColor(0x1F, 0x3A, 0x5F)
    lines = open(src, encoding="utf-8").read().splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            block = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                block.append(lines[i])
                i += 1
            p = doc.add_paragraph()
            run = p.add_run("\n".join(block))
            run.font.name = "Consolas"
            run.font.size = Pt(8.5)
            p.paragraph_format.left_indent = Pt(12)
        elif line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(lines[i])
                i += 1
            add_table(doc, rows)
            continue
        elif re.match(r"^#{1,4} ", line):
            hashes = len(line.split(" ", 1)[0])
            doc.add_heading(line[hashes + 1:].replace("`", ""), level=hashes - 1)
        elif re.match(r"^\s*[-*] ", line):
            p = doc.add_paragraph(style="List Bullet" if not line.startswith("  ") else "List Bullet 2")
            add_inline(p, re.sub(r"^\s*[-*] ", "", line))
        elif re.match(r"^\d+\. ", line):
            p = doc.add_paragraph(style="List Number")
            add_inline(p, re.sub(r"^\d+\. ", "", line))
        elif line.startswith("> "):
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Pt(18)
            add_inline(p, line[2:])
            for run in p.runs:
                run.italic = True
        elif line.strip():
            p = doc.add_paragraph()
            add_inline(p, line)
        i += 1
    doc.save(dest)


if __name__ == "__main__":
    convert(sys.argv[1], sys.argv[2])
