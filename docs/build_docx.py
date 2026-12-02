import os
import re
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import parse_xml
from docx.oxml.ns import nsdecls

from generate_unified_report import generate_unified_report

DOCS_DIR = os.path.dirname(os.path.abspath(__file__))

FILES = [
    ("0_UNIFIED_PROJECT_REPORT.md", "0_UNIFIED_PROJECT_REPORT.docx"),
    ("1_PRD.md", "1_PRD.docx"),
    ("2_TECHNICAL_ARCHITECTURE.md", "2_TECHNICAL_ARCHITECTURE.docx"),
    ("3_SECURITY_AND_ACCESS.md", "3_SECURITY_AND_ACCESS.docx"),
    ("4_FRONTEND_SPEC.md", "4_FRONTEND_SPEC.docx"),
    ("5_FEATURE_TICKET_LIST.md", "5_FEATURE_TICKET_LIST.docx"),
    ("6_RESEARCH_LITERATURE_REVIEW.md", "6_RESEARCH_LITERATURE_REVIEW.docx"),
    ("8_ATTACK_LANDSCAPE_AND_IMPROVEMENT_PLAN.md", "8_ATTACK_LANDSCAPE_AND_IMPROVEMENT_PLAN.docx"),
]


def set_cell_background(cell, hex_color):
    tcPr = cell._element.get_or_add_tcPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color}"/>')
    tcPr.append(shd)


def set_cell_margins(cell, top=100, bottom=100, left=150, right=150):
    tcPr = cell._element.get_or_add_tcPr()
    tcMar = parse_xml(
        f'<w:tcMar {nsdecls("w")}><w:top w:w="{top}" w:type="dxa"/><w:bottom w:w="{bottom}" w:type="dxa"/>'
        f'<w:left w:w="{left}" w:type="dxa"/><w:right w:w="{right}" w:type="dxa"/></w:tcMar>'
    )
    tcPr.append(tcMar)


def set_table_borders(table, color="D1D5DB", sz="4", val="single"):
    tblPr = table._element.xpath("w:tblPr")
    if tblPr:
        borders = parse_xml(
            f'<w:tblBorders {nsdecls("w")}>'
            f'  <w:top w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
            f'  <w:bottom w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
            f'  <w:insideH w:val="{val}" w:sz="{sz}" w:space="0" w:color="{color}"/>'
            f'  <w:insideV w:val="none"/>'
            f'  <w:left w:val="none"/>'
            f'  <w:right w:val="none"/>'
            f"</w:tblBorders>"
        )
        tblPr[0].append(borders)


def add_styled_heading(doc, text, level, compact=False):
    p = doc.add_paragraph()
    p.paragraph_format.keep_with_next = True
    run = p.add_run(text)
    run.font.name = "Arial"
    run.bold = True

    if level == 1:
        p.paragraph_format.space_before = Pt(8 if compact else 18)
        p.paragraph_format.space_after = Pt(3 if compact else 6)
        run.font.size = Pt(16 if compact else 20)
        run.font.color.rgb = RGBColor(30, 58, 138)
    elif level == 2:
        p.paragraph_format.space_before = Pt(8 if compact else 14)
        p.paragraph_format.space_after = Pt(2 if compact else 4)
        run.font.size = Pt(12 if compact else 15)
        run.font.color.rgb = RGBColor(14, 116, 144)
    elif level == 3:
        p.paragraph_format.space_before = Pt(6 if compact else 10)
        p.paragraph_format.space_after = Pt(1.5 if compact else 2)
        run.font.size = Pt(10.5 if compact else 12)
        run.font.color.rgb = RGBColor(31, 41, 55)
    else:
        p.paragraph_format.space_before = Pt(4 if compact else 8)
        p.paragraph_format.space_after = Pt(1 if compact else 2)
        run.font.size = Pt(9.5 if compact else 11)
        run.font.color.rgb = RGBColor(55, 65, 81)
    return p


def add_code_block(doc, code_text, compact=False):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(3 if compact else 6)
    p.paragraph_format.space_after = Pt(3 if compact else 6)
    p.paragraph_format.left_indent = Inches(0.12 if compact else 0.2)
    p.paragraph_format.right_indent = Inches(0.12 if compact else 0.2)

    run = p.add_run(code_text)
    run.font.name = "Consolas"
    run.font.size = Pt(7.5 if compact else 9)
    run.font.color.rgb = RGBColor(30, 41, 59)

    pPr = p._element.get_or_add_pPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="F1F5F9"/>')
    pPr.append(shd)


def add_callout(doc, text, compact=False):
    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False

    cell = table.cell(0, 0)
    cell.width = Inches(7.1 if compact else 6.5)
    set_cell_background(cell, "EFF6FF")
    set_cell_margins(
        cell,
        top=60 if compact else 120,
        bottom=60 if compact else 120,
        left=120 if compact else 180,
        right=120 if compact else 180,
    )

    tcPr = cell._element.get_or_add_tcPr()
    borders = parse_xml(
        f'<w:tcBorders {nsdecls("w")}>'
        f'  <w:left w:val="single" w:sz="24" w:space="0" w:color="2563EB"/>'
        f'  <w:top w:val="none"/>'
        f'  <w:bottom w:val="none"/>'
        f'  <w:right w:val="none"/>'
        f"</w:tcBorders>"
    )
    tcPr.append(borders)

    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(1 if compact else 2)
    p.paragraph_format.space_after = Pt(1 if compact else 2)
    parse_inline_formatting(p, text, font_pt=8.8 if compact else 10, color_override=RGBColor(30, 58, 138))

    p_after = doc.add_paragraph()
    p_after.paragraph_format.space_before = Pt(0)
    p_after.paragraph_format.space_after = Pt(2 if compact else 4)


def _strip_markdown_links(text):
    return re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1", text)


def parse_inline_formatting(paragraph, text, font_pt=10, color_override=None):
    cleaned = _strip_markdown_links(text)
    parts = re.split(r"(\*\*.*?\*\*|\*.*?\*|`.*?`)", cleaned)
    for part in parts:
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            run = paragraph.add_run(part[2:-2])
            run.font.name = "Arial"
            run.font.size = Pt(font_pt)
            run.bold = True
            run.font.color.rgb = color_override or RGBColor(31, 41, 55)
        elif part.startswith("*") and part.endswith("*"):
            run = paragraph.add_run(part[1:-1])
            run.font.name = "Arial"
            run.font.size = Pt(font_pt)
            run.italic = True
            run.font.color.rgb = color_override or RGBColor(55, 65, 81)
        elif part.startswith("`") and part.endswith("`"):
            run = paragraph.add_run(part[1:-1])
            run.font.name = "Consolas"
            run.font.size = Pt(max(7.5, font_pt - 0.5))
            run.font.color.rgb = RGBColor(150, 30, 30)
        else:
            run = paragraph.add_run(part)
            run.font.name = "Arial"
            run.font.size = Pt(font_pt)
            run.font.color.rgb = color_override or RGBColor(55, 65, 81)


def render_markdown_table(doc, lines, compact=False):
    rows_data = []
    for line in lines:
        cells = [c.strip() for c in line.split("|")[1:-1]]
        if cells and all(re.match(r"^:?-{2,}:?$", c) for c in cells):
            continue
        rows_data.append(cells)

    if not rows_data:
        return

    num_cols = max(len(r) for r in rows_data)
    table = doc.add_table(rows=len(rows_data), cols=num_cols)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = True
    set_table_borders(table, color="D1D5DB", sz="4", val="single")

    font_pt = 8.2 if compact else 9.5
    for r_idx, row in enumerate(rows_data):
        for c_idx in range(num_cols):
            cell = table.cell(r_idx, c_idx)
            val = row[c_idx] if c_idx < len(row) else ""

            p = cell.paragraphs[0]
            p.paragraph_format.space_before = Pt(1.5 if compact else 3)
            p.paragraph_format.space_after = Pt(1.5 if compact else 3)

            if r_idx == 0:
                set_cell_background(cell, "1E3A8A")
                set_cell_margins(cell, top=55 if compact else 100, bottom=55 if compact else 100, left=80 if compact else 120, right=80 if compact else 120)
                run = p.add_run(_strip_markdown_links(val))
                run.font.name = "Arial"
                run.font.size = Pt(font_pt)
                run.bold = True
                run.font.color.rgb = RGBColor(255, 255, 255)
            else:
                bg_color = "F8FAFC" if r_idx % 2 == 1 else "FFFFFF"
                set_cell_background(cell, bg_color)
                set_cell_margins(cell, top=40 if compact else 80, bottom=40 if compact else 80, left=80 if compact else 120, right=80 if compact else 120)
                parse_inline_formatting(p, val, font_pt=font_pt)

    p_after = doc.add_paragraph()
    p_after.paragraph_format.space_before = Pt(0)
    p_after.paragraph_format.space_after = Pt(2 if compact else 4)


def convert_md_to_docx(md_path, docx_path, compact=False):
    doc = Document()

    margin = 0.6 if compact else 1.0
    for section in doc.sections:
        section.top_margin = Inches(margin)
        section.bottom_margin = Inches(margin)
        section.left_margin = Inches(0.65 if compact else margin)
        section.right_margin = Inches(0.65 if compact else margin)

    with open(md_path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    in_code_block = False
    code_lines = []
    in_table = False
    table_lines = []
    body_pt = 9.0 if compact else 10.0

    i = 0
    while i < len(lines):
        line = lines[i].rstrip("\r\n")

        if line.startswith("```"):
            if in_code_block:
                add_code_block(doc, "\n".join(code_lines), compact=compact)
                code_lines = []
                in_code_block = False
            else:
                in_code_block = True
                code_lines = []
            i += 1
            continue

        if in_code_block:
            code_lines.append(line)
            i += 1
            continue

        if line.strip().startswith("|") and line.strip().endswith("|"):
            table_lines.append(line.strip())
            in_table = True
            i += 1
            continue
        elif in_table:
            render_markdown_table(doc, table_lines, compact=compact)
            table_lines = []
            in_table = False

        if line.startswith("> "):
            add_callout(doc, line[2:].strip(), compact=compact)
            i += 1
            continue

        if line.strip() == "---":
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(3 if compact else 6)
            p.paragraph_format.space_after = Pt(3 if compact else 6)
            pPr = p._element.get_or_add_pPr()
            pbdr = parse_xml(f'<w:pBdr {nsdecls("w")}><w:bottom w:val="single" w:sz="6" w:space="1" w:color="E2E8F0"/></w:pBdr>')
            pPr.append(pbdr)
            i += 1
            continue

        if line.startswith("# "):
            add_styled_heading(doc, line[2:].strip(), 1, compact=compact)
            i += 1
            continue
        if line.startswith("## "):
            add_styled_heading(doc, line[3:].strip(), 2, compact=compact)
            i += 1
            continue
        if line.startswith("### "):
            add_styled_heading(doc, line[4:].strip(), 3, compact=compact)
            i += 1
            continue
        if line.startswith("#### "):
            add_styled_heading(doc, line[5:].strip(), 4, compact=compact)
            i += 1
            continue

        if line.strip().startswith("- ") or line.strip().startswith("* "):
            indent_level = (len(line) - len(line.lstrip())) // 2
            bullet_text = line.strip()[2:]
            p = doc.add_paragraph(style="List Bullet")
            p.paragraph_format.left_indent = Inches(0.22 * (indent_level + 1))
            p.paragraph_format.space_before = Pt(0.5 if compact else 1)
            p.paragraph_format.space_after = Pt(1 if compact else 2)
            p.paragraph_format.line_spacing = 1.08 if compact else 1.15
            parse_inline_formatting(p, bullet_text, font_pt=body_pt)
            i += 1
            continue

        num_match = re.match(r"^(\d+)\.\s+(.*)", line.strip())
        if num_match:
            item_text = num_match.group(2)
            p = doc.add_paragraph(style="List Number")
            p.paragraph_format.left_indent = Inches(0.22)
            p.paragraph_format.space_before = Pt(0.5 if compact else 1)
            p.paragraph_format.space_after = Pt(1 if compact else 2)
            p.paragraph_format.line_spacing = 1.08 if compact else 1.15
            parse_inline_formatting(p, item_text, font_pt=body_pt)
            i += 1
            continue

        if line.strip():
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(1 if compact else 2)
            p.paragraph_format.space_after = Pt(2 if compact else 4)
            p.paragraph_format.line_spacing = 1.08 if compact else 1.15
            parse_inline_formatting(p, line.strip(), font_pt=body_pt)

        i += 1

    if in_table and table_lines:
        render_markdown_table(doc, table_lines, compact=compact)

    doc.save(docx_path)
    print(f"Successfully generated: {docx_path}")


if __name__ == "__main__":
    # Refresh unified master report automatically from current code, manifests & benchmarks first
    generate_unified_report()
    for md_name, docx_name in FILES:
        md_file = os.path.join(DOCS_DIR, md_name)
        docx_file = os.path.join(DOCS_DIR, docx_name)
        if os.path.exists(md_file):
            convert_md_to_docx(md_file, docx_file, compact=(md_name == "0_UNIFIED_PROJECT_REPORT.md"))
        else:
            print(f"File not found: {md_file}")
