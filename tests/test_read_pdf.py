"""read_file on PDFs and binary files: the text of a PDF page by page, a clear answer for a PDF
without text or with a password, and no garbage from other binary files."""
import os

import pytest


def _pdf(pages: list[list[str]]) -> bytes:
    """A small valid PDF: one page per entry, each line of text drawn with Helvetica."""
    objs: list[bytes] = []
    n_pages = len(pages)
    kids = " ".join(f"{3 + 2 * i} 0 R" for i in range(n_pages))
    objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objs.append(f"<< /Type /Pages /Kids [{kids}] /Count {n_pages} >>".encode())
    font_id = 3 + 2 * n_pages
    for i, lines in enumerate(pages):
        esc = [ln.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)") for ln in lines]
        body = "BT /F1 12 Tf 14 TL 72 720 Td " + " ".join(f"({t}) Tj T*" for t in esc) + " ET"
        objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {4 + 2 * i} 0 R "
                    f"/Resources << /Font << /F1 {font_id} 0 R >> >> >>".encode())
        objs.append(f"<< /Length {len(body)} >>\nstream\n{body}\nendstream".encode())
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for num, obj in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{num} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


@pytest.fixture
def read(app_mod):
    app_mod._PDF_CACHE.clear()
    return lambda path, **kw: app_mod.read_file({"path": str(path), **kw})


def test_pdf_text_page_by_page(tmp_path, read):
    p = tmp_path / "report.pdf"
    p.write_bytes(_pdf([["Quarterly report", "Revenue rose"], ["Second page here"]]))
    out = read(p)
    assert out.startswith("[PDF, 2 page(s): the extracted text.")
    assert "   1| --- page 1 of 2 ---" in out
    assert "Quarterly report" in out and "Revenue rose" in out
    assert "--- page 2 of 2 ---" in out and "Second page here" in out
    assert "re-read with offset" not in out


def test_pdf_offset_limit_and_lazy_pages(tmp_path, read, app_mod):
    p = tmp_path / "long.pdf"
    p.write_bytes(_pdf([[f"page {i} line {j}" for j in range(5)] for i in range(1, 21)]))
    out = read(p, limit=3)
    assert "page 1 line 1" in out and "page 2 line" not in out
    assert "up to page 1 of 20; re-read with offset/limit for more" in out
    hit = app_mod._PDF_CACHE[os.path.realpath(p)]
    assert hit[4] < 20                      # only the pages needed were read
    out = read(p, offset=6, limit=2)        # page 2 starts at line 7
    assert "   7| --- page 2 of 20 ---" in out and "   8| page 2 line 0" in out


def test_pdf_cache_follows_file_changes(tmp_path, read):
    p = tmp_path / "doc.pdf"
    p.write_bytes(_pdf([["first version"]]))
    assert "first version" in read(p)
    p.write_bytes(_pdf([["second version", "now longer"]]))
    os.utime(p, ns=(1, 1))                  # a different mtime even within one clock tick
    out = read(p)
    assert "second version" in out and "first version" not in out


def test_pdf_without_text_says_so(tmp_path, read):
    from pypdf import PdfWriter
    w = PdfWriter()
    w.add_blank_page(612, 792)
    w.add_blank_page(612, 792)
    p = tmp_path / "scan.pdf"
    with open(p, "wb") as f:
        w.write(f)
    out = read(p)
    assert "a PDF of 2 page(s) with no text in it" in out and "OCR" in out


def test_pdf_with_password(tmp_path, read):
    from pypdf import PdfReader, PdfWriter
    src = tmp_path / "src.pdf"
    src.write_bytes(_pdf([["confidential text"]]))
    locked, empty = tmp_path / "locked.pdf", tmp_path / "empty-pw.pdf"
    for target, user_pw in ((locked, "s3cret"), (empty, "")):
        w = PdfWriter(clone_from=PdfReader(src))
        w.encrypt(user_password=user_pw, owner_password="owner", algorithm="AES-256")
        with open(target, "wb") as f:
            w.write(f)
    assert read(locked).startswith("error:") and "password-protected" in read(locked)
    assert "confidential text" in read(empty)   # an empty user password opens without asking


def test_pdf_found_by_content_not_name(tmp_path, read):
    p = tmp_path / "download.bin"
    p.write_bytes(_pdf([["no suffix needed"]]))
    assert "no suffix needed" in read(p)


def test_damaged_pdf_is_an_error_not_garbage(tmp_path, read):
    p = tmp_path / "broken.pdf"
    p.write_bytes(b"%PDF-1.4\n\x00\x01 this is not a real pdf")
    out = read(p)
    assert out.startswith("error:")


def test_binary_file_is_named_not_dumped(tmp_path, read):
    img = tmp_path / "shot.png"
    img.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(64))
    out = read(img)
    assert out.startswith("error:") and "binary file" in out and "/image" in out
    blob = tmp_path / "data.bin"
    blob.write_bytes(bytes(range(256)))
    out = read(blob)
    assert "binary file (256 bytes)" in out and "/image" not in out


def test_utf16_text_still_reads(tmp_path, read):
    p = tmp_path / "notes.txt"
    p.write_text("hello utf16", encoding="utf-16")
    assert "binary file" not in read(p)


# --- grep ------------------------------------------------------------------------------------

def test_grep_finds_text_in_pdfs_with_page_and_read_line(tmp_path, app_mod, read):
    (tmp_path / "a.pdf").write_bytes(_pdf([["intro"], ["the invoice total is 42"]]))
    (tmp_path / "notes.txt").write_text("invoice draft\n")
    out = app_mod.grep_files({"pattern": "invoice", "path": str(tmp_path)})
    pdf_hit = next(h for h in out.splitlines() if h.startswith(str(tmp_path / "a.pdf")))
    assert "[page 2] the invoice total is 42" in pdf_hit
    line_no = int(pdf_hit.split(":")[1])
    # the same line number `read` shows for that line
    assert f"{line_no:4}| the invoice total is 42" in read(tmp_path / "a.pdf")
    assert f"{tmp_path / 'notes.txt'}:1:invoice draft" in out


def test_grep_a_single_file_and_skips_binaries(tmp_path, app_mod):
    f = tmp_path / "one.txt"
    f.write_text("alpha\nbeta\n")
    assert app_mod.grep_files({"pattern": "beta", "path": str(f)}) == f"{f}:2:beta"
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01beta\x00")
    out = app_mod.grep_files({"pattern": "beta", "path": str(tmp_path)})
    assert "blob.bin" not in out


def test_grep_pdf_alone(tmp_path, app_mod):
    p = tmp_path / "manual.pdf"
    p.write_bytes(_pdf([["Setup"], ["Press RESET for 5 seconds"]]))
    out = app_mod.grep_files({"pattern": "reset", "path": str(p), "ignore_case": True})
    assert out.endswith("[page 2] Press RESET for 5 seconds")


def test_grep_stuck_pattern_still_aborts(tmp_path, app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "_GREP_STALL_S", 0.5)
    (tmp_path / "x.txt").write_text("a" * 40 + "b\n")
    out = app_mod.grep_files({"pattern": "(a+)+$", "path": str(tmp_path)})
    assert out.startswith("error: grep aborted")
