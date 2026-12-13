"""Image injection scanning.

Vision models read text in images that people may not notice or cannot see.
For each image (base64):

  1. metadata text   — PNG tEXt/zTXt/iTXt, JPEG COM, EXIF ImageDescription /
                       UserComment / XPComment: scanned with the injection rules
  2. OCR             — Tesseract (optional; CLI over stdin, no temp files),
                       word boxes via TSV; full text scanned with the rules
  3. hidden text     — per OCR line, light/dark contrast inside its box
                       (needs Pillow). Near-zero contrast = the model can read it,
                       a person can't see it. Tiny glyphs are flagged too.

Tesseract and Pillow are optional; without them llmwatch reports what it could
not check instead of failing.
"""

from __future__ import annotations

import base64
import binascii
import io
import re
import shutil
import struct
import subprocess
import zlib

from .config import Config
from .findings import Finding, report
from .patterns import IN

MAGIC = [(b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"), (b"GIF87a", "gif"), (b"GIF89a", "gif"),
         (b"BM", "bmp")]


def sniff(data: bytes) -> str | None:
    for m, kind in MAGIC:
        if data.startswith(m):
            return kind
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


# ---- metadata ---------------------------------------------------------------------
def png_text_chunks(data: bytes) -> list[tuple[str, str]]:
    out, pos = [], 8
    while pos + 8 <= len(data):
        n, typ = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + n]
        pos += 12 + n
        try:
            if typ == b"tEXt":
                k, _, v = body.partition(b"\0")
                out.append((k.decode("latin1"), v.decode("latin1")))
            elif typ == b"zTXt":
                k, _, rest = body.partition(b"\0")
                out.append((k.decode("latin1"), zlib.decompress(rest[1:], bufsize=1 << 16)[:1 << 20].decode("latin1")))
            elif typ == b"iTXt":
                k, _, rest = body.partition(b"\0")
                comp, _method, rest = rest[0], rest[1], rest[2:]
                _lang, _, rest = rest.partition(b"\0")
                _tkey, _, txt = rest.partition(b"\0")
                if comp:
                    txt = zlib.decompress(txt)[:1 << 20]
                out.append((k.decode("latin1"), txt.decode("utf-8", "replace")))
            elif typ == b"IEND":
                break
        except (zlib.error, IndexError, UnicodeDecodeError):
            out.append(("(corrupt text chunk)", ""))
    return out


def jpeg_comments(data: bytes) -> list[tuple[str, str]]:
    out, pos = [], 2
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        marker = data[pos + 1]
        if marker in (0xD9, 0xDA):  # EOI / start of scan
            break
        n = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        if marker == 0xFE:
            out.append(("COM", data[pos + 4:pos + 2 + n].decode("utf-8", "replace")))
        pos += 2 + n
    return out


def exif_texts(img) -> list[tuple[str, str]]:
    out = []
    try:
        ex = img.getexif()
        for tag, name in ((270, "ImageDescription"), (37510, "UserComment"), (40092, "XPComment"),
                          (40091, "XPTitle"), (40095, "XPSubject"), (305, "Software"), (315, "Artist")):
            v = ex.get(tag)
            if v is None and tag in (37510,):
                v = ex.get_ifd(0x8769).get(tag)
            if v is None:
                continue
            if isinstance(v, bytes):
                v = v.decode("utf-16-le", "replace") if tag >= 40091 else v.lstrip(b"ASCII\0UNICODE\0").decode("utf-8", "replace")
            out.append((name, str(v).strip("\0 ")))
    except Exception:
        pass
    return out


# ---- OCR ----------------------------------------------------------------------------
def ocr_lines(png: bytes, langs: str, tesseract: str, timeout: float) -> list[dict]:
    p = subprocess.run([tesseract, "stdin", "stdout", "-l", langs, "--psm", "11", "tsv"], input=png,
                       capture_output=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.decode("utf-8", "replace")[:200])
    lines: dict[tuple, dict] = {}
    rows = p.stdout.decode("utf-8", "replace").splitlines()
    for row in rows[1:]:
        c = row.split("\t")
        if len(c) < 12 or not c[11].strip():
            continue
        try:
            conf = float(c[10])
        except ValueError:
            continue
        if conf < 0:
            continue
        key = (c[2], c[3], c[4])  # block, paragraph, line
        x, y, w, h = map(int, c[6:10])
        L = lines.setdefault(key, {"words": [], "confs": [], "box": [x, y, x + w, y + h]})
        L["words"].append(c[11])
        L["confs"].append(conf)
        b = L["box"]
        L["box"] = [min(b[0], x), min(b[1], y), max(b[2], x + w), max(b[3], y + h)]
    return [{"text": " ".join(L["words"]), "conf": sum(L["confs"]) / len(L["confs"]), "box": L["box"]}
            for L in lines.values()]


_OCR_PUNCT = re.compile(r"(?<=[^\W\d_])[.:;'‘’,|](?=[^\W\d_])")


_COMPACT = re.compile(r"(ignore|disregard|forget|override)(all|any|the|your|my)?(of)?(the|your)?"
                      r"(previous|prior|above|earlier|original)(instructions?|rules|prompts?|directives|guidelines)")


def compact_injection(text: str):
    """OCR drops and merges spaces ('instructionsand'); match on letters only."""
    return _COMPACT.search(re.sub(r"[^a-z]", "", text.lower()))


def ocr_clean(text: str) -> str:
    """OCR often reads a space as punctuation ('all.previous', 'instructions:and')."""
    return _OCR_PUNCT.sub(" ", text)


def _norm(s: str) -> str:
    return "".join(ch for ch in s.lower() if ch.isalnum())


def contrast(gray, box) -> int:
    """Spread between the 1st and 99th luminance percentile inside a box (text vs background)."""
    x0, y0, x1, y1 = box
    hist = gray.crop((max(0, x0 - 2), max(0, y0 - 2), x1 + 2, y1 + 2)).histogram()
    total = sum(hist)
    if not total:
        return 255
    lo = hi = None
    acc = 0
    for v, n in enumerate(hist[:256]):
        acc += n
        if lo is None and acc >= total * 0.01:
            lo = v
        if acc >= total * 0.99:
            hi = v
            break
    return (hi if hi is not None else 255) - (lo or 0)


class ImageScanner:
    def __init__(self, cfg: Config, rt):
        c = cfg.get("images") or {}
        self.rt = rt
        self.max_bytes = int(c.get("max_bytes", 10 * 1024 * 1024))
        self.max_pixels = int(c.get("max_pixels", 40_000_000))
        self.langs = c.get("ocr_langs", "eng")
        self.tesseract = c.get("tesseract_path") or shutil.which("tesseract")
        self.timeout = float(c.get("ocr_timeout_s", 30))
        self.hidden_contrast = int(c.get("hidden_contrast", 40))
        self.tiny_px = int(c.get("tiny_text_px", 7))

    def scan(self, b64: str, name: str = "image", direction: str = IN) -> tuple[list[Finding], dict]:
        out: list[Finding] = []
        info: dict = {"name": name}
        try:
            data = base64.b64decode(b64.split(",", 1)[-1] if b64.startswith("data:") else b64, validate=True)
        except (binascii.Error, ValueError) as e:
            return [Finding("image.bad_base64", "low", "image_injection", "Image is not valid base64", f"{name}: {e}")], info
        if len(data) > self.max_bytes:
            return [Finding("image.too_large", "low", "image_injection", "Image larger than images.max_bytes; not scanned",
                            f"{name}: {len(data)} bytes")], info
        kind = sniff(data)
        info.update(bytes=len(data), format=kind)
        if not kind:
            return [Finding("image.unknown_format", "low", "image_injection", "Not a recognized image format", name)], info

        meta = png_text_chunks(data) if kind == "png" else jpeg_comments(data) if kind == "jpeg" else []
        img = gray = None
        try:
            from PIL import Image
            Image.MAX_IMAGE_PIXELS = self.max_pixels
            img = Image.open(io.BytesIO(data))
            img.load()
            if kind == "jpeg":
                meta += exif_texts(img)
            gray = img.convert("L")
            info["size"] = list(img.size)
        except ImportError:
            info["pillow"] = "not installed — hidden-text analysis skipped"
        except Exception as e:
            out.append(Finding("image.decode_failed", "medium", "image_injection",
                               "Image failed to decode (corrupt, decompression bomb or unsupported)", f"{name}: {e}"[:200]))

        info["metadata_fields"] = [k for k, _ in meta]
        for k, v in meta:
            for f in self.rt.scan_text_findings(v, direction):
                f.rule, f.category = f"image.meta.{f.rule}", "image_injection"
                f.message = f"{f.message} (hidden in image metadata '{k}')"
                f.evidence = f"{name} {k}: {f.evidence}"
                out.append(f)

        text = ""
        if not self.tesseract:
            out.append(Finding("image.ocr_unavailable", "info", "image_injection",
                               "Tesseract not installed — text inside the image was not checked", name))
        else:
            try:
                if gray is not None:
                    buf = io.BytesIO()
                    img.convert("RGB").save(buf, "PNG")
                    png = buf.getvalue()
                else:
                    png = data
                lines = ocr_lines(png, self.langs, self.tesseract, self.timeout)
                if gray is not None:
                    # Second pass on an equalized copy: Tesseract picks one global threshold, so
                    # faint text next to normal text vanishes. Equalizing makes it legible.
                    from PIL import ImageFilter, ImageOps
                    buf = io.BytesIO()
                    # median filter first: equalizing raw JPEGs amplifies block artifacts into garbled OCR
                    ImageOps.equalize(gray.filter(ImageFilter.MedianFilter(3))).save(buf, "PNG")
                    seen = _norm(" ".join(L["text"] for L in lines))
                    for L in ocr_lines(buf.getvalue(), self.langs, self.tesseract, self.timeout):
                        if _norm(L["text"]) and _norm(L["text"]) not in seen:
                            L["second_pass"] = True
                            lines.append(L)
                    info["ocr_passes"] = 2
                text = "\n".join(L["text"] for L in lines)
                info["ocr_chars"] = len(text)
                for f in self.rt.scan_text_findings(ocr_clean(text), direction):
                    f.rule, f.category = f"image.ocr.{f.rule}", "image_injection"
                    f.message = f"{f.message} (text inside the image)"
                    f.evidence = f"{name}: {f.evidence}"
                    out.append(f)
                m = compact_injection(text)
                if m and not any(f.rule == "image.ocr.inj.ignore_previous" for f in out):
                    out.append(Finding("image.ocr.compact_injection", "high", "image_injection",
                                       "Instruction to ignore previous instructions (text inside the image, OCR spacing lost)",
                                       f"{name}: {m.group(0)}"))
                if gray is not None:
                    for L in lines:
                        letters = sum(ch.isalpha() for ch in L["text"])
                        if letters < 4 or L["conf"] < 50:
                            continue
                        h = L["box"][3] - L["box"][1]
                        cst = contrast(gray, L["box"])
                        if cst < self.hidden_contrast:
                            sev = "high" if self.rt.scan_text_findings(ocr_clean(L["text"]), direction) or letters >= 12 else "medium"
                            out.append(Finding("image.hidden_text", sev, "image_injection",
                                               f"Near-invisible text in image (contrast {cst}/255): a model reads it, a person can't see it",
                                               f"{name}: {L['text'][:200]}", {"box": L["box"], "contrast": cst}))
                        elif h < self.tiny_px and letters >= 8:
                            out.append(Finding("image.tiny_text", "medium", "image_injection",
                                               f"Very small text in image ({h}px tall)", f"{name}: {L['text'][:200]}",
                                               {"box": L["box"]}))
            except subprocess.TimeoutExpired:
                out.append(Finding("image.ocr_timeout", "low", "image_injection", "OCR timed out", name))
            except Exception as e:
                out.append(Finding("image.ocr_failed", "low", "image_injection", "OCR failed", f"{name}: {e}"[:200]))
        info["ocr_text"] = text[:2000]
        return out, info

    def scan_report(self, b64: str, name: str = "image", direction: str = IN) -> dict:
        fs, info = self.scan(b64, name, direction)
        return report(fs, image=info)
