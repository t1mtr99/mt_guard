"""QR Code encoder (ISO/IEC 18004), byte mode, versions 1-10, error correction M or Q.

No third-party dependency: `png()` and `label_pdf()` are written with the standard library
(zlib/struct), so nothing has to be added to requirements.txt.
Correctness is verified in tests with an independent decoder (OpenCV) when available.
"""
from __future__ import annotations

import io
import struct
import zlib

# --- Reed-Solomon over GF(256), primitive polynomial 0x11D ---------------------------------
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gmul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _generator(n: int) -> list[int]:
    g = [1]
    for i in range(n):
        g = [a ^ b for a, b in zip(g + [0], [0] + [_gmul(c, _EXP[i]) for c in g])]
    return g


def _rs_remainder(data: list[int], n: int) -> list[int]:
    gen = _generator(n)
    rem = list(data) + [0] * n
    for i in range(len(data)):
        coef = rem[i]
        if coef:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gmul(gen[j], coef)
    return rem[len(data):]


# --- capacity tables (versions 1-10): (ec codewords per block, [(blocks, data codewords per block), ...])
_EC = {
    "M": {1: (10, [(1, 16)]), 2: (16, [(1, 28)]), 3: (26, [(1, 44)]), 4: (18, [(2, 32)]), 5: (24, [(2, 43)]),
          6: (16, [(4, 27)]), 7: (18, [(4, 31)]), 8: (22, [(2, 38), (2, 39)]), 9: (22, [(3, 36), (2, 37)]),
          10: (26, [(4, 43), (1, 44)])},
    "Q": {1: (13, [(1, 13)]), 2: (22, [(1, 22)]), 3: (18, [(2, 17)]), 4: (26, [(2, 24)]), 5: (18, [(2, 15), (2, 16)]),
          6: (24, [(4, 19)]), 7: (18, [(2, 14), (4, 15)]), 8: (22, [(4, 18), (2, 19)]), 9: (20, [(4, 16), (4, 17)]),
          10: (24, [(6, 19), (2, 20)])},
}
_EC_BITS = {"L": 1, "M": 0, "Q": 3, "H": 2}
_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42],
          9: [6, 26, 46], 10: [6, 28, 50]}


def _bch(value: int, poly: int, poly_bits: int) -> int:
    v = value << (poly_bits - 1)
    while v.bit_length() >= poly_bits:
        v ^= poly << (v.bit_length() - poly_bits)
    return v


def _format_bits(ec: str, mask: int) -> int:
    data = (_EC_BITS[ec] << 3) | mask
    return ((data << 10) | _bch(data, 0x537, 11)) ^ 0x5412


def _version_bits(version: int) -> int:
    return (version << 12) | _bch(version, 0x1F25, 13)


class QRError(ValueError):
    pass


def encode(text: str, ec: str = "M") -> list[list[bool]]:
    """Return the module matrix (True = dark) for `text` (UTF-8, byte mode)."""
    data = text.encode("utf-8")
    for version in range(1, 11):
        ec_len, groups = _EC[ec][version]
        capacity = sum(b * n for b, n in groups)
        count_bits = 8 if version < 10 else 16
        if 4 + count_bits + 8 * len(data) <= capacity * 8:
            break
    else:
        raise QRError("Payload too long for a version 1-10 QR code.")

    bits: list[int] = []

    def put(value: int, length: int) -> None:
        bits.extend((value >> (length - 1 - i)) & 1 for i in range(length))

    put(0b0100, 4)
    put(len(data), count_bits)
    for b in data:
        put(b, 8)
    put(0, min(4, capacity * 8 - len(bits)))
    while len(bits) % 8:
        bits.append(0)
    codewords = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = (0xEC, 0x11)
    while len(codewords) < capacity:
        codewords.append(pad[(len(codewords) - len(bits) // 8) % 2])

    blocks, pos = [], 0
    for count, size in groups:
        for _ in range(count):
            blocks.append(codewords[pos:pos + size])
            pos += size
    ecc = [_rs_remainder(b, ec_len) for b in blocks]
    final = []
    for i in range(max(len(b) for b in blocks)):
        final += [b[i] for b in blocks if i < len(b)]
    for i in range(ec_len):
        final += [e[i] for e in ecc]

    size = 17 + 4 * version
    m = [[None] * size for _ in range(size)]
    reserved = [[False] * size for _ in range(size)]

    def setf(r: int, c: int, v: bool) -> None:
        m[r][c] = v
        reserved[r][c] = True

    for r0, c0 in ((0, 0), (0, size - 7), (size - 7, 0)):
        for r in range(-1, 8):
            for c in range(-1, 8):
                rr, cc = r0 + r, c0 + c
                if 0 <= rr < size and 0 <= cc < size:
                    dark = (0 <= r <= 6 and c in (0, 6)) or (0 <= c <= 6 and r in (0, 6)) or (2 <= r <= 4 and 2 <= c <= 4)
                    setf(rr, cc, dark)
    for i in range(8, size - 8):
        setf(6, i, i % 2 == 0)
        setf(i, 6, i % 2 == 0)
    centers = _ALIGN[version]
    last = len(centers) - 1
    for i, r in enumerate(centers):
        for j, c in enumerate(centers):
            if (i, j) in ((0, 0), (0, last), (last, 0)):  # the three finder corners
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    setf(r + dr, c + dc, max(abs(dr), abs(dc)) != 1)
    setf(size - 8, 8, True)  # dark module
    for i in range(9):  # format areas (filled later)
        if not reserved[8][i]:
            reserved[8][i] = True
        if not reserved[i][8]:
            reserved[i][8] = True
    for i in range(8):
        reserved[8][size - 1 - i] = True
        reserved[size - 1 - i][8] = True
    if version >= 7:
        vb = _version_bits(version)
        for i in range(18):
            bit = bool((vb >> i) & 1)
            a, b = i // 3, i % 3 + size - 11
            setf(a, b, bit)
            setf(b, a, bit)

    data_bits = [(cw >> (7 - i)) & 1 for cw in final for i in range(8)]
    idx = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for c in (col, col - 1):
                if not reserved[r][c]:
                    m[r][c] = bool(data_bits[idx]) if idx < len(data_bits) else False
                    idx += 1
        upward = not upward
        col -= 2

    masks = [lambda r, c: (r + c) % 2 == 0, lambda r, c: r % 2 == 0, lambda r, c: c % 3 == 0,
             lambda r, c: (r + c) % 3 == 0, lambda r, c: (r // 2 + c // 3) % 2 == 0,
             lambda r, c: (r * c) % 2 + (r * c) % 3 == 0, lambda r, c: ((r * c) % 2 + (r * c) % 3) % 2 == 0,
             lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2 == 0]

    def apply(mask: int) -> list[list[bool]]:
        out = [[bool(v) for v in row] for row in m]
        f = masks[mask]
        for r in range(size):
            for c in range(size):
                if not reserved[r][c] and f(r, c):
                    out[r][c] = not out[r][c]
        fb = _format_bits(ec, mask)
        for i in range(15):
            bit = bool((fb >> i) & 1)
            # around the top-left finder
            if i < 6:
                out[i][8] = bit
            elif i < 8:
                out[i + 1][8] = bit
            else:
                out[8][14 - i if i > 8 else 7] = bit
            # split copy: bottom-left column and top-right row
            if i < 8:
                out[8][size - 1 - i] = bit
            else:
                out[size - 15 + i][8] = bit
        out[size - 8][8] = True
        return out

    def penalty(g: list[list[bool]]) -> int:
        p = 0
        n = len(g)
        for line in g + [list(x) for x in zip(*g)]:
            run, prev = 0, None
            for v in line:
                if v == prev:
                    run += 1
                else:
                    if run >= 5:
                        p += run - 2
                    run, prev = 1, v
            if run >= 5:
                p += run - 2
            s = "".join("1" if v else "0" for v in line)
            p += 40 * (s.count("10111010000") + s.count("00001011101"))
        for r in range(n - 1):
            for c in range(n - 1):
                if g[r][c] == g[r + 1][c] == g[r][c + 1] == g[r + 1][c + 1]:
                    p += 3
        dark = sum(v for row in g for v in row)
        p += abs(dark * 20 - n * n * 10) // (n * n) * 10
        return p

    return min((apply(k) for k in range(8)), key=penalty)


def _rows(text: str, scale: int, border: int, ec: str) -> tuple[int, list[bytes]]:
    """Grayscale pixel rows (0 = black, 255 = white) of the scaled code with its quiet zone."""
    grid = encode(text, ec)
    n = len(grid) + 2 * border
    rows = []
    for r in range(n):
        line = bytearray()
        for c in range(n):
            gr, gc = r - border, c - border
            dark = 0 <= gr < len(grid) and 0 <= gc < len(grid) and grid[gr][gc]
            line += (b"\x00" if dark else b"\xff") * scale
        rows += [bytes(line)] * scale
    return n * scale, rows


def png(text: str, *, scale: int = 8, border: int = 4, ec: str = "M") -> bytes:
    """PNG (8-bit grayscale), written with the standard library only."""
    size, rows = _rows(text, scale, border, ec)

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + row for row in rows)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def _pdf_text(s: str) -> str:
    safe = s.encode("latin-1", "replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def label_pdf(text: str, lines: list[str]) -> bytes:
    """Printable A6 label (105 x 148 mm): the QR code and reference lines, standard library only.
    Text uses a built-in Latin font; the browser print view handles names in any script."""
    size, rows = _rows(text, 4, 4, "M")
    img = zlib.compress(b"".join(rows), 9)
    w, h = 297.64, 419.53  # A6 in points
    side = 220.0
    x, y = (w - side) / 2, h - 40 - side
    content = [f"q {side:.2f} 0 0 {side:.2f} {x:.2f} {y:.2f} cm /Im0 Do Q", "BT /F1 12 Tf"]
    ty = y - 28
    for line in lines:
        t = _pdf_text(line)
        tx = max(12.0, (w - len(t) * 6.2) / 2)
        content.append(f"1 0 0 1 {tx:.2f} {ty:.2f} Tm ({t}) Tj")
        ty -= 18
    content.append("ET")
    stream = "\n".join(content).encode("latin-1")
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {w} {h}] /Resources << /XObject << /Im0 4 0 R >> "
        f"/Font << /F1 5 0 R >> >> /Contents 6 0 R >>".encode(),
        f"<< /Type /XObject /Subtype /Image /Width {size} /Height {size} /ColorSpace /DeviceGray /BitsPerComponent 8 "
        f"/Filter /FlateDecode /Length {len(img)} >>\nstream\n".encode() + img + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"\nendstream",
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, o in enumerate(objs, start=1):
        offsets.append(out.tell())
        out.write(f"{i} 0 obj\n".encode() + o + b"\nendobj\n")
    xref = out.tell()
    out.write(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode())
    for off in offsets:
        out.write(f"{off:010d} 00000 n \n".encode())
    out.write(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return out.getvalue()
