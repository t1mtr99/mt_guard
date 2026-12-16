"""The camera scanner's fallback decoder (frontend/js/lib/qrdecode.js), run with Node.js on codes
produced by the platform's own encoder (and by OpenCV when installed), including rotated,
skewed, blurred, noisy, dim, small, inverted, scratched and JPEG-compressed images.
Node.js is a development tool, not a runtime dependency: without it this module is skipped."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from app import qrgen

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js is not installed (needed only to run the browser decoder in tests)")
DECODER = Path(__file__).resolve().parents[2] / "frontend" / "js" / "lib" / "qrdecode.js"
TEXTS = ["MTG:1:MP:PR-7K2Q9XWZ4M8TB3D5RV1C", "MTG:1:ACC:Q2W3E4R5T6Y7U8I9O0P1A2S3",
         "AMLG-P:Zk3n_q9Xb0aJx2Lw7.Yh5sE1kQpT0rU8vN3mA6cD", "https://example.dz/pay?ref=12345 été"]


def _raw(grid, scale=6, border=4, pad=40, bg=230):
    n = len(grid) + 2 * border
    size = n * scale + 2 * pad
    img = bytearray([bg]) * (size * size)
    for r in range(n * scale):
        for c in range(n * scale):
            gr, gc = r // scale - border, c // scale - border
            dark = 0 <= gr < len(grid) and 0 <= gc < len(grid) and grid[gr][gc]
            img[(r + pad) * size + c + pad] = 0 if dark else 255
    return bytes(img), size, size


def _run(tmp_path, items):
    script = tmp_path / "run.mjs"
    script.write_text(
        "import { readFileSync } from 'fs';\n"
        f"import {{ decodeQR }} from '{DECODER.as_uri()}';\n"
        "const list = JSON.parse(readFileSync(process.argv[2], 'utf8'));\n"
        "console.log(JSON.stringify(list.map((it) => decodeQR(new Uint8Array(readFileSync(it.file)), it.w, it.h))));\n")
    listing = tmp_path / "list.json"
    listing.write_text(json.dumps(items))
    out = subprocess.run([NODE, str(script), str(listing)], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def _item(tmp_path, i, data, w, h, text):
    f = tmp_path / f"{i}.raw"
    f.write_bytes(data)
    return {"file": str(f), "w": w, "h": h, "text": text}


def test_decodes_platform_codes_all_levels_used(tmp_path):
    items = []
    for i, text in enumerate(TEXTS):
        for ec in ("M", "Q"):
            data, w, h = _raw(qrgen.encode(text, ec))
            items.append(_item(tmp_path, f"{i}{ec}", data, w, h, text))
            inverted = bytes(255 - b for b in data)
            items.append(_item(tmp_path, f"{i}{ec}inv", inverted, w, h, text))
    got = _run(tmp_path, items)
    assert got == [it["text"] for it in items]


def test_decodes_distorted_images(tmp_path):
    cv2 = pytest.importorskip("cv2")
    import numpy as np
    rng = np.random.default_rng(5)
    items = []
    for i, text in enumerate(TEXTS[:2]):
        for ec in ("M", "Q"):
            data, w, h = _raw(qrgen.encode(text, ec))
            img = np.frombuffer(data, np.uint8).reshape(h, w)
            H, W = img.shape
            variants = {
                "rot": cv2.warpAffine(img, cv2.getRotationMatrix2D((W / 2, H / 2), 23, 1.0), (W, H), borderValue=230),
                "persp": cv2.warpPerspective(img, cv2.getPerspectiveTransform(
                    np.float32([[0, 0], [W, 0], [W, H], [0, H]]),
                    np.float32([[W * .08, H * .03], [W * .97, 0], [W * .92, H * .96], [W * .02, H]])), (W, H), borderValue=230),
                "noise": np.clip(cv2.GaussianBlur(img, (5, 5), 1.2).astype(int) + rng.normal(0, 12, img.shape), 0, 255).astype(np.uint8),
                "dim": (img * np.tile(np.linspace(.45, 1, W), (H, 1))).astype(np.uint8),
                "jpeg": cv2.imdecode(cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, 30])[1], 0),
            }
            scratched = img.copy()
            cv2.rectangle(scratched, (W // 2, H // 2), (W // 2 + W // 10, H // 2 + H // 10), 255, -1)
            variants["scratch"] = scratched  # corrected by Reed-Solomon
            for name, v in variants.items():
                items.append(_item(tmp_path, f"{i}{ec}{name}", v.tobytes(), v.shape[1], v.shape[0], text))
    for lvl in (0, 3):  # error correction L and H, numeric / alphanumeric modes, from an independent encoder
        p = cv2.QRCodeEncoder.Params()
        p.correction_level = lvl
        for text in ("0123456789012345678901234567890", "HELLO WORLD 123 $%*+-./:"):
            q = cv2.QRCodeEncoder.create(p).encode(text)
            q = cv2.copyMakeBorder(cv2.resize(q, (q.shape[1] * 6, q.shape[0] * 6), interpolation=cv2.INTER_NEAREST),
                                   40, 40, 40, 40, cv2.BORDER_CONSTANT, value=230)
            items.append(_item(tmp_path, f"cv{lvl}{len(text)}", q.tobytes(), q.shape[1], q.shape[0], text))
    got = _run(tmp_path, items)
    assert got == [it["text"] for it in items]


def test_no_false_positive_on_noise(tmp_path):
    import random
    rnd = random.Random(1)
    items = [_item(tmp_path, f"n{i}", bytes(rnd.randrange(256) for _ in range(320 * 240)), 320, 240, None) for i in range(3)]
    items.append(_item(tmp_path, "blank", bytes([200]) * (320 * 240), 320, 240, None))
    assert _run(tmp_path, items) == [None] * 4
