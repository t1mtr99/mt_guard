"""Generate [dir=rtl] mirror rules for every CSS rule using physical left/right properties.
Output is written between markers at the end of the stylesheet (idempotent)."""
import re, sys
START, END = "/* >>> generated RTL mirror (tools/rtl.py) */", "/* <<< generated RTL mirror */"
SWAP = {"left": "right", "right": "left"}
RESET = {"margin": "0", "padding": "0", "border": "0", "left": "auto", "right": "auto"}

def mirror_decl(prop, val):
    out = []
    m = re.fullmatch(r"(margin|padding|border)-(left|right)(-\w+)?", prop)
    if m:
        base, side, rest = m.group(1), m.group(2), m.group(3) or ""
        out.append((f"{base}-{SWAP[side]}{rest}", val))
        if not rest or rest == "":
            out.append((f"{base}-{side}", RESET[base] if base != "border" else "0"))
        else:
            out.append((f"{base}-{side}{rest}", "initial"))
        return out
    if prop in ("left", "right"):
        return [(SWAP[prop], val), (prop, "auto")]
    if prop == "text-align" and val.strip() in ("left", "right"):
        return [(prop, SWAP[val.strip()])]
    if prop == "float" and val.strip() in ("left", "right"):
        return [(prop, SWAP[val.strip()])]
    if prop == "inset":
        parts = val.split()
        if len(parts) == 4:
            return [(prop, f"{parts[0]} {parts[3]} {parts[2]} {parts[1]}")]
    if prop in ("margin", "padding") and len(val.split()) == 4 and "!" not in val:
        p = val.split()
        if p[1] != p[3]:
            return [(prop, f"{p[0]} {p[3]} {p[2]} {p[1]}")]
    if prop == "border-radius" and len(val.split()) == 4:
        p = val.split()
        return [(prop, f"{p[1]} {p[0]} {p[3]} {p[2]}")]
    if prop in ("transform-origin",) and ("left" in val or "right" in val):
        return [(prop, re.sub(r"\b(left|right)\b", lambda m: SWAP[m.group(1)], val))]
    return []

def strip_comments(css):
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)

def rules(css, prefix=""):
    """Yield (selectors, body) for flat rules, descending into @media blocks."""
    i = 0
    out = []
    while i < len(css):
        j = css.find("{", i)
        if j < 0:
            break
        head = css[i:j].strip()
        depth, k = 1, j + 1
        while depth and k < len(css):
            if css[k] == "{": depth += 1
            elif css[k] == "}": depth -= 1
            k += 1
        body = css[j + 1:k - 1]
        if head.startswith("@media") or head.startswith("@supports"):
            out.append((head, rules(body)))
        elif not head.startswith("@"):
            out.append((head, body))
        i = k
    return out

def build(items):
    chunks = []
    for head, body in items:
        if isinstance(body, list):
            inner = build(body)
            if inner:
                chunks.append(f"{head} {{\n{inner}\n}}")
            continue
        if "[dir=" in head:
            continue
        decls = []
        for d in body.split(";"):
            if ":" not in d: continue
            prop, val = d.split(":", 1)
            decls += mirror_decl(prop.strip(), val.strip())
        if decls:
            sels = ", ".join(f'[dir="rtl"] {s.strip()}' if not s.strip().startswith(("html", ":root")) else s.strip().replace("html", 'html[dir="rtl"]', 1)
                             for s in head.split(","))
            chunks.append(f"{sels} {{ " + "; ".join(f"{p}: {v}" for p, v in decls) + "; }")
    return "\n".join(chunks)

for path in sys.argv[1:]:
    css = open(path).read()
    tail = ""
    if START in css:  # replace only the generated block; keep anything written after it
        tail = css[css.index(END) + len(END):] if END in css else ""
        css = css[:css.index(START)].rstrip() + "\n"
    gen = build(rules(strip_comments(css)))
    open(path, "w").write(css + f"\n{START}\n{gen}\n{END}\n" + tail.lstrip("\n"))
    print(path, gen.count("{"), "mirrored rules")
