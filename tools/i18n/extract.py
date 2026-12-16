import re, json, sys, pathlib
root = pathlib.Path('/home/claude/aml-guardian')
strings = {}
js_lit = re.compile(r"""(?<![\w$])(['"`])((?:\\.|(?!\1).)*?)\1""", re.S)
def ok(s):
    if not re.search(r"[A-Za-z]", s): return False
    if '${' in s: return False
    if re.fullmatch(r"[a-z0-9_:\-./#]+", s): return False          # identifiers, keys, classes, routes
    if re.fullmatch(r"[a-z]+(\.[a-z\-]+)+", s): return False
    if s.startswith(('/api', 'http', '#/', 'M', '--', 'data:', 'image/', 'application/')) and ' ' not in s: return False
    if re.fullmatch(r"[A-Z_]+", s) and s not in ('APPROVED','REVIEW','BLOCKED','REJECTED'): return False
    if re.search(r"^[.#\w-]+(\s*[>.#][\w-]+)+$", s): return False   # css selectors
    if len(s) > 400: return False
    return True
for f in sorted((root/'frontend/js').rglob('*.js')):
    src = f.read_text()
    src = re.sub(r"^\s*//.*$", "", src, flags=re.M)
    for m in js_lit.finditer(src):
        s = m.group(2)
        if m.group(1) == '`' and '${' in s:
            continue
        s = s.replace("\\'", "'").replace('\\"', '"').replace('\\n','\n')
        if ok(s): strings.setdefault(s, set()).add(f.name)
# html
for f in (root/'frontend').glob('*.html'):
    for m in re.finditer(r">([^<>]*[A-Za-z][^<>]*)<", f.read_text()):
        s = m.group(1).strip()
        if s: strings.setdefault(s, set()).add(f.name)
# server messages
py_lit = re.compile(r"""(?:ApiError\(\d+,\s*"[a-z_]+",\s*|bad_request\(|conflict\(|not_found\(|"message":\s*|"title":\s*|"text":\s*|"note":\s*)(f?)"((?:\\.|[^"\\])*)\"""")
for f in sorted((root/'backend/app').rglob('*.py')):
    src = f.read_text()
    for m in py_lit.finditer(src):
        if m.group(1): continue
        s = m.group(2)
        if ok(s): strings.setdefault(s, set()).add('py:'+f.name)
    for m in re.finditer(r'\{"([a-z_]+)":\s*"([^"{}]+)"\}', src):  # field messages
        if ok(m.group(2)): strings.setdefault(m.group(2), set()).add('py:'+f.name)
out = sorted(strings)
json.dump(out, open('/home/claude/i18n/strings.json','w'), ensure_ascii=False, indent=0)
print(len(out), sum(len(s) for s in out))
