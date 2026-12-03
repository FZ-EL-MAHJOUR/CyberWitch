"""Developer tool: wrap user-facing string literals of UI modules with _() / N_().

    python tools/mark_strings.py FILE [FILE...]            (dry run: print changes)
    python tools/mark_strings.py --write FILE [FILE...]    (apply)

Heuristic: a plain string literal (or implicit concatenation of literals) is
considered user-facing when it contains a space or a non-ASCII letter, or is a
capitalised word that is not a known widget object name. Stylesheets, paths,
format specs and already-wrapped strings are skipped. Literals in top-level
statements get N_() (translated later at use time), others get _().
f-strings are reported for manual conversion.
"""
from __future__ import annotations

import io
import re
import sys
import tokenize
from pathlib import Path

OBJECT_NAMES = {
    "Primary", "Ghost", "Orange", "Danger", "Safe", "Nav", "Segment", "LinkButton", "H1", "H2",
    "H3", "Muted", "Dim", "Subtitle", "Kicker", "Link", "Card", "CardFlat", "Divider", "Alert",
    "Glass", "Status", "Sidebar", "SideStatus", "Preview", "PageBody", "PageViewport",
    "CyberWitch", "Warning", "Protected", "Info", "SHA-256", "VirusTotal", "OK",
}
SKIP_MARKERS = ("{", "rgba", "px", "QFrame", "QLabel", "QPushButton", "QList", "background",
                "\\", "/", "*.", "%", "http", "chrome://", "::", "color:")


def literal_value(tok: str) -> str | None:
    m = re.match(r"^([rRbBuU]*)(['\"]{1,3})", tok)
    prefix = m.group(1).lower() if m else ""
    if "b" in prefix or "f" in prefix:
        return None
    try:
        return eval(tok)  # noqa: S307 - literal from our own source
    except Exception:
        return None


def is_ui_text(value: str) -> bool:
    if not value or len(value) < 2 or not re.search(r"[A-Za-zÀ-ÿ]{2,}", value):
        return False
    if value in ("Notifier", "COLOR"):
        return False
    if any(mark in value for mark in SKIP_MARKERS):
        return False
    if value in OBJECT_NAMES:
        return False
    if re.match(r"^(DELETE|SELECT|UPDATE|INSERT) ", value) or \
            value.lstrip().startswith(("font-", "border", "padding")):
        return False
    if re.fullmatch(r"[a-z0-9_\-.]+", value):  # identifiers, keys, file names
        return False
    if " " in value or any(ord(c) > 127 for c in value):
        return True
    return bool(re.fullmatch(r"[A-Z][a-zA-Zéèêàùç'\-]+[.!?…]?", value))


def process(path: Path, write: bool) -> None:
    src = path.read_text(encoding="utf-8")
    tokens = list(tokenize.generate_tokens(io.StringIO(src).readline))
    lines = src.splitlines(keepends=True)
    offsets = [0]
    for ln in lines:
        offsets.append(offsets[-1] + len(ln))

    def pos(row, col):
        return offsets[row - 1] + col

    edits = []  # (start, end, replacement)
    i = 0
    stmt_top_level = True
    depth = 0
    prev_sig = None
    while i < len(tokens):
        tok = tokens[i]
        if tok.type == tokenize.NEWLINE:
            stmt_top_level = None
        if tok.type == tokenize.OP and tok.string in "([{":
            depth += 1
        if tok.type == tokenize.OP and tok.string in ")]}":
            depth -= 1
        if stmt_top_level is None and tok.type not in (tokenize.NL, tokenize.NEWLINE,
                                                       tokenize.COMMENT, tokenize.INDENT,
                                                       tokenize.DEDENT):
            stmt_top_level = tok.start[1] == 0
        if tok.type == tokenize.FSTRING_START if hasattr(tokenize, "FSTRING_START") else False:
            if not write:
                print(f"  F-STRING {path.name}:{tok.start[0]}: {lines[tok.start[0]-1].strip()[:110]}")
        if tok.type == tokenize.STRING:
            group = [tok]
            j = i + 1
            while j < len(tokens) and tokens[j].type in (tokenize.STRING, tokenize.NL):
                if tokens[j].type == tokenize.STRING:
                    group.append(tokens[j])
                j += 1
            values = [literal_value(t.string) for t in group]
            already = prev_sig is not None and prev_sig.type == tokenize.OP and prev_sig.string == "(" \
                and i >= 2 and tokens[i - 2].string in ("_", "N_")
            is_doc = prev_sig is None or (prev_sig.type in (tokenize.NEWLINE, tokenize.INDENT,
                                                             tokenize.DEDENT))
            nxt = tokens[j] if j < len(tokens) else None
            fstring_glue = (
                (prev_sig is not None and prev_sig.type == getattr(tokenize, "FSTRING_END", -1))
                or (nxt is not None and nxt.type == getattr(tokenize, "FSTRING_START", -1)))
            if None not in values and not already and not is_doc and not fstring_glue and \
                    is_ui_text("".join(values)):
                fn = "N_" if stmt_top_level else "_"
                start = pos(*group[0].start)
                end = pos(*group[-1].end)
                edits.append((start, end, f"{fn}(" + src[start:end] + ")", group[0].start[0]))
            prev_sig = group[-1]
            i = j
            continue
        if tok.type not in (tokenize.NL, tokenize.COMMENT):
            prev_sig = tok
        i += 1

    if not write:
        for s, e, rep, row in edits:
            print(f"  {path.name}:{row}: {rep[:120]!s}")
        print(f"{path}: {len(edits)} literal(s)")
        return
    out = src
    for s, e, rep, _row in sorted(edits, reverse=True):
        out = out[:s] + rep + out[e:]
    if "from ..i18n import" not in out and "from ...i18n import" not in out and edits:
        rel = "..." if "pages" in path.parts else ".."
        out = re.sub(r"(\nfrom __future__ import annotations\n)",
                     rf"\1\nfrom {rel}i18n import N_, _\n", out, count=1)
    path.write_text(out, encoding="utf-8")
    print(f"{path}: wrapped {len(edits)} literal(s)")


if __name__ == "__main__":
    args = sys.argv[1:]
    write = "--write" in args
    for a in [x for x in args if x != "--write"]:
        process(Path(a), write)
