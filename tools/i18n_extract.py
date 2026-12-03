"""Extract every translatable string (_() and N_() calls) from the cyberwitch package.

    python tools/i18n_extract.py            -> list strings missing from locales/en.py
    python tools/i18n_extract.py --all      -> list every string

Also used by tests/test_i18n.py.
"""
from __future__ import annotations

import ast
import string
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "cyberwitch"


def extract(package: Path = PACKAGE) -> dict[str, list[str]]:
    """Return {source string: [locations]} for all _("...") / N_("...") calls."""
    found: dict[str, list[str]] = {}
    for path in sorted(package.rglob("*.py")):
        if "locales" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id in ("_", "N_") and node.args \
                    and isinstance(node.args[0], ast.Constant) \
                    and isinstance(node.args[0].value, str):
                loc = f"{path.relative_to(ROOT)}:{node.lineno}"
                found.setdefault(node.args[0].value, []).append(loc)
    return found


def placeholders(text: str) -> set[str]:
    return {name for _lit, name, _spec, _conv in string.Formatter().parse(text) if name}


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from cyberwitch.locales import en

    keys = extract()
    show_all = "--all" in sys.argv
    missing = 0
    for key, locs in keys.items():
        if show_all or key not in en.MESSAGES:
            missing += key not in en.MESSAGES
            print(repr(key), "  #", locs[0])
    print(f"\n{len(keys)} strings, {missing} missing in en.py", file=sys.stderr)


if __name__ == "__main__":
    main()
