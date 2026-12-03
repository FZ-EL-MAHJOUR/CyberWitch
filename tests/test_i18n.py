"""Translation checks: completeness of the English catalogue and correct use of _()."""
from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from i18n_extract import PACKAGE, extract, placeholders  # noqa: E402

from cyberwitch import i18n  # noqa: E402
from cyberwitch.i18n import _  # noqa: E402
from cyberwitch.locales import en  # noqa: E402


def _python_files():
    return [p for p in PACKAGE.rglob("*.py") if "locales" not in p.parts]


class CatalogueTest(unittest.TestCase):
    def test_every_string_has_an_english_translation(self):
        missing = [k for k in extract() if k not in en.MESSAGES]
        self.assertEqual(missing, [], f"{len(missing)} string(s) missing in locales/en.py")

    def test_placeholders_match(self):
        bad = [k for k, v in en.MESSAGES.items() if placeholders(k) != placeholders(v)]
        self.assertEqual(bad, [])

    def test_no_obsolete_entries(self):
        used = extract()
        obsolete = [k for k in en.MESSAGES if k not in used]
        self.assertEqual(obsolete, [], "remove unused entries from locales/en.py")


class UsageTest(unittest.TestCase):
    def test_no_translation_at_import_time(self):
        """_() must run when the text is displayed, never at import (use N_() there)."""
        offenders = []
        for path in _python_files():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    defaults = node.args.defaults + [d for d in node.args.kw_defaults if d]
                    for d in defaults:
                        for sub in ast.walk(d):
                            if isinstance(sub, ast.Call) and getattr(sub.func, "id", "") == "_":
                                offenders.append(f"{path.name}:{sub.lineno} (default argument)")
            for stmt in tree.body:  # module level statements
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Call) and getattr(sub.func, "id", "") == "_":
                        offenders.append(f"{path.name}:{sub.lineno}")
        self.assertEqual(offenders, [])

    def test_underscore_never_shadowed(self):
        """Assigning to `_` inside a function would hide the translation function."""
        offenders = []
        for path in _python_files():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for func in ast.walk(tree):
                if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for arg in func.args.args + func.args.kwonlyargs + func.args.posonlyargs:
                    if arg.arg == "_":  # e.g. paintEvent(self, _) hides _() in the body
                        offenders.append(f"{path.name}:{func.lineno} (parameter)")
                for node in ast.walk(func):
                    targets = []
                    if isinstance(node, ast.Assign):
                        targets = node.targets
                    elif isinstance(node, (ast.For, ast.comprehension)):
                        targets = [node.target]
                    for t in targets:
                        for name in ast.walk(t):
                            if isinstance(name, ast.Name) and name.id == "_":
                                offenders.append(f"{path.name}:{name.lineno}")
        self.assertEqual(offenders, [])


class SwitchTest(unittest.TestCase):
    def tearDown(self):
        i18n.set_language(i18n.DEFAULT_LANGUAGE)

    def test_default_is_english(self):
        self.assertEqual(i18n.DEFAULT_LANGUAGE, "en")
        i18n.set_language("en")
        self.assertEqual(_("Protection active"), "Protection active")
        self.assertEqual(_("Menaces détectées"), "Threats detected")

    def test_french(self):
        i18n.set_language("fr")
        self.assertEqual(_("Menaces détectées"), "Menaces détectées")
        self.assertEqual(_("{n} fuite(s)", n=3), "3 fuite(s)")

    def test_formatting_english(self):
        i18n.set_language("en")
        self.assertEqual(_("{n} fuite(s)", n=3), "3 breach(es)")

    def test_unknown_language_falls_back_to_english(self):
        i18n.set_language("xx")
        self.assertEqual(i18n.language(), "en")

    def test_engines_follow_language(self):
        from cyberwitch.engines.url_scanner import UrlScanner

        url = "http://185.12.44.3/bank/login.php"
        i18n.set_language("en")
        en_titles = [f.title for f in UrlScanner().scan(url, online=False).findings]
        i18n.set_language("fr")
        fr_titles = [f.title for f in UrlScanner().scan(url, online=False).findings]
        self.assertIn("IP address instead of a domain name", en_titles)
        self.assertIn("Adresse IP au lieu d'un nom de domaine", fr_titles)


if __name__ == "__main__":
    unittest.main()
