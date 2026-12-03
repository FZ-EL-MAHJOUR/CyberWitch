# Conventions

## Python

- Every user-visible string goes through `_()` from `cyberwitch.i18n`
  (mark with `N_()` for module-level constants). English is the default language in
  the code; French translations live in `cyberwitch/locales/`.
- Every detection engine returns a `ScanResult` (see `engines/common.py`): findings
  with severity + title + detail, sources with status, then `finalize()`. Never
  invent a verdict outside the shared scoring model.
- Domain knowledge (brands, TLDs, hosting platforms, suffixes) belongs in
  `engines/domains.py`, not in engine code.
- Long work runs in worker threads (`core.run_async`), never on the UI thread.
- No network call without a timeout (`config.NET_TIMEOUT`), no API key in code —
  keys go through `secret_store` (DPAPI).

## UI (PySide6)

- Colors, fonts and the global stylesheet come from `ui/theme.py` constants
  (BG `#0a0510`, SURFACE, PURPLE `#a855f7`, ORANGE `#f97316`, DANGER `#f0453a`,
  WARNING `#f59e0b`, SAFE `#2fd36b`). Never hard-code another color in pages.
- Verdict colors follow `theme.level_color(level)`; level names are
  danger / warning / protected / info.
- New pages subclass `Page`, use `Card`, `CardHeader`, `HeroBanner`, `VerdictPanel`
  and `button(...)` from `ui/widgets.py`.

## Browser extension

- Every top-level navigation is checked before it continues; when the desktop app is
  unreachable, browsing is **never** blocked.
- Blocking happens for `dangerous` or (`suspicious` + `warn_suspicious` setting).
- The warning page (`warning.html`) keeps the CyberWitch palette and the Halloween
  titles, bilingual via the app language.

## Website (docs/)

- Static pages, no build tool. Palette mirrors `ui/theme.py` via CSS variables.
- Bilingual EN/FR: `data-i18n` keys + the FR map in `assets/site.js`; the live demo
  in `app.js` follows the same language switch.
- The live demo's detection rules must stay in sync with `engines/url_scanner.py`
  and `engines/domains.py` (same weights and thresholds).

## Tests

- 72 tests in `tests/`: engines, both languages (identical verdicts/scores, localized
  texts), functional UI (real window driven), i18n completeness, services.
- Run: `.venv\Scripts\python -m unittest discover -s tests -v`.

## Git / release

- MIT License (see `LICENSE`), author Fatima Zahra.
- Release artifact names: `CyberWitch-<version>-Windows.zip` and
  `CyberWitch-Extension-<version>.zip`.
- Site is published from `/docs` on the `main` branch.
