# Tech stack & architecture

## Stack

| Part | Technology | Share |
|---|---|---|
| Desktop app + engines | Python 3.10+, PySide6 (Qt), watchdog, requests, sqlite3 | ≈ 95% |
| Browser extension | JavaScript / HTML / CSS, Manifest V3 (Chrome, Edge, Brave) | ≈ 5% |
| Website (GitHub Pages) | Static HTML/CSS/JS in `docs/`, bilingual EN/FR | — |

## Map

```
main.py                 entry point (--background starts in the tray)
cyberwitch/
  app.py                single-instance start-up, tray, onboarding
  core.py               orchestrator: engines + database + services + alerts
  database.py           SQLite (history, notifications, quarantine, settings)
  i18n.py + locales/    translation, function _(); English default, French
  secret_store.py       API keys encrypted with Windows DPAPI
  engines/              url_scanner, threat_intel, file_scanner, pdf_analyzer,
                        phishing, breach, domains (shared domain knowledge)
  services/             download_watcher (watchdog), local_api (127.0.0.1 HTTP),
                        quarantine, autostart
  ui/                   PySide6: theme.py (palette/stylesheet), main_window,
                        widgets, pages/ (dashboard, website, files, leaks,
                        malware, phishing, notifications, settings)
  assets/               illustrations, pumpkins, alert sounds
extension/              background.js service worker, popup, warning page
docs/                   website (index.html, style.css, app.js live demo,
                        assets/, privacy.html)
packaging/             PyInstaller build (CyberWitch.exe)
tests/                 72 automated tests
tools/                 asset / screenshot / i18n helpers
```

## Alert flow

extension → local API (127.0.0.1:47474) → `core.check_url()` → engine → SQLite →
Qt signal → Halloween alert + live dashboard counters. Long work runs in worker
threads; the UI stays fluid.

## Key engine model (all engines)

- `ScanResult` with `findings` (severity: info/low/medium/high/critical) and `sources`
  (ok / hit / skipped / error).
- Severity weights 10/25/45/100, verdicts: score ≥ 70 dangerous, ≥ 30 suspicious,
  otherwise clean; a critical finding forces dangerous.
- Reputable domains (TOP_DOMAINS) get weak heuristic findings downgraded.
- Online intel (OpenPhish, Google Safe Browsing, VirusTotal, URLhaus) is optional and
  reported as “skipped” without keys.

## Security of the app itself

- Local API listens on 127.0.0.1 only, requires the `X-CyberWitch-Client` header and
  refuses any origin that is not a browser extension.
- API keys encrypted via DPAPI, never hard-coded.
- Quarantined files are encoded so they can neither run nor open.
- Data lives in `%LOCALAPPDATA%\CyberWitch`.
