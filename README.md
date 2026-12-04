# CyberWitch — *You browse. We protect.* 🧙‍♀️🎃

[![License: MIT](https://img.shields.io/badge/License-MIT-a855f7.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-f97316.svg)](#)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](#)
[![Extension](https://img.shields.io/badge/Extension-Chrome%20%2F%20Edge%20%2F%20Brave-4285F4.svg)](#)

**CyberWitch is a free, open-source Windows security assistant with a guardian-witch
personality.** It detects phishing sites, booby-trapped files and documents, scam
messages and data leaks — warns you with spooky Halloween alerts — and explains how
to stay safe. It runs in the background (pumpkin tray icon), so protection continues
even with the window closed. **Created by Fatima-Zahra El Mahjour (FZ-EL-MAHJOUR).**
I designed and developed this project individually, as a hackathon entry for Windows 10/11.

**Try it live:** the website shipped in [`docs/`](docs/index.html#demo) includes a
working Website Protection demo — the same detection rules as the desktop app
(HTTPS, risky TLDs, IP hosts, look-alike domains, phishing keywords, risk scoring)
ported to JavaScript, with the CyberWitch block shield, live counters and an
activity log. Once GitHub Pages is enabled (see section 0 below), it is available at
`https://<your-account>.github.io/CyberWitch/#demo`.

## Quick start

1. **Download** `CyberWitch-1.0.0-Windows.zip` from the
   [Releases](../../releases/latest) page and extract it (right-click → *Extract all*).
2. **Run** `CyberWitch.exe`. If Windows shows *“Windows protected your PC”*, click
   *More info* → *Run anyway* (free app, no paid signing certificate).
3. **Add the browser extension**: open `chrome://extensions`, enable *Developer
   mode*, click *Load unpacked*, and select the `extension` folder next to the exe.

From source: `Lancer_CyberWitch.bat` (creates the venv and installs dependencies),
or `py -3 -m venv .venv && .venv\Scripts\pip install -r requirements.txt &&
.venv\Scripts\python main.py`.

---

CyberWitch is a desktop application built around one concept: **a guardian witch
who protects the user from the invisible threats of the digital world.** It
**detects** threats, **warns** the user with Halloween-style alerts, and
**explains** how to stay safe.

The application runs in the **background** (pumpkin icon next to the clock), so
protection continues even when the window is closed.

| Technology | Role | Share of the code |
|---|---|---|
| **Python 3** (PySide6/Qt, watchdog, requests, sqlite3) | Application, analysis engines, database, services | **≈ 95%** |
| JavaScript / HTML / CSS (Manifest V3) | Browser extension (relay to the Python engine) | ≈ 5% |

---

**Created by Fatima-Zahra El Mahjour (FZ-EL-MAHJOUR).**

## 0. Publishing this repository on GitHub

1. Create a public repository named `CyberWitch` and push this folder
   (`git init && git add . && git commit -m "CyberWitch v1.0.0" && git remote add
   origin https://github.com/<account>/CyberWitch.git && git push -u origin main`).
2. **Website (GitHub Pages)**: *Settings → Pages → Deploy from a branch*, branch
   `main`, folder `/docs`. The site (bilingual, with the **live demo** of website
   protection) is published on `https://<account>.github.io/CyberWitch/`, and the
   download buttons automatically point to the latest Release.
3. **Release**: *Releases → Draft a new release*, tag `v1.0.0`, attach
   `dist/CyberWitch-1.0.0-Windows.zip` — the site picks it up on its own.
4. The `.kiro/steering/` folder documents the product, the architecture and the
   project conventions for coding assistants (Kiro); it can stay public.

## 1. Running the application

### Ready-to-use Windows version (.exe) — recommended

No installation and no Python required (Windows 10/11, 64 bits):

1. Download `CyberWitch-1.0.0-Windows.zip` and extract it (right-click → *Extract all*).
2. Double-click `CyberWitch.exe`. If Windows displays *“Windows protected your
   PC”*: *More info* → *Run anyway* (the application is not signed with a paid
   certificate).
3. The extension is located in the `extension` folder next to `CyberWitch.exe`.

To rebuild the executable from the source code:

```powershell
.venv\Scripts\python -m pip install pyinstaller
.venv\Scripts\python packaging\build_exe.py
```

The result lands in `dist\`: the `CyberWitch` folder (exe),
`CyberWitch-1.0.0-Windows.zip` (to share) and `CyberWitch-Extension-1.0.0.zip`
(for the Chrome Web Store).

### Presentation website (GitHub Pages / Vercel)

The `docs/` folder contains the CyberWitch website (English / French): a
presentation of the 7 protections, the **interactive website-protection demo** (the
same detection rules as the application, ported to JavaScript — block shield,
counters, activity log), screenshots, download button, installation steps and the
**privacy policy** (`docs/privacy.html`, required by the Chrome Web Store). Static
pages, no dependency, no build tool.

* **GitHub Pages**: *Settings → Pages → Deploy from a branch*, branch `main`,
  folder `/docs`. The site is published on `https://<account>.github.io/CyberWitch/`
  and the download buttons automatically point to the latest Release of the
  repository (file `CyberWitch-1.0.0-Windows.zip`).
* **Vercel**: *Add New → Project*, choose the repository, *Root Directory* = `docs`,
  *Framework* = *Other*. Enter the GitHub repository in `docs/index.html`
  (`<meta name="cyberwitch-repo" content="account/CyberWitch">`) to enable the
  buttons.

### From the source code (Python)

**Requirements:** Windows 10/11 and Python 3.10 or more recent (python.org).

Double-click **`Lancer_CyberWitch.bat`**. On first launch it creates the virtual
environment and installs the dependencies (1 to 2 minutes), then opens CyberWitch.

Or, from the command line:

```powershell
py -3 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python main.py
```

`main.py --background` starts directly in the notification area (this is the
command used by the “Start with Windows” option).

On first launch, a welcome screen asks for your first name and your **explicit
permission** to watch the Downloads folder.

### Language

The interface is in **English by default** and available in **French**. The
language is chosen on the welcome screen (menu at the top right) or at any time in
**Settings → Profile & language**: the window, the pumpkin menu, the alerts, the
analysis-engine explanations and the browser extension switch immediately to the
chosen language, without restarting. The Halloween alert titles (*“A haunted
website detected!”*…) stay in English, as in the design brief. Analyses already
recorded keep the language they were made in.

To start from a clean slate before a demonstration: `Reinitialiser_CyberWitch.bat`.

### Installing the browser extension (Chrome / Edge / Brave)

1. Open `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode**.
3. Click **Load unpacked**.
4. Select the **`extension`** folder of this project.

The pumpkin icon appears in the browser toolbar. If CyberWitch is not running, it
shows “OFF” and browsing is never blocked.

### Quickly testing each feature

| Feature | Test |
|---|---|
| Website Protection | Check `http://paypal.com.secure-login.verify-account.top/login` → **Danger** |
| Extension | With the extension, open `http://185.12.44.3/bank/login.php` → Halloween warning page |
| File Protection | Drop any PDF, document or program |
| Phishing Detector | **Phishing example** button, then **Analyse** |
| Anti-Malware | Download the official EICAR test file (eicar.org): immediate alert (Windows Defender may also delete it, CyberWitch reports it) |
| Data leaks | Check `linkedin.com` (service) or your e-mail address |
| Notifications | Notifications page → **Preview** on each alert level |

---

## 2. Features (hackathon brief)

| # | Feature | Implementation |
|---|---|---|
| 1 | **Dashboard** (home page) | Welcome message, overall protection status, threats detected, files analysed, suspicious sites, quarantine, latest notifications, 7-day activity, state of each module. All values come from the SQLite database (no fictional data). |
| 2 | **Website Protection** | The extension sends every visited address to the Python engine **before** the user continues; a dangerous site is replaced by an alert page (“Back to safety” / “Continue anyway”). Manual check and history inside the application. |
| 3 | **PDF & download protection** | The guardian detects each completed download and analyses it. For PDFs, only **genuine indicators** count: automatic JavaScript, *Launch* action, hidden executable, known exploits, obfuscated keywords, links to dangerous sites. A form or a link alone is **not** considered dangerous. Alert: *“A cursed document has been detected! Do not open it before verification.”* |
| 4 | **Phishing Detector** | Pasted text or `.eml` e-mail. The 4 families from the brief: suspicious links (including misleading links), spoofed senders (brand name, look-alike domain, Reply-To, SPF/DKIM/DMARC), requests for sensitive data, manipulation (urgency, fear, gain, authority…). Each indicator quotes the sentence or link involved. |
| 5 | **Automatic protection (agent)** | The guardian (watchdog) watches only the authorized folders, waits for the download to finish (.crdownload, .part…), analyses, alerts, and offers quarantine (automatic as an option). Full folder analysis with progress. |
| 6 | **Data leak alerts** | E-mail address (XposedOrNot, free; or Have I Been Pwned with a key) and services used (public HIBP catalogue), daily monitoring with an alert on **new** leaks, personalized recommendations. **A password is never asked for.** |
| 7 | **Security Notifications** | Animated alerts always on top, even with the window closed: guardian pumpkin, Halloween title, level **Danger / Warning / Protected**, explanation, actions (Quarantine, View details…), unsettling sound. Filterable history. |
| 7b | **Virus detection** | Signatures (EICAR, known fingerprints), heuristics (double extension, disguised program, self-executing Office macros, remote templates, DDE, malicious PowerShell scripts, booby-trapped shortcuts, archives), **Microsoft Defender antivirus engine** locally, VirusTotal / MalwareBazaar optionally. Encrypted quarantine with restore. |

### Honesty of the results

* CyberWitch never displays “safe file”: the green verdict is **“No threat
  detected”**, accompanied by the exact list of checks performed (sources).
* Unconfigured online services appear as “API key not configured”.
* No file is sent online without explicit confirmation (“Send to VirusTotal”
  button + privacy warning).

---

## Kiroween notifications

The desktop notifications use the three pumpkins cut out from the illustration
provided for the project, with a dedicated Mixkit sound effect for each level:

- **Protected / SAFE**: `pumpkin_safe.png` + `safe.wav`
  (Sweeping Sparkle Presentation Intro).
- **Warning**: `pumpkin_warning.png` + `warning.wav` (Horror Swish).
- **Danger**: `pumpkin_danger.png` + `danger.wav` (Wolves at Scary Forest).

On Windows, audio playback is asynchronous. A new alert replaces the previous
sound to avoid stacking several effects. The existing notification-sound setting
keeps controlling their playback. Check the applicable Mixkit licence terms
before any public distribution.

---

## 3. Architecture

```
CyberWitch/
├── main.py                      Entry point
├── Lancer_CyberWitch.bat        Double-click launch (installs on first run)
├── cyberwitch/
│   ├── app.py                   Start-up: single instance, tray icon, welcome
│   ├── core.py                  Orchestrator: engines + database + services + alerts
│   ├── database.py              SQLite (history, notifications, quarantine, settings)
│   ├── i18n.py                  Translation (English default, French) — _() function
│   ├── locales/en.py            English catalogue (≈ 750 strings)
│   ├── secret_store.py          API keys encrypted with Windows DPAPI
│   ├── engines/                 Detection engines (100% Python)
│   │   ├── url_scanner.py       Websites: impersonation, typosquatting, IP, punycode, risky TLDs…
│   │   ├── threat_intel.py      OpenPhish feed + Google Safe Browsing / VirusTotal / abuse.ch
│   │   ├── file_scanner.py      Files: real type, Office/VBA, archives, scripts, Defender…
│   │   ├── pdf_analyzer.py      PDF: stream decompression, actions, JavaScript, exploits
│   │   ├── phishing.py          Messages: links, sender, sensitive data, manipulation
│   │   ├── breach.py            Data leaks: e-mail and services
│   │   └── domains.py           Domain knowledge (brands, suffixes, hosters…)
│   ├── services/
│   │   ├── download_watcher.py  Downloads guardian (watchdog)
│   │   ├── local_api.py         Local HTTP API (127.0.0.1) for the extension
│   │   ├── quarantine.py        Neutralized quarantine + restore
│   │   └── autostart.py         Start with Windows (user registry)
│   ├── ui/                      PySide6 interface (pages, alerts, tray icon)
│   └── assets/                  Hackathon illustrations, pumpkins and alert sounds
├── docs/                        Website (GitHub Pages) + privacy policy + screenshots
├── extension/                   Chrome/Edge extension (Manifest V3)
├── packaging/                   CyberWitch.exe build (PyInstaller)
├── tests/                       72 automated tests (engines, services, UI, languages)
└── tools/
    ├── build_assets.py          Extracts/crops the illustrations from Hackathon.pdf
    ├── render_pages.py          Generates the screenshots of every page
    ├── build_site_images.py     Prepares the optimized images of the website
    ├── i18n_extract.py          Lists the strings to translate / missing ones
    └── mark_strings.py          Helps mark UI strings with _()
```

**Flow of an alert:** extension → local API → `core.check_url()` → engine → SQLite →
Qt signal → Halloween alert + Dashboard counters updated live.

All long-running processing executes in worker threads; the interface stays fluid.

### Security of the application itself

* The local API listens **only on 127.0.0.1**, requires a header specific to the
  extension and refuses any origin that is not an extension (a web page cannot use it).
* API keys are encrypted with DPAPI (bound to the Windows session), never hard-coded.
* Quarantined files are encoded: they can neither run nor be opened.
* Safe websites visited through the extension are **not** recorded (privacy);
  only suspicious or dangerous sites are kept in the history.

---

## 4. Optional online services (Settings → Verification services)

CyberWitch works **without any key**. To go further:

| Service | Benefit | Cost |
|---|---|---|
| Google Safe Browsing | Google's list of phishing/malware sites | Free |
| VirusTotal | ~70 antiviruses on a file fingerprint or a URL | Free (4 req/min) |
| abuse.ch (URLhaus + MalwareBazaar) | Malware distribution sites, malware fingerprints | Free |
| Have I Been Pwned | Breach search by e-mail (otherwise XposedOrNot, free) | Paid |

---

## 5. Tests

```powershell
.venv\Scripts\python -m unittest discover -s tests -v
```

72 tests:

* **Engines**: URL (legitimate sites not flagged, impersonation, typosquatting, IP,
  punycode, threat feeds), files (EICAR, clean vs booby-trapped PDFs, compressed
  streams, double extension, archives, macros, remote templates, scripts,
  shortcuts, HTML), phishing (English and French samples, normal message, SMS,
  DMARC failure, attachment), leaks.
* **Detection in both languages** (`test_detection_languages.py`): each detector
  is run in English **and** in French; the verdict and the score must be identical
  and all displayed texts must be in the chosen language. Includes real files
  analysed by Microsoft Defender, the quarantine, the extension API and the
  downloads guardian.
* **Functional UI** (`test_functional_ui.py`): the real window is driven (website
  check, analysis and quarantine of a PDF, phishing, notifications), live language
  change from Settings, then rendering of every page in both languages; any
  exception in the interface fails the test.
* **Translations** (`test_i18n.py`): every string has its translation, identical
  placeholders, no translation frozen at code load.
* **Services**: local API (origin security), quarantine round-trip, downloads
  guardian in real conditions.

Screenshots of every page:
`python tools/render_pages.py docs/screenshots/en en` (or `fr`).

## 6. Local data

Everything is stored in `%LOCALAPPDATA%\CyberWitch` (SQLite database, quarantine,
log). Settings → “Clear history” deletes the history and alerts.

---

## 7. License

I publish this project under the **MIT License** — see [`LICENSE`](LICENSE).

Copyright © 2026 Fatima-Zahra El Mahjour (FZ-EL-MAHJOUR).

### Licence notes for the assets

* The alert sounds come from **Mixkit**: check the applicable licence terms before
  any redistribution.
* The illustrations come from the hackathon design document (`Hackathon.pdf`).

## 8. Repository layout for GitHub

| Folder | Content |
|---|---|
| `cyberwitch/` | Python application (engines, PySide6 UI, services, SQLite database) |
| `extension/` | Manifest V3 browser extension (Chrome / Edge / Brave) |
| `docs/` | GitHub Pages website + live demo + privacy policy |
| `packaging/` | `CyberWitch.exe` build script (PyInstaller) |
| `tests/` | 72 automated tests |
| `tools/` | Development tools (screenshots, i18n, assets) |
| `.kiro/steering/` | Product / architecture / conventions documentation for coding assistants |
| `dist/` | Build artifacts (not versioned if you add `dist/` to `.gitignore`) |
