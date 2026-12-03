# Product — CyberWitch

## What CyberWitch is

CyberWitch is a free, open-source Windows desktop security assistant built around one
concept: **a guardian witch that protects the user from the invisible threats of the
digital world.** It **detects** threats, **warns** the user with spooky Halloween-style
alerts, and **explains** how to stay safe. Tagline: *“You browse. We protect.”*
Created by **Fatima Zahra** (hackathon project, Windows 10/11).

The app runs in the background as a **pumpkin tray icon**: protection continues even
when the window is closed.

## The 7 protections

1. **Dashboard** — live protection status, counters and recent activity (all values come
   from SQLite, never fictional).
2. **Website Protection** — the Chrome/Edge extension sends every visited URL to the
   Python engine *before* the user continues; dangerous sites are replaced by a Halloween
   warning page. Manual check + history in the app.
3. **PDF & file protection** — real threat indicators only (hidden JavaScript, Launch
   actions, hidden executables, known exploits, obfuscated keywords), plus Microsoft
   Defender locally. A form or a link alone is *not* dangerous.
4. **Phishing Detector** — paste an e-mail/SMS: suspicious links, spoofed senders,
   requests for sensitive data, manipulation techniques.
5. **Downloads guardian** — watches only authorized folders in real time, quarantines
   dangerous files.
6. **Data leak alerts** — checks e-mail addresses and services against known breaches
   (XposedOrNot / HIBP). **A password is never asked for.**
7. **Halloween security notifications** — animated always-on-top alerts, one per
   severity: Danger / Warning / Protected, with the next step to take.

## Honesty rules (non-negotiable)

- The green verdict is **“No threat detected”**, never “file is safe”, and always lists
  the checks actually performed.
- Unconfigured online services appear as “API key not configured”.
- No file is uploaded without explicit confirmation (VirusTotal button + privacy warning).
- Websites visited without incident via the extension are **not** recorded.

## Languages

English by default, French fully available. The whole UI, tray menu, alerts, engine
explanations and the extension switch live, without restart. Halloween alert titles
(“A haunted website detected!”…) stay in English by design.
