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

**Try it live:** the website shipped in [`docs/`](docs/index.html#demo) includes a
working Website Protection demo — the same detection rules as the desktop app
(HTTPS, risky TLDs, IP hosts, look-alike domains, phishing keywords, risk scoring)
ported to JavaScript, with the CyberWitch block shield, live counters and an
activity log. Once GitHub Pages is enabled (see section 0 below), it is available at
`https://<your-account>.github.io/CyberWitch/#demo`.

## Quick start (English)

1. **Download** `CyberWitch-1.0.0-Windows.zip` from the
   [Releases](../../releases/latest) page and extract it (right-click → *Extract all*).
2. **Run** `CyberWitch.exe`. If Windows shows *“Windows protected your PC”*, click
   *More info* → *Run anyway* (free app, no paid signing certificate).
3. **Add the browser extension**: open `chrome://extensions`, enable *Developer
   mode*, click *Load unpacked*, and select the `extension` folder next to the exe.

From source: `Lancer_CyberWitch.bat` (creates the venv and installs dependencies),
or `py -3 -m venv .venv && .venv\Scripts\pip install -r requirements.txt &&
.venv\Scripts\python main.py`.

The 7 protections, architecture, tests and privacy model are documented in French
below. <!-- (La documentation détaillée ci-dessous est en français.) -->

---

CyberWitch est une application de bureau organisée autour d'un concept : **une sorcière
gardienne qui protège l'utilisateur contre les menaces invisibles du monde numérique.**
Elle **détecte** les menaces, **avertit** l'utilisateur par des alertes d'Halloween et
**explique** comment se protéger.

L'application tourne en **arrière-plan** (icône citrouille près de l'horloge) : la
protection continue même quand la fenêtre est fermée.

| Technologie | Rôle | Part du code |
|---|---|---|
| **Python 3** (PySide6/Qt, watchdog, requests, sqlite3) | Application, moteurs d'analyse, base de données, services | **≈ 95 %** |
| JavaScript / HTML / CSS (Manifest V3) | Extension navigateur (relais vers le moteur Python) | ≈ 5 % |

---

**Créé par Fatima-Zahra El Mahjour (FZ-EL-MAHJOUR).**

## 0. Publier ce dépôt sur GitHub

1. Créez un dépôt public nommé `CyberWitch` et poussez ce dossier
   (`git init && git add . && git commit -m "CyberWitch v1.0.0" && git remote add
   origin https://github.com/<compte>/CyberWitch.git && git push -u origin main`).
2. **Site web (GitHub Pages)** : *Settings → Pages → Deploy from a branch*, branche
   `main`, dossier `/docs`. Le site (bilingue, avec la **démo live** de la protection
   des sites) est publié sur `https://<compte>.github.io/CyberWitch/` et les boutons
   de téléchargement pointent automatiquement vers la dernière Release.
3. **Release** : *Releases → Draft a new release*, tag `v1.0.0`, joignez
   `dist/CyberWitch-1.0.0-Windows.zip` — le site le détecte tout seul.
4. Le dossier `.kiro/steering/` documente le produit, l'architecture et les
   conventions du projet pour les assistants de code (Kiro) ; il peut rester public.

## 1. Lancer l'application

### Version Windows prête à l'emploi (.exe) — recommandée

Aucune installation, aucun Python nécessaire (Windows 10 / 11, 64 bits) :

1. Téléchargez `CyberWitch-1.0.0-Windows.zip` et extrayez-le (clic droit → *Extraire tout*).
2. Double-cliquez sur `CyberWitch.exe`. Si Windows affiche *« Windows a protégé votre
   ordinateur »* : *Informations complémentaires* → *Exécuter quand même* (l'application
   n'est pas signée avec un certificat payant).
3. L'extension se trouve dans le dossier `extension` à côté de `CyberWitch.exe`.

Pour reconstruire l'exécutable depuis le code source :

```powershell
.venv\Scripts\python -m pip install pyinstaller
.venv\Scripts\python packaging\build_exe.py
```

Résultat dans `dist\` : le dossier `CyberWitch` (exe), `CyberWitch-1.0.0-Windows.zip`
(à partager) et `CyberWitch-Extension-1.0.0.zip` (pour le Chrome Web Store).

### Site web de présentation (GitHub Pages / Vercel)

Le dossier `docs/` contient le site de CyberWitch (anglais / français) : présentation des 7
protections, **démo interactive de la protection des sites** (mêmes règles de détection que
l'application, portées en JavaScript — bouclier de blocage, compteurs, journal d'activité),
captures d'écran, bouton de téléchargement, étapes d'installation et
**politique de confidentialité** (`docs/privacy.html`, exigée par le Chrome Web Store). Pages
statiques, sans dépendance ni outil de construction.

* **GitHub Pages** : *Settings → Pages → Deploy from a branch*, branche `main`, dossier
  `/docs`. Le site est publié sur `https://<compte>.github.io/CyberWitch/` et les boutons de
  téléchargement pointent automatiquement vers la dernière Release du dépôt (fichier
  `CyberWitch-1.0.0-Windows.zip`).
* **Vercel** : *Add New → Project*, choisir le dépôt, *Root Directory* = `docs`, *Framework* =
  *Other*. Indiquer le dépôt GitHub dans `docs/index.html`
  (`<meta name="cyberwitch-repo" content="compte/CyberWitch">`) pour activer les boutons.

### Depuis le code source (Python)

**Prérequis :** Windows 10/11 et Python 3.10 ou plus récent (python.org).

Double-cliquez sur **`Lancer_CyberWitch.bat`**. Au premier lancement, il crée
l'environnement virtuel et installe les dépendances (1 à 2 minutes), puis ouvre CyberWitch.

Ou, en ligne de commande :

```powershell
py -3 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python main.py
```

`main.py --background` démarre directement dans la zone de notification (c'est la commande
utilisée par l'option « Lancer avec Windows »).

Au premier lancement, un écran d'accueil demande le prénom et l'**autorisation explicite**
de surveiller le dossier Téléchargements.

### Langue / Language

L'interface est en **anglais par défaut** et disponible en **français**. La langue se choisit
dès l'écran d'accueil (menu en haut à droite) ou à tout moment dans **Paramètres → Profil &
langue** : la fenêtre, le menu de la citrouille, les alertes, les explications des moteurs
d'analyse et l'extension navigateur passent immédiatement dans la langue choisie, sans
redémarrage. Les titres d'alerte d'Halloween (*« A haunted website detected! »*…) restent en
anglais, comme dans le document de conception. Les analyses déjà enregistrées gardent la langue
dans laquelle elles ont été faites.

Pour repartir de zéro avant une démonstration : `Reinitialiser_CyberWitch.bat`.

### Installer l'extension navigateur (Chrome / Edge / Brave)

1. Ouvrez `chrome://extensions` (ou `edge://extensions`).
2. Activez le **Mode développeur**.
3. Cliquez sur **Charger l'extension non empaquetée**.
4. Sélectionnez le dossier **`extension`** de ce projet.

L'icône citrouille apparaît dans la barre du navigateur. Si CyberWitch n'est pas lancé, elle
affiche « OFF » et la navigation n'est jamais bloquée.

### Tester rapidement chaque fonctionnalité

| Fonctionnalité | Test |
|---|---|
| Website Protection | Vérifiez `http://paypal.com.secure-login.verify-account.top/login` → **Danger** |
| Extension | Avec l'extension, ouvrez `http://185.12.44.3/bank/login.php` → page d'avertissement Halloween |
| File Protection | Déposez n'importe quel PDF, document ou programme |
| Phishing Detector | Bouton **Exemple de phishing** puis **Analyser** |
| Anti-Malware | Téléchargez le fichier de test officiel EICAR (eicar.org) : alerte immédiate (Windows Defender peut aussi le supprimer, CyberWitch le signale) |
| Fuites de données | Vérifiez `linkedin.com` (service) ou votre adresse e-mail |
| Notifications | Page Notifications → **Aperçu** sur chaque niveau d'alerte |

---

## 2. Fonctionnalités (cahier des charges du hackathon)

| # | Fonctionnalité | Implémentation |
|---|---|---|
| 1 | **Dashboard** (page d'accueil) | Message de bienvenue, état général de la protection, menaces détectées, fichiers analysés, sites suspects, quarantaine, dernières notifications, activité sur 7 jours, état de chaque module. Toutes les valeurs viennent de la base SQLite (aucune donnée fictive). |
| 2 | **Website Protection** | L'extension envoie chaque adresse visitée au moteur Python **avant** que l'utilisateur ne poursuive ; un site dangereux est remplacé par une page d'alerte (« Retour à la sécurité » / « Continuer quand même »). Vérification manuelle et historique dans l'application. |
| 3 | **Protection des PDF et téléchargements** | Le gardien détecte chaque téléchargement terminé et l'analyse. Pour les PDF, seuls de **véritables indicateurs** comptent : JavaScript automatique, action *Launch*, exécutable caché, exploits connus, mots-clés obfusqués, liens vers des sites dangereux. Un formulaire ou un lien seul n'est **pas** considéré comme dangereux. Alerte : *« A cursed document has been detected! Do not open it before verification. »* |
| 4 | **Phishing Detector** | Texte collé ou e-mail `.eml`. Les 4 familles du cahier des charges : liens suspects (dont liens trompeurs), expéditeurs usurpés (nom de marque, domaine sosie, Reply-To, SPF/DKIM/DMARC), demandes de données sensibles, manipulation (urgence, peur, gain, autorité…). Chaque indicateur cite la phrase ou le lien en cause. |
| 5 | **Protection automatique (agent)** | Le gardien (watchdog) surveille uniquement les dossiers autorisés, attend la fin du téléchargement (.crdownload, .part…), analyse, alerte, et propose la quarantaine (automatique en option). Analyse complète d'un dossier avec progression. |
| 6 | **Fuites de données** | Adresse e-mail (XposedOrNot, gratuit ; ou Have I Been Pwned avec clé) et services utilisés (catalogue public HIBP), surveillance quotidienne avec alerte en cas de **nouvelle** fuite, recommandations personnalisées. **Aucun mot de passe n'est jamais demandé.** |
| 7 | **Security Notifications** | Alertes animées toujours au premier plan, même fenêtre fermée : citrouille gardienne, titre d'Halloween, niveau **Danger / Warning / Protected**, explication, actions (Mettre en quarantaine, Voir les détails…), son inquiétant. Historique filtrable. |
| 7b | **Détection des virus** | Signatures (EICAR, empreintes connues), heuristiques (double extension, programme déguisé, macros Office auto-exécutables, modèles distants, DDE, scripts PowerShell malveillants, raccourcis piégés, archives), **moteur antivirus Microsoft Defender** en local, VirusTotal / MalwareBazaar en option. Quarantaine chiffrée avec restauration. |

### Honnêteté des résultats

* CyberWitch n'affiche jamais « fichier sain » : le verdict vert est **« Aucune menace
  détectée »**, accompagné de la liste exacte des vérifications effectuées (sources).
* Les services en ligne non configurés apparaissent comme « clé API non configurée ».
* Aucun fichier n'est envoyé en ligne sans confirmation explicite (bouton « Envoyer à
  VirusTotal » + avertissement de confidentialité).

---

## Notifications Kiroween

Les notifications de bureau utilisent les trois citrouilles découpées depuis l'illustration
fournie pour le projet, avec un effet sonore Mixkit dédié à chaque niveau :

- **Protected / SAFE** : `pumpkin_safe.png` + `safe.wav`
  (Sweeping Sparkle Presentation Intro).
- **Warning** : `pumpkin_warning.png` + `warning.wav` (Horror Swish).
- **Danger** : `pumpkin_danger.png` + `danger.wav` (Wolves at Scary Forest).

Sous Windows, la lecture audio est asynchrone. Une nouvelle alerte remplace le son précédent
pour éviter de superposer plusieurs effets. Le réglage existant des sons de notification
continue de contrôler leur lecture. Vérifiez les conditions de licence Mixkit applicables
avant toute distribution publique.

---

## 3. Architecture

```
CyberWitch/
├── main.py                      Point d'entrée
├── Lancer_CyberWitch.bat        Lancement en double-clic (installe au 1er lancement)
├── cyberwitch/
│   ├── app.py                   Démarrage : instance unique, icône de notification, accueil
│   ├── core.py                  Chef d'orchestre : moteurs + base + services + alertes
│   ├── database.py              SQLite (historiques, notifications, quarantaine, réglages)
│   ├── i18n.py                  Traduction (anglais par défaut, français) — fonction _()
│   ├── locales/en.py            Catalogue anglais (≈ 750 textes)
│   ├── secret_store.py          Clés API chiffrées avec Windows DPAPI
│   ├── engines/                 Moteurs de détection (100 % Python)
│   │   ├── url_scanner.py       Sites : usurpation, typosquatting, IP, punycode, TLD à risque…
│   │   ├── threat_intel.py      Flux OpenPhish + Google Safe Browsing / VirusTotal / abuse.ch
│   │   ├── file_scanner.py      Fichiers : type réel, Office/VBA, archives, scripts, Defender…
│   │   ├── pdf_analyzer.py      PDF : décompression des flux, actions, JavaScript, exploits
│   │   ├── phishing.py          Messages : liens, expéditeur, données sensibles, manipulation
│   │   ├── breach.py            Fuites de données : e-mail et services
│   │   └── domains.py           Connaissance des domaines (marques, suffixes, hébergeurs…)
│   ├── services/
│   │   ├── download_watcher.py  Gardien des téléchargements (watchdog)
│   │   ├── local_api.py         API HTTP locale (127.0.0.1) pour l'extension
│   │   ├── quarantine.py        Quarantaine neutralisée + restauration
│   │   └── autostart.py         Démarrage avec Windows (registre utilisateur)
│   ├── ui/                      Interface PySide6 (pages, alertes, icône de notification)
│   └── assets/                  Illustrations du hackathon, citrouilles et sons des alertes
├── docs/                        Site web (GitHub Pages) + politique de confidentialité + captures
├── extension/                   Extension Chrome/Edge (Manifest V3)
├── packaging/                   Construction de CyberWitch.exe (PyInstaller)
├── tests/                       72 tests automatisés (moteurs, services, interface, langues)
└── tools/
    ├── build_assets.py          Extrait/découpe les illustrations de Hackathon.pdf
    ├── render_pages.py          Génère les captures d'écran de toutes les pages
    ├── build_site_images.py     Prépare les images optimisées du site web
    ├── i18n_extract.py          Liste les textes à traduire / manquants
    └── mark_strings.py          Aide à marquer les textes de l'interface avec _()
```

**Flux d'une alerte :** extension → API locale → `core.check_url()` → moteur → SQLite →
signal Qt → alerte Halloween + compteurs du Dashboard mis à jour en direct.

Tous les traitements longs s'exécutent dans des threads de travail ; l'interface reste fluide.

### Sécurité de l'application elle-même

* L'API locale écoute **uniquement sur 127.0.0.1**, exige un en-tête propre à l'extension et
  refuse toute origine qui n'est pas une extension (une page web ne peut pas l'utiliser).
* Les clés API sont chiffrées avec DPAPI (liées à la session Windows), jamais écrites en dur.
* Les fichiers en quarantaine sont encodés : ils ne peuvent ni s'exécuter ni être ouverts.
* Les sites sans menace visités via l'extension ne sont **pas** enregistrés (vie privée) ;
  seuls les sites suspects ou dangereux sont gardés dans l'historique.

---

## 4. Services en ligne optionnels (Paramètres → Services de vérification)

CyberWitch fonctionne **sans aucune clé**. Pour aller plus loin :

| Service | Apport | Coût |
|---|---|---|
| Google Safe Browsing | Liste de Google des sites de phishing/malware | Gratuit |
| VirusTotal | ~70 antivirus sur l'empreinte d'un fichier ou une URL | Gratuit (4 req/min) |
| abuse.ch (URLhaus + MalwareBazaar) | Sites de distribution de malware, empreintes de malwares | Gratuit |
| Have I Been Pwned | Recherche de fuites par e-mail (sinon XposedOrNot, gratuit) | Payant |

---

## 5. Tests

```powershell
.venv\Scripts\python -m unittest discover -s tests -v
```

72 tests :

* **Moteurs** : URL (sites légitimes non signalés, usurpation, typosquatting, IP, punycode,
  flux de menaces), fichiers (EICAR, PDF propres vs piégés, flux compressés, double extension,
  archives, macros, modèles distants, scripts, raccourcis, HTML), phishing (exemples anglais et
  français, message normal, SMS, échec DMARC, pièce jointe), fuites.
* **Détection dans les deux langues** (`test_detection_languages.py`) : chaque détecteur est
  exécuté en anglais **et** en français ; le verdict et le score doivent être identiques et tous
  les textes affichés doivent être dans la langue choisie. Inclut de vrais fichiers analysés
  par Microsoft Defender, la quarantaine, l'API de l'extension et le gardien des
  téléchargements.
* **Interface fonctionnelle** (`test_functional_ui.py`) : la vraie fenêtre est pilotée
  (vérification d'un site, analyse et mise en quarantaine d'un PDF, phishing, notifications),
  changement de langue en direct depuis les Paramètres, puis rendu de chaque page dans les deux
  langues ; toute exception dans l'interface fait échouer le test.
* **Traductions** (`test_i18n.py`) : chaque texte a sa traduction, placeholders identiques,
  aucune traduction figée au chargement du code.
* **Services** : API locale (sécurité des origines), quarantaine aller-retour, gardien des
  téléchargements en conditions réelles.

Captures d'écran de toutes les pages :
`python tools/render_pages.py docs/screenshots/en en` (ou `fr`).

## 6. Données locales

Tout est stocké dans `%LOCALAPPDATA%\CyberWitch` (base SQLite, quarantaine, journal).
Paramètres → « Effacer l'historique » supprime les historiques et alertes.

---

## 7. License

Ce projet est publié sous la licence **MIT** — voir [`LICENSE`](LICENSE).

Copyright © 2026 Fatima-Zahra El Mahjour (FZ-EL-MAHJOUR).

### Remarques de licence pour les ressources

* Les sons d'alerte proviennent de **Mixkit** : vérifiez les conditions de licence
  applicables avant toute redistribution.
* Les illustrations proviennent du document de conception du hackathon (`Hackathon.pdf`).

## 8. Structure du dépôt pour GitHub

| Dossier | Contenu |
|---|---|
| `cyberwitch/` | Application Python (moteurs, interface PySide6, services, base SQLite) |
| `extension/` | Extension navigateur Manifest V3 (Chrome / Edge / Brave) |
| `docs/` | Site web GitHub Pages + démo live + politique de confidentialité |
| `packaging/` | Script de construction de `CyberWitch.exe` (PyInstaller) |
| `tests/` | 72 tests automatisés |
| `tools/` | Outils de développement (captures, i18n, assets) |
| `.kiro/steering/` | Documentation produit / architecture / conventions pour les assistants de code |
| `dist/` | Artefacts de build (non versionnés si vous ajoutez `dist/` au `.gitignore`) |
