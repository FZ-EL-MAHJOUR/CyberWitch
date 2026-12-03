// CyberWitch live Website Protection demo — made by Fatima-Zahra El Mahjour (FZ-EL-MAHJOUR).
// JavaScript port of the desktop detection rules
// (cyberwitch/engines/url_scanner.py + domains.py) and of the extension
// blocking behaviour (extension/background.js + warning.js).
// Everything runs locally in the browser: no network request is made.
(function () {
  "use strict";

  /* ================= data ported from cyberwitch/engines/domains.py ========= */

  const MULTI_PART_SUFFIXES = new Set([
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "co.jp", "ne.jp", "or.jp", "co.kr", "or.kr", "co.in", "net.in", "org.in",
    "co.za", "org.za", "com.br", "net.br", "gov.br", "com.mx", "com.ar", "com.co",
    "com.cn", "net.cn", "org.cn", "com.hk", "com.tw", "com.sg", "com.my", "com.tr",
    "com.eg", "com.sa", "com.pk", "com.ng", "co.ke", "co.il", "com.ua", "co.id",
    "co.ma", "net.ma", "org.ma", "gov.ma", "ac.ma", "press.ma",
    "com.dz", "org.dz", "net.dz", "gov.dz", "edu.dz", "asso.dz",
    "com.tn", "org.tn", "gov.tn", "ens.tn",
    "gouv.fr", "asso.fr", "nom.fr", "gouv.ci", "gouv.sn", "gouv.qc.ca", "qc.ca",
  ]);

  const PLATFORM_SUFFIXES = new Set([
    "github.io", "gitlab.io", "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
    "herokuapp.com", "vercel.app", "netlify.app", "netlify.com", "onrender.com",
    "glitch.me", "repl.co", "replit.app", "replit.dev", "azurewebsites.net",
    "cloudfront.net", "appspot.com", "blogspot.com", "wixsite.com", "weebly.com",
    "000webhostapp.com", "webflow.io", "framer.app", "godaddysites.com",
    "square.site", "mystrikingly.com", "carrd.co", "wordpress.com", "r2.dev",
    "s3.amazonaws.com", "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com",
    "duckdns.org", "no-ip.org", "ddns.net", "hopto.org", "serveo.net", "loca.lt",
    "surge.sh", "fly.dev", "deno.dev", "pythonanywhere.com", "translate.goog",
    "ipfs.dweb.link", "ipfs.io", "on.fleek.co", "myshopify.com", "sharepoint.com",
  ]);

  const ABUSED_HOSTING = new Set([
    "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "vercel.app", "netlify.app",
    "glitch.me", "repl.co", "replit.app", "weebly.com", "wixsite.com", "000webhostapp.com",
    "webflow.io", "framer.app", "godaddysites.com", "r2.dev", "ngrok.io", "ngrok-free.app",
    "ngrok.app", "trycloudflare.com", "duckdns.org", "ddns.net", "hopto.org", "serveo.net",
    "loca.lt", "surge.sh", "ipfs.io", "ipfs.dweb.link", "on.fleek.co", "square.site",
    "mystrikingly.com", "carrd.co", "s3.amazonaws.com", "github.io", "blogspot.com",
  ]);

  const URL_SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "t.ly", "s.id", "v.gd", "lnkd.in",
    "bl.ink", "short.io", "qrco.de", "urlz.fr", "shorturl.asia", "x.gd", "u.to", "clck.ru",
  ]);

  const SUSPICIOUS_TLDS = new Set([
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link",
    "rest", "cam", "icu", "sbs", "cfd", "lol", "quest", "support", "buzz", "monster",
    "bond", "cyou", "beauty", "hair", "skin", "makeup", "boats", "autos", "yachts",
    "mom", "pw", "su", "loan", "win", "bid", "date", "racing", "review", "country",
    "kim", "men", "party", "stream", "download", "gdn", "fit", "life", "live", "online",
    "site", "website", "space", "store", "shop", "fun", "vip", "asia", "today",
  ]);

  const BRANDS = {
    paypal: ["paypal.com", "paypal.me", "paypalobjects.com", "paypal.fr"],
    apple: ["apple.com", "icloud.com", "apple.fr", "me.com", "mzstatic.com"],
    icloud: ["icloud.com", "apple.com"],
    microsoft: ["microsoft.com", "microsoftonline.com", "live.com", "office.com",
      "office365.com", "outlook.com", "windows.net", "azure.com", "msn.com",
      "bing.com", "onedrive.com", "microsoft.fr", "skype.com",
      "xbox.com", "msauth.net", "msftauth.net", "windowsupdate.com"],
    office365: ["office.com", "office365.com", "microsoft.com", "microsoftonline.com"],
    outlook: ["outlook.com", "live.com", "office.com", "microsoft.com", "outlook.fr"],
    onedrive: ["onedrive.com", "live.com", "microsoft.com"],
    amazon: ["amazon.com", "amazon.fr", "amazon.co.uk", "amazon.de", "amazon.es",
      "amazon.it", "amazon.ca", "amazon.com.br", "amazonaws.com", "amazon.ae",
      "media-amazon.com", "amazon.sa", "amazon.eg", "aws.amazon.com", "a2z.com"],
    google: ["google.com", "google.fr", "google.co.uk", "google.de", "google.es",
      "google.ma", "google.dz", "google.tn", "googleapis.com", "gstatic.com",
      "googleusercontent.com", "gmail.com", "youtube.com", "goo.gl", "g.co",
      "googlemail.com", "google.ca", "google.be", "google.ch", "withgoogle.com",
      "googledrive.com", "googlesyndication.com", "googletagmanager.com",
      "doubleclick.net"],
    gmail: ["gmail.com", "google.com", "googlemail.com"],
    facebook: ["facebook.com", "fb.com", "fbcdn.net", "facebook.net", "fb.me", "meta.com",
      "messenger.com"],
    instagram: ["instagram.com", "cdninstagram.com", "facebook.com", "meta.com"],
    whatsapp: ["whatsapp.com", "whatsapp.net", "wa.me", "facebook.com", "meta.com"],
    netflix: ["netflix.com", "nflxext.com", "nflximg.net", "nflxvideo.net", "nflxso.net"],
    linkedin: ["linkedin.com", "licdn.com", "lnkd.in"],
    twitter: ["twitter.com", "x.com", "twimg.com", "t.co"],
    tiktok: ["tiktok.com", "tiktokcdn.com", "tiktokv.com", "byteoversea.com"],
    snapchat: ["snapchat.com", "snap.com", "sc-cdn.net"],
    discord: ["discord.com", "discord.gg", "discordapp.com", "discordapp.net",
      "discord.media"],
    steam: ["steampowered.com", "steamcommunity.com", "steamstatic.com",
      "steamgames.com", "steamusercontent.com"],
    spotify: ["spotify.com", "scdn.co", "spotifycdn.com"],
    yahoo: ["yahoo.com", "yahoo.fr", "yimg.com", "ymail.com"],
    adobe: ["adobe.com", "adobelogin.com", "typekit.net", "adobe.io"],
    docusign: ["docusign.com", "docusign.net"],
    dropbox: ["dropbox.com", "dropboxusercontent.com", "db.tt"],
    wetransfer: ["wetransfer.com", "we.tl"],
    dhl: ["dhl.com", "dhl.fr", "dhl.de", "dhl.ma", "dhlparcel.fr"],
    fedex: ["fedex.com"],
    laposte: ["laposte.fr", "laposte.net", "labanquepostale.fr"],
    colissimo: ["colissimo.fr", "laposte.fr"],
    chronopost: ["chronopost.fr"],
    ameli: ["ameli.fr"],
    impots: ["impots.gouv.fr"],
    antai: ["antai.gouv.fr"],
    bnpparibas: ["bnpparibas.com", "bnpparibas.fr", "mabanque.bnpparibas"],
    creditagricole: ["credit-agricole.fr", "credit-agricole.com", "ca-paris.fr"],
    societegenerale: ["societegenerale.fr", "societegenerale.com", "particuliers.sg.fr"],
    labanquepostale: ["labanquepostale.fr"],
    boursorama: ["boursorama.com", "boursorama-banque.com"],
    revolut: ["revolut.com"],
    binance: ["binance.com", "binance.us", "bnbstatic.com"],
    coinbase: ["coinbase.com"],
    metamask: ["metamask.io"],
    attijariwafa: ["attijariwafabank.com", "attijarinet.com"],
    cihbank: ["cihbank.ma"],
    barid: ["barid.ma", "poste.ma", "albaridbank.ma"],
    ebay: ["ebay.com", "ebay.fr", "ebay.co.uk", "ebaystatic.com"],
    airbnb: ["airbnb.com", "airbnb.fr"],
    booking: ["booking.com", "bstatic.com"],
    orange: ["orange.fr", "orange.com", "orange.ma", "orange.tn", "orange-business.com"],
  };

  const GENERIC_BRANDS = new Set(["apple", "orange", "booking", "steam", "outlook", "barid", "ameli", "antai"]);

  const TOP_DOMAINS = new Set([
    ...Object.values(BRANDS).flat().filter((d) => d.includes(".")),
    "wikipedia.org", "wikimedia.org", "github.com", "githubusercontent.com", "gitlab.com",
    "stackoverflow.com", "stackexchange.com", "reddit.com", "redd.it", "mozilla.org",
    "python.org", "pypi.org", "npmjs.com", "cloudflare.com", "akamaihd.net", "akamai.net",
    "fastly.net", "jsdelivr.net", "unpkg.com", "w3.org", "openai.com", "anthropic.com",
    "claude.ai", "chatgpt.com", "bing.com", "duckduckgo.com", "qwant.com", "ecosia.org",
    "lemonde.fr", "lefigaro.fr", "bbc.co.uk", "bbc.com", "cnn.com", "nytimes.com",
    "service-public.fr", "gouv.fr", "education.gouv.fr", "legifrance.gouv.fr",
    "zoom.us", "slack.com", "notion.so", "atlassian.com", "atlassian.net", "trello.com",
    "canva.com", "figma.com", "medium.com", "quora.com", "pinterest.com", "twitch.tv",
    "vimeo.com", "dailymotion.com", "leboncoin.fr", "cdiscount.com", "fnac.com",
    "aliexpress.com", "alibaba.com", "shein.com", "temu.com", "jumia.ma", "avito.ma",
    "ouedkniss.com", "hespress.com", "le360.ma", "skype.com", "telegram.org", "t.me",
    "signal.org", "proton.me", "protonmail.com", "virustotal.com", "haveibeenpwned.com",
    "xposedornot.com", "abuse.ch", "kaspersky.com", "eset.com", "avast.com",
    "malwarebytes.com", "coursera.org", "udemy.com", "khanacademy.org", "openclassrooms.com",
    "moodle.org", "office.net", "live.net", "windows.com", "visualstudio.com",
    "vscode.dev", "steamcontent.com", "epicgames.com", "playstation.com", "nintendo.com",
    "xbox.com", "ubisoft.com", "ea.com", "riotgames.com", "roblox.com", "minecraft.net",
  ]);

  const DANGEROUS_EXTENSIONS = new Set([
    "exe", "scr", "pif", "com", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "hta", "msi", "msp", "cpl", "jar", "ps1", "psm1", "lnk", "reg", "dll", "sys", "inf",
    "apk", "app", "gadget", "msc", "url", "iso", "img", "vhd", "vhdx", "appx", "msix",
    "appinstaller", "chm", "xll", "one", "library-ms", "settingcontent-ms", "sct", "wsc",
  ]);

  // SENSITIVE_PATH_WORDS from url_scanner.py
  const SENSITIVE_WORDS = new Set([
    "login", "log-in", "signin", "sign-in", "logon", "verify", "verification", "account",
    "update", "secure", "security", "banking", "password", "passwd", "wallet", "confirm",
    "webscr", "suspend", "suspended", "unlock", "recover", "recovery", "billing", "payment",
    "invoice", "authenticate", "auth", "validate", "connexion", "identifiant", "compte",
    "securite", "facture", "paiement", "remboursement", "colis", "livraison", "seed",
  ]);

  // HOMOGLYPHS from domains.py
  const HOMOGLYPHS = [["rn", "m"], ["vv", "w"], ["cl", "d"], ["0", "o"], ["1", "l"], ["3", "e"], ["4", "a"],
    ["5", "s"], ["7", "t"], ["8", "b"], ["$", "s"], ["@", "a"], ["!", "i"], ["|", "l"]];

  /* ============================ shared helpers (domains.py port) ========= */

  const IPV4_LOOSE = /^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$/i;

  function isIpHost(host) {
    const h = host.replace(/^\[|\]$/g, "");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return true;
    if (h.includes(":")) return true; // IPv6 literal
    return IPV4_LOOSE.test(h) && /[.\d]/.test(h) && !/^[a-z]+$/i.test(h);
  }

  function registrableDomain(host) {
    host = host.toLowerCase().replace(/\.+$/, "").replace(/^\[|\]$/g, "");
    if (!host || isIpHost(host)) return host;
    const labels = host.split(".");
    if (labels.length <= 2) return host;
    for (const size of [3, 2]) {
      const suffix = labels.slice(-size).join(".");
      if (PLATFORM_SUFFIXES.has(suffix) && labels.length > size) {
        return labels.slice(-(size + 1)).join(".");
      }
    }
    const last2 = labels.slice(-2).join(".");
    if (MULTI_PART_SUFFIXES.has(last2)) return labels.slice(-3).join(".");
    return last2;
  }

  function platformOf(host) {
    host = host.toLowerCase();
    for (const suffix of PLATFORM_SUFFIXES) {
      if (host === suffix || host.endsWith("." + suffix)) return suffix;
    }
    return null;
  }

  function domainLabel(domain) {
    const reg = registrableDomain(domain);
    const labels = reg.split(".");
    if (labels.length >= 3 && MULTI_PART_SUFFIXES.has(labels.slice(-2).join("."))) {
      return labels[labels.length - 3];
    }
    const platform = platformOf(reg);
    if (platform) return reg.slice(0, reg.length - platform.length - 1);
    return labels[0];
  }

  function tld(host) { return host.includes(".") ? host.split(".").pop().toLowerCase() : ""; }

  function isOfficialFor(brand, host) {
    host = host.toLowerCase();
    const reg = registrableDomain(host);
    const official = BRANDS[brand] || [];
    if (official.includes(reg) || official.includes(host)) return true;
    if (platformOf(host)) return false;
    return official.some((o) => host.endsWith("." + o));
  }

  function isReputable(host) {
    const reg = registrableDomain(host);
    return TOP_DOMAINS.has(reg) || TOP_DOMAINS.has(host);
  }

  function deconfuse(label) {
    let out = label.toLowerCase();
    for (const [src, dst] of HOMOGLYPHS) out = out.split(src).join(dst);
    return out;
  }

  function levenshtein(a, b, limit) {
    limit = limit || 3;
    if (a === b) return 0;
    if (Math.abs(a.length - b.length) > limit) return limit + 1;
    let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      const cur = [i];
      let best = i;
      for (let j = 1; j <= b.length; j++) {
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] !== b[j - 1] ? 1 : 0));
        best = Math.min(best, cur[j]);
      }
      if (best > limit) return limit + 1;
      prev = cur;
    }
    return prev[b.length];
  }

  const OFFICIAL_LABELS = {};
  for (const [brand, domains] of Object.entries(BRANDS)) {
    for (const d of domains) {
      if (!d.includes(".")) continue;
      const label = domainLabel(d);
      if (!(label in OFFICIAL_LABELS)) OFFICIAL_LABELS[label] = brand;
    }
  }

  function lookalikeBrand(host) {
    const label = domainLabel(host);
    if (!label || label.length < 4) return null;
    for (const brand of Object.keys(BRANDS)) {
      if (isOfficialFor(brand, host)) return null;
    }
    const clean = deconfuse(label);
    for (const [official, brand] of Object.entries(OFFICIAL_LABELS)) {
      if (official.length < 5 || label === official) continue;
      if (clean === official) return [brand, official];
      if (official.length >= 6 && !GENERIC_BRANDS.has(brand)) {
        const limit = official.length <= 7 ? 1 : 2;
        if (Math.abs(label.length - official.length) <= limit &&
            levenshtein(label, official, limit) <= limit) {
          return [brand, official];
        }
      }
    }
    return null;
  }

  function brandMentions(host) {
    host = host.toLowerCase();
    const tokens = new Set(host.split(/[.\-_]/));
    const found = [];
    for (const brand of Object.keys(BRANDS)) {
      if (isOfficialFor(brand, host)) continue;
      if (tokens.has(brand)) found.push(brand);
      else if (!GENERIC_BRANDS.has(brand) && brand.length >= 5 &&
               host.split("-").join("").includes(brand)) found.push(brand);
    }
    return found;
  }

  /* ================= scoring model (engines/common.py port) ============== */

  const SEVERITY_WEIGHT = { info: 0, low: 10, medium: 25, high: 45, critical: 100 };
  const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
  const DANGER_THRESHOLD = 70;
  const SUSPICIOUS_THRESHOLD = 30;

  class ScanResult {
    constructor(target) {
      this.target = target;
      this.verdict = "unknown";
      this.score = 0;
      this.findings = [];
      this.sources = [];
      this.extra = {};
    }
    add(severity, title, detail, category) {
      if (!(severity in SEVERITY_WEIGHT)) return;
      for (const f of this.findings) {
        if (f.title === title && f.detail === detail) return; // no exact duplicates
      }
      this.findings.push({ severity, title, detail: detail || "", category: category || "general" });
    }
    source(name, status, detail) {
      this.sources.push({ name, status, detail: detail || "" });
    }
    finalize(analysed = true) {
      this.findings.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
      let score = 0;
      for (const f of this.findings) score += SEVERITY_WEIGHT[f.severity];
      this.score = Math.min(100, score);
      if (this.findings.some((f) => f.severity === "critical") || this.score >= DANGER_THRESHOLD) {
        this.verdict = "dangerous";
      } else if (this.score >= SUSPICIOUS_THRESHOLD) {
        this.verdict = "suspicious";
      } else if (analysed) {
        this.verdict = "clean";
      } else {
        this.verdict = "unknown";
      }
      return this;
    }
  }

  /* ==================== URL scanner (url_scanner.py port) ================ */

  function cleanInput(raw) {
    let url = raw.trim().replace(/^[<"']+|[>"']+$/g, "");
    if (!/^[a-zA-Z][a-zA-Z0-9+.\-]*:/.test(url)) url = "http://" + url;
    return url;
  }

  function hasSensitive(url) {
    let low;
    try { low = decodeURIComponent(url).toLowerCase(); } catch (e) { low = url.toLowerCase(); }
    const tokens = new Set(low.split(/[^a-z0-9\-]+/));
    for (const word of SENSITIVE_WORDS) {
      if (tokens.has(word)) return word;
    }
    return "";
  }

  function heuristics(res, url, u, host, scheme, netloc) {
    const reg = registrableDomain(host);

    if (netloc.includes("@")) {
      res.add("high", "Credentials hidden in the address",
        `The “@” symbol masks the real destination: the browser will go to “${host}”, not to the text placed before it.`, "url");
    }

    if (isIpHost(host)) {
      res.add("high", "IP address instead of a domain name",
        "Legitimate sites use a domain name; a raw IP address often hosts booby-trapped pages.", "url");
    }

    if (host.startsWith("xn--") || host.includes(".xn--")) {
      const mixedScripts = _mixedScripts(host);
      res.add(mixedScripts ? "high" : "medium", "Internationalized domain (punycode)",
        mixedScripts
          ? "The domain mixes different alphabets: a visual impersonation technique."
          : "Check that this is not a visual imitation of a real domain.", "url");
    }

    const mentions = brandMentions(host);
    if (mentions.length) {
      res.add("high", `Possible impersonation of the brand “${mentions[0]}”`,
        `The name “${mentions[0]}” appears in “${host}”, but this is not an official ${mentions[0]} domain. The real site owner is “${reg}”.`, "impersonation");
    }

    const look = lookalikeBrand(host);
    if (look) {
      res.add("high", `Domain imitating “${look[1]}”`,
        `“${reg}” strongly resembles the official ${look[0]} domain (typosquatting).`, "impersonation");
    }

    const platform = platformOf(host);
    if (platform && ABUSED_HOSTING.has(platform)) {
      const sev = (mentions.length || look || hasSensitive(url)) ? "medium" : "low";
      res.add(sev, "Free hosting frequently abused",
        `The site is hosted on “${platform}”, a free service often used for short-lived phishing pages.`, "url");
    }

    if (URL_SHORTENERS.has(reg) || URL_SHORTENERS.has(host)) {
      res.add("low", "Shortened link",
        "The real destination is hidden behind a URL shortener.", "url");
    }

    const top = tld(host);
    if (SUSPICIOUS_TLDS.has(top)) {
      res.add("low", `Risky domain extension (.${top})`,
        `Domains in .${top} are very often used in malicious campaigns.`, "url");
    }

    const labels = host.split(".");
    if (labels.length >= 5) {
      res.add("low", "Unusual number of sub-domains",
        "A very long, nested domain name can hide the real site owner.", "url");
    }
    if ((reg.split("-").length - 1) >= 3 || host.length > 60) {
      res.add("low", "Unusually long or chopped domain name",
        "Automatically generated domains are typical of trap sites.", "url");
    }

    const port = u.port ? Number(u.port) : null;
    if (port && ![80, 443, 8080, 8443].includes(port)) {
      res.add("low", `Unusual network port (${port})`,
        "Consumer websites do not use this port.", "url");
    }

    const sensitive = hasSensitive(url);
    if (scheme === "http") {
      if (sensitive) {
        res.add("medium", "Sensitive page without encryption",
          "The page seems to ask for information but does not use HTTPS: the data travels in clear text.", "url");
      } else {
        res.add("low", "Unencrypted connection (HTTP)",
          "Communications with this site are not protected by HTTPS.", "url");
      }
    }
    if (sensitive && (mentions.length || look || isIpHost(host) ||
        (platform && ABUSED_HOSTING.has(platform)))) {
      res.add("medium", "Suspicious login or payment page",
        `The address contains words like “${sensitive}” on a non-official domain.`, "url");
    }

    const path = safeDecode(u.pathname).toLowerCase();
    const last = path.split("/").pop();
    const ext = last.includes(".") ? last.split(".").pop() : "";
    if (DANGEROUS_EXTENSIONS.has(ext) && !["com", "url"].includes(ext)) {
      res.add("medium", `Direct download of a .${ext} file`,
        "This link downloads a program or script that can run on your computer.", "download");
    }

    // open-redirect style query parameters (?url=..., ?next=..., ...)
    for (const [key, value] of u.searchParams.entries()) {
      const v = safeDecode(value);
      if (/^(https?:)?\/\//.test(v) && ["url", "u", "redirect", "redirect_uri", "next",
          "dest", "destination", "goto", "target", "link", "out", "r"].includes(key.toLowerCase())) {
        try {
          const tu = new URL(v.startsWith("http") ? v : "http:" + v);
          const targetHost = tu.hostname;
          if (targetHost && registrableDomain(targetHost) !== reg) {
            res.add("low", "Redirection to another site",
              `The link automatically forwards to “${targetHost}”.`, "url");
          }
        } catch (e) { /* not parseable */ }
        break;
      }
    }

    if (u.pathname.slice(1).includes("//")) {
      res.add("low", "Obfuscated address path",
        "The “//” in the path is used to trick the reading of the address.", "url");
    }

    if ((url.match(/%/g) || []).length > 12) {
      res.add("low", "Heavily encoded address",
        "Many encoded characters make the address unreadable.", "url");
    }
  }

  function safeDecode(s) {
    try { return decodeURIComponent(s); } catch (e) { return s; }
  }

  function _mixedScripts(host) {
    const scripts = new Set();
    for (const ch of safeDecode(host)) {
      if (" .-".includes(ch) || /[0-9]/.test(ch)) continue;
      const code = ch.codePointAt(0);
      if (code >= 0x400 && code <= 0x4FF) scripts.add("CYRILLIC");
      else if (code >= 0x370 && code <= 0x3FF) scripts.add("GREEK");
      else if (code >= 0x41 && code <= 0x7A) scripts.add("LATIN");
      else scripts.add("OTHER");
    }
    return scripts.size > 1 || scripts.has("CYRILLIC") || scripts.has("GREEK");
  }

  // The online part of the desktop engine (OpenPhish, Google Safe Browsing,
  // VirusTotal, URLhaus) needs API keys / the local app: reported as skipped.
  function skippedSources(res) {
    res.source("OpenPhish feed", "skipped", "available in the desktop app");
    res.source("Google Safe Browsing", "skipped", "API key configured in the app");
    res.source("VirusTotal", "skipped", "API key configured in the app");
    res.source("URLhaus", "skipped", "API key configured in the app");
  }

  function scanUrl(rawUrl) {
    const url = cleanInput(rawUrl);
    const res = new ScanResult(url);
    let u, host, scheme, netloc;
    try {
      u = new URL(url);
      host = (u.hostname || "").toLowerCase().replace(/\.$/, "");
      scheme = u.protocol.replace(":", "").toLowerCase();
      netloc = url.split("/")[2] || "";
    } catch (e) {
      res.add("medium", "Malformed address",
        "The address does not follow the format of a valid URL.");
      res.source("Heuristic analysis", "ok");
      return res.finalize(false);
    }

    res.extra = { host, scheme };

    if (scheme === "javascript" || scheme === "vbscript") {
      res.add("high", "Link containing code",
        "A “javascript:” link executes code instead of opening a page.", "url");
      res.source("Heuristic analysis", "ok");
      return res.finalize();
    }
    if (scheme === "data") {
      res.add("high", "Page hidden inside the link (data:)",
        "“data:” links embed a whole page, a technique used to bypass anti-phishing filters.", "url");
      res.source("Heuristic analysis", "ok");
      return res.finalize();
    }
    if (!["http", "https"].includes(scheme) || !host ||
        (!host.includes(".") && !isIpHost(host))) {
      res.add("info", "Address cannot be checked",
        "Only web addresses (http/https) with a domain name are analysed.");
      res.source("Heuristic analysis", "skipped", "non-web scheme");
      return res.finalize(false);
    }

    heuristics(res, url, u, host, scheme, netloc);
    res.source("Heuristic analysis", "ok", "CyberWitch local rules");
    skippedSources(res);

    const reputable = isReputable(host);
    res.extra.reputable = reputable;
    res.finalize();
    if (reputable && res.verdict !== "clean" &&
        !res.findings.some((f) => f.category === "intel" && ["high", "critical"].includes(f.severity))) {
      for (const f of res.findings) {
        if (["low", "medium"].includes(f.severity) && f.category !== "intel") f.severity = "info";
      }
      res.finalize();
    }
    if (reputable && res.verdict === "clean") {
      res.add("info", "Reputable domain",
        `${registrableDomain(host)} is a well-known domain.`);
    }
    return res;
  }

  /* ============================== demo UI ================================ */

  const STRINGS = {
    en: {
      demo_kicker: "Live demo", demo_title: "Try the witch's Website Protection",
      demo_lead: "This scanner runs the real CyberWitch detection rules — ported from the desktop app — right in your browser. No address leaves this page.",
      check_title: "Check an address",
      check_sub: "Paste a link received by message, e-mail or found on a social network — the same heuristics as the app run here: HTTPS, risky TLDs, IP hosts, look-alike domains, phishing keywords, risk scoring.",
      dash_title: "Live dashboard",
      dash_sub: "Counters update with every scan, like the app's statistics.",
      log_sub: "Each check and every blocked address lands here.",
      protection: "Website Protection", protection_on: "Protection active",
      protection_on_text: "Every thing is safe! Dangerous addresses are blocked.", protection_off: "Protection paused",
      protection_off_text: "Addresses are still analysed, but nothing is blocked.",
      warn_suspicious: "Warn on suspicious sites (like the desktop setting)",
      check: "Check", quick: "Quick test:", quick_safe: "Safe URL", quick_susp: "Suspicious URL", quick_phish: "Phishing URL",
      placeholder: "https://example.com/login",
      checking: "The witch consults her grimoires… (heuristics, threat feeds, online services)",
      empty: "Paste an address to check.", scanned: "URLs scanned", blocked: "Dangerous blocked",
      suspicious: "Suspicious", clean: "Clean", log: "Scan activity",
      log_empty: "No scan yet — try a quick-test button.",
      blocked_note: "Blocked by CyberWitch", passed_note: "Analysed — nothing blocked (protection off)",
      clean_note: "No threat detected", ignored_note: "You continued anyway — the witch disapproves.",
      msg_dangerous: "This site shows signs of phishing or malware. Do not visit it and never enter any information.",
      msg_suspicious: "This site shows suspicious signs. Check the address carefully before entering any information.",
      msg_clean: "No threat indicator was found by the checks below. Stay alert: no analysis is foolproof.",
      msg_unknown: "This address could not be analysed.",
      findings: "What the witch found:", sources: "Checks performed:",
      badge_danger: "Danger", badge_warning: "Warning",
      block_title: "A haunted website detected!", block_susp_title: "A suspicious path in the woods!",
      block_lead: "This site shows signs of phishing. Do not share your personal information.",
      block_susp_lead: "This site shows suspicious signs. Check the address carefully before entering any information.",
      blocked_label: "Blocked address", back: "Back to safety",
      proceed: "Continue anyway (not recommended)",
      confirm: "The witch strongly advises against this site.\n\nNever enter a password or bank details. Continue anyway?",
      foot: "Checked by the CyberWitch detection rules in your browser · You browse. We protect. · Made by Fatima-Zahra El Mahjour (FZ-EL-MAHJOUR)",
      paused_scan: "Protection is paused — enable it to block dangerous sites.",
    },
    fr: {
      demo_kicker: "Démo en direct", demo_title: "Essayez la protection des sites de la sorcière",
      demo_lead: "Ce scanner exécute les vraies règles de détection de CyberWitch — portées depuis l'application — directement dans votre navigateur. Aucune adresse ne quitte cette page.",
      check_title: "Vérifier une adresse",
      check_sub: "Collez un lien reçu par message, e-mail ou trouvé sur un réseau social — les mêmes heuristiques que l'application tournent ici : HTTPS, extensions à risque, adresses IP, domaines sosies, mots-clés de phishing, score de risque.",
      dash_title: "Tableau de bord en direct",
      dash_sub: "Les compteurs se mettent à jour à chaque analyse, comme les statistiques de l'application.",
      log_sub: "Chaque vérification et chaque adresse bloquée arrive ici.",
      protection: "Protection des sites web", protection_on: "Protection active",
      protection_on_text: "Tout est en sécurité ! Les adresses dangereuses sont bloquées.", protection_off: "Protection en pause",
      protection_off_text: "Les adresses sont encore analysées, mais rien n'est bloqué.",
      warn_suspicious: "Avertir pour les sites suspects (comme dans l'application)",
      check: "Vérifier", quick: "Test rapide :", quick_safe: "URL sûre", quick_susp: "URL suspecte", quick_phish: "URL de phishing",
      placeholder: "https://exemple.com/connexion",
      checking: "La sorcière consulte ses grimoires… (heuristiques, flux de menaces, services en ligne)",
      empty: "Saisissez une adresse à vérifier.", scanned: "URL analysées", blocked: "Dangereuses bloquées",
      suspicious: "Suspectes", clean: "Saines", log: "Journal d'activité",
      log_empty: "Aucune analyse pour l'instant — essayez un bouton de test.",
      blocked_note: "Bloquée par CyberWitch", passed_note: "Analysée — rien de bloqué (protection désactivée)",
      clean_note: "Aucune menace détectée", ignored_note: "Vous avez continué quand même — la sorcière désapprouve.",
      msg_dangerous: "Ce site présente des signes de phishing ou de logiciel malveillant. Évitez de le visiter et ne saisissez aucune information.",
      msg_suspicious: "Ce site présente des signes suspects. Vérifiez soigneusement l'adresse avant de saisir la moindre information.",
      msg_clean: "Aucun indicateur de menace n'a été trouvé par les vérifications ci-dessous. Restez attentif : aucune analyse n'est infaillible.",
      msg_unknown: "Cette adresse n'a pas pu être analysée.",
      findings: "Ce que la sorcière a trouvé :", sources: "Vérifications effectuées :",
      badge_danger: "Danger", badge_warning: "Attention",
      block_title: "A haunted website detected!", block_susp_title: "A suspicious path in the woods!",
      block_lead: "Ce site présente des signes de phishing. Évite de communiquer tes informations personnelles.",
      block_susp_lead: "Ce site présente des signes suspects. Vérifie soigneusement l'adresse avant de saisir la moindre information.",
      blocked_label: "Adresse bloquée", back: "Retour à la sécurité",
      proceed: "Continuer quand même (déconseillé)",
      confirm: "La sorcière te déconseille fortement ce site.\n\nNe saisis jamais de mot de passe ni de coordonnées bancaires. Continuer quand même ?",
      foot: "Vérifié par les règles de détection CyberWitch dans votre navigateur · You browse. We protect. · Créé par Fatima-Zahra El Mahjour (FZ-EL-MAHJOUR)",
      paused_scan: "La protection est en pause — activez-la pour bloquer les sites dangereux.",
    },
  };
  const VERDICT_LABELS = {
    en: { dangerous: "Dangerous", suspicious: "Suspicious", clean: "No threat detected", unknown: "Cannot be checked" },
    fr: { dangerous: "Dangereux", suspicious: "Suspect", clean: "Aucune menace détectée", unknown: "Non vérifiable" },
  };

  let lang = "en";
  let t = STRINGS.en;
  const state = { protection: true, warnSuspicious: true, scans: 0, dangerous: 0, suspicious: 0, clean: 0, log: [] };

  const $ = (sel, root) => (root || document).querySelector(sel);
  const el = (id) => document.getElementById(id);

  function esc(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  /* ------------------------------------------------ quick-test samples */
  const SAMPLES = {
    // Reputable domain -> downgraded findings + "Reputable domain" info.
    safe: "https://www.wikipedia.org/wiki/Phishing",
    // login/account page over plain HTTP on a risky .site TLD: 25 + 10 = 35 -> suspicious.
    susp: "http://login.example-shop.site/account",
    // Typosquat of paypal ("paypa1" -> "paypal"), sensitive words over HTTP:
    // 45 + 25 + 25 = 95 -> dangerous, blocked by the shield.
    phish: "http://paypa1.com/verify/account",
  };

  /* --------------------------------------------------------- scan flow */
  function runCheck(url) {
    url = (url || el("cw-input").value || "").trim();
    if (!url) { setStatus(t.empty); return; }
    el("cw-input").value = url;
    el("cw-go").disabled = true;
    setStatus(t.checking);
    const started = Date.now();
    // small delay so the "grimoires" line is visible, like the async desktop scan
    setTimeout(() => {
      let res;
      try { res = scanUrl(url); } catch (e) {
        el("cw-go").disabled = false;
        setStatus("Error: " + e.message);
        return;
      }
      el("cw-go").disabled = false;
      setStatus("");
      const blocked = state.protection && (res.verdict === "dangerous" ||
        (res.verdict === "suspicious" && state.warnSuspicious));
      recordScan(res, blocked);
      showVerdict(res);
      if (blocked) showBlock(res);
      else if (!state.protection && (res.verdict === "dangerous" || res.verdict === "suspicious")) {
        setStatus(t.paused_scan);
      }
    }, 450 + Math.random() * 350);
  }

  function recordScan(res, blocked) {
    state.scans++;
    if (res.verdict === "dangerous") state.dangerous++;
    else if (res.verdict === "suspicious") state.suspicious++;
    else if (res.verdict === "clean") state.clean++;
    state.log.unshift({
      at: new Date(), verdict: res.verdict, url: res.target,
      note: blocked ? t.blocked_note
        : res.verdict === "clean" ? t.clean_note
        : t.passed_note,
    });
    if (state.log.length > 40) state.log.pop();
    renderCounters();
    renderLog();
  }

  /* ------------------------------------------------------- rendering */
  function setStatus(text) { el("cw-status").textContent = text; }

  function messageFor(verdict) {
    return { dangerous: t.msg_dangerous, suspicious: t.msg_suspicious,
             clean: t.msg_clean, unknown: t.msg_unknown }[verdict] || "";
  }

  function showVerdict(res) {
    const panel = el("cw-verdict");
    const label = VERDICT_LABELS[lang][res.verdict] || res.verdict;
    const reasons = res.findings.filter((f) => f.severity !== "info");
    panel.innerHTML = `
      <div class="cw-verdict-top">
        <span class="cw-pill ${esc(res.verdict)}">${esc(label)}</span>
        <span class="cw-score">${res.score}/100</span>
        <code style="color:var(--cw-dim);font-size:.8rem;overflow-wrap:anywhere">${esc(res.target)}</code>
      </div>
      <div class="cw-bar-gauge" role="progressbar" aria-valuenow="${res.score}" aria-valuemin="0" aria-valuemax="100"><div></div></div>
      <p class="cw-message">${esc(messageFor(res.verdict))}</p>
      ${reasons.length ? `<p class="cw-status-line" style="color:var(--cw-muted)">${esc(t.findings)}</p>
      <ul class="cw-findings">${reasons.map((f) => `
        <li><span class="cw-sev ${f.severity}"></span>
          <div><strong>${esc(f.title)}</strong><small>${esc(f.detail)}</small></div></li>`).join("")}
      </ul>` : ""}
      <p class="cw-status-line" style="color:var(--cw-muted);margin-top:14px">${esc(t.sources)}</p>
      <div class="cw-sources">${res.sources.map((s) =>
        `<span class="cw-source ${s.status === "hit" ? "hit" : s.status === "ok" ? "ok" : ""}">${esc(s.name)} · ${esc(s.status)}</span>`).join("")}</div>`;
    requestAnimationFrame(() => {
      const bar = panel.querySelector(".cw-bar-gauge > div");
      if (bar) bar.style.width = res.score + "%";
    });
  }

  function renderCounters() {
    el("cw-c-scans").textContent = state.scans;
    el("cw-c-danger").textContent = state.dangerous;
    el("cw-c-susp").textContent = state.suspicious;
    el("cw-c-clean").textContent = state.clean;
  }

  function renderLog() {
    const list = el("cw-log");
    if (!state.log.length) {
      list.innerHTML = `<li style="grid-template-columns:1fr;color:var(--cw-dim)">${esc(t.log_empty)}</li>`;
      return;
    }
    list.innerHTML = state.log.map((entry) => `
      <li>
        <time>${entry.at.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })}</time>
        <span class="cw-pill ${entry.verdict}">${esc(VERDICT_LABELS[lang][entry.verdict] || entry.verdict)}</span>
        <code>${esc(entry.url)}</code>
        <span class="note">${esc(entry.note)}</span>
      </li>`).join("");
  }

  /* ------------------------------------------------- protection toggle */
  function renderProtection() {
    const box = el("cw-protection");
    box.classList.toggle("on", state.protection);
    box.classList.toggle("off", !state.protection);
    el("cw-toggle").checked = state.protection;
    el("cw-state").textContent = state.protection ? t.protection_on : t.protection_off;
    el("cw-protection-text").textContent = state.protection ? t.protection_on_text : t.protection_off_text;
  }

  /* ------------------------------------------------------ block overlay */
  function showBlock(res) {
    const overlay = el("cw-overlay");
    const suspicious = res.verdict === "suspicious";
    const block = el("cw-block");
    block.classList.toggle("suspicious", suspicious);
    el("cw-block-badge").textContent = suspicious ? t.badge_warning : t.badge_danger;
    el("cw-block-title").textContent = suspicious ? t.block_susp_title : t.block_title;
    el("cw-block-lead").textContent = suspicious ? t.block_susp_lead : t.block_lead;
    el("cw-block-host-label").textContent = t.blocked_label;
    el("cw-block-host").textContent = res.target;
    el("cw-block-score").textContent = `${VERDICT_LABELS[lang][res.verdict]} · ${res.score}/100`;
    const reasons = res.findings.filter((f) => f.severity !== "info").slice(0, 5);
    el("cw-block-reasons").innerHTML = reasons.map((f) => `
      <li><strong>${esc(f.title)}</strong><small>${esc(f.detail)}</small></li>`).join("");
    el("cw-block-back").textContent = t.back;
    el("cw-block-proceed").textContent = t.proceed;
    el("cw-block-foot").textContent = t.foot;
    overlay.hidden = false;
    el("cw-block-back").focus();
  }

  function hideBlock(ignored) {
    el("cw-overlay").hidden = true;
    if (ignored && state.log[0]) {
      state.log[0].note = t.ignored_note;
      renderLog();
    }
  }

  /* ------------------------------------------------------------- i18n */
  function setLang(code) {
    lang = code === "fr" ? "fr" : "en";
    t = STRINGS[lang];
    document.querySelectorAll("[data-cw-i18n]").forEach((n) => {
      const key = n.dataset.cwI18n;
      if (STRINGS.en[key]) n.textContent = lang === "fr" && STRINGS.fr[key] ? STRINGS.fr[key] : STRINGS.en[key];
    });
    el("cw-input").placeholder = t.placeholder;
    renderProtection();
    renderCounters();
    renderLog();
    const verdict = el("cw-verdict");
    if (verdict.dataset.last) {
      try { showVerdict(scanUrl(verdict.dataset.last)); } catch (e) { /* ignore */ }
    }
  }

  // the landing page's own language switcher drives this demo too
  document.addEventListener("click", (e) => {
    const b = e.target.closest(".lang button");
    if (b) setTimeout(() => setLang(document.documentElement.lang), 0);
  });

  /* ------------------------------------------------------------ start */
  function init() {
    el("cw-toggle").addEventListener("change", (e) => {
      state.protection = e.target.checked;
      renderProtection();
    });
    el("cw-warn-suspicious").addEventListener("change", (e) => {
      state.warnSuspicious = e.target.checked;
    });
    el("cw-go").addEventListener("click", () => runCheck());
    el("cw-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") runCheck();
    });
    el("cw-block-back").addEventListener("click", () => hideBlock(false));
    el("cw-block-proceed").addEventListener("click", () => {
      if (window.confirm(t.confirm)) hideBlock(true);
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !el("cw-overlay").hidden) hideBlock(false);
    });
    for (const [key, url] of Object.entries(SAMPLES)) {
      el("cw-sample-" + key).addEventListener("click", () => runCheck(url));
    }
    // remember the last checked URL for language re-rendering
    const originalShow = showVerdict;
    showVerdict = function (res) { el("cw-verdict").dataset.last = res.target; originalShow(res); };

    let saved = null;
    try { saved = localStorage.getItem("cw-lang"); } catch (e) { /* private mode */ }
    setLang(saved || document.documentElement.lang || "en");
    renderCounters();
    renderLog();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
