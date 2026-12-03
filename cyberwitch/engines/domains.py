"""Domain knowledge shared by the URL, phishing and breach engines."""
from __future__ import annotations

import ipaddress
import re

# Second-level public suffixes (subset of the Public Suffix List that matters
# for the regions CyberWitch targets). "a.b.co.uk" -> registrable "b.co.uk".
MULTI_PART_SUFFIXES = {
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
}

# Hosting / dynamic-DNS platforms: each sub-domain belongs to a different
# person, so they are treated as public suffixes.
PLATFORM_SUFFIXES = {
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
}

# Free hosting frequently abused for phishing kits (subset of the above).
ABUSED_HOSTING = {
    "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "vercel.app", "netlify.app",
    "glitch.me", "repl.co", "replit.app", "weebly.com", "wixsite.com", "000webhostapp.com",
    "webflow.io", "framer.app", "godaddysites.com", "r2.dev", "ngrok.io", "ngrok-free.app",
    "ngrok.app", "trycloudflare.com", "duckdns.org", "ddns.net", "hopto.org", "serveo.net",
    "loca.lt", "surge.sh", "ipfs.io", "ipfs.dweb.link", "on.fleek.co", "square.site",
    "mystrikingly.com", "carrd.co", "s3.amazonaws.com", "github.io", "blogspot.com",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "t.ly", "s.id", "v.gd", "lnkd.in",
    "bl.ink", "short.io", "qrco.de", "urlz.fr", "shorturl.asia", "x.gd", "u.to", "clck.ru",
}

# TLDs heavily over-represented in phishing/malware (Spamhaus / Interisle reports).
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link",
    "rest", "cam", "icu", "sbs", "cfd", "lol", "quest", "support", "buzz", "monster",
    "bond", "cyou", "beauty", "hair", "skin", "makeup", "boats", "autos", "yachts",
    "mom", "pw", "su", "loan", "win", "bid", "date", "racing", "review", "country",
    "kim", "men", "party", "stream", "download", "gdn", "fit", "life", "live", "online",
    "site", "website", "space", "store", "shop", "fun", "vip", "asia", "today",
}

FREE_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "outlook.fr", "hotmail.com", "hotmail.fr",
    "live.com", "live.fr", "msn.com", "yahoo.com", "yahoo.fr", "ymail.com", "aol.com",
    "gmx.com", "gmx.fr", "gmx.de", "proton.me", "protonmail.com", "icloud.com", "me.com",
    "mail.com", "laposte.net", "orange.fr", "free.fr", "sfr.fr", "wanadoo.fr",
    "yandex.com", "yandex.ru", "mail.ru", "zoho.com", "tutanota.com", "menara.ma",
}

# Brand -> official registrable domains. Used to detect impersonation.
BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me", "paypalobjects.com", "paypal.fr"},
    "apple": {"apple.com", "icloud.com", "apple.fr", "me.com", "mzstatic.com"},
    "icloud": {"icloud.com", "apple.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "office.com",
                  "office365.com", "outlook.com", "windows.net", "azure.com", "msn.com",
                  "bing.com", "onedrive.com", "microsoft.fr", "skype.com",
                  "xbox.com", "msauth.net", "msftauth.net", "windowsupdate.com"},
    "office365": {"office.com", "office365.com", "microsoft.com", "microsoftonline.com"},
    "outlook": {"outlook.com", "live.com", "office.com", "microsoft.com", "outlook.fr"},
    "onedrive": {"onedrive.com", "live.com", "microsoft.com"},
    "amazon": {"amazon.com", "amazon.fr", "amazon.co.uk", "amazon.de", "amazon.es",
               "amazon.it", "amazon.ca", "amazon.com.br", "amazonaws.com", "amazon.ae",
               "media-amazon.com", "amazon.sa", "amazon.eg", "aws.amazon.com", "a2z.com"},
    "google": {"google.com", "google.fr", "google.co.uk", "google.de", "google.es",
               "google.ma", "google.dz", "google.tn", "googleapis.com", "gstatic.com",
               "googleusercontent.com", "gmail.com", "youtube.com", "goo.gl", "g.co",
               "googlemail.com", "google.ca", "google.be", "google.ch", "withgoogle.com",
               "googledrive.com", "googlesyndication.com", "googletagmanager.com",
               "doubleclick.net"},
    "gmail": {"gmail.com", "google.com", "googlemail.com"},
    "facebook": {"facebook.com", "fb.com", "fbcdn.net", "facebook.net", "fb.me", "meta.com",
                 "messenger.com"},
    "instagram": {"instagram.com", "cdninstagram.com", "facebook.com", "meta.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net", "wa.me", "facebook.com", "meta.com"},
    "netflix": {"netflix.com", "nflxext.com", "nflximg.net", "nflxvideo.net", "nflxso.net"},
    "linkedin": {"linkedin.com", "licdn.com", "lnkd.in"},
    "twitter": {"twitter.com", "x.com", "twimg.com", "t.co"},
    "tiktok": {"tiktok.com", "tiktokcdn.com", "tiktokv.com", "byteoversea.com"},
    "snapchat": {"snapchat.com", "snap.com", "sc-cdn.net"},
    "discord": {"discord.com", "discord.gg", "discordapp.com", "discordapp.net",
                "discord.media"},
    "steam": {"steampowered.com", "steamcommunity.com", "steamstatic.com",
              "steamgames.com", "steamusercontent.com"},
    "spotify": {"spotify.com", "scdn.co", "spotifycdn.com"},
    "yahoo": {"yahoo.com", "yahoo.fr", "yimg.com", "ymail.com"},
    "adobe": {"adobe.com", "adobelogin.com", "typekit.net", "adobe.io"},
    "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com", "dropboxusercontent.com", "db.tt"},
    "wetransfer": {"wetransfer.com", "we.tl"},
    "dhl": {"dhl.com", "dhl.fr", "dhl.de", "dhl.ma", "dhlparcel.fr"},
    "fedex": {"fedex.com"},
    "laposte": {"laposte.fr", "laposte.net", "labanquepostale.fr"},
    "colissimo": {"colissimo.fr", "laposte.fr"},
    "chronopost": {"chronopost.fr"},
    "ameli": {"ameli.fr"},
    "impots": {"impots.gouv.fr"},
    "antai": {"antai.gouv.fr"},
    "bnpparibas": {"bnpparibas", "bnpparibas.com", "bnpparibas.fr", "mabanque.bnpparibas"},
    "creditagricole": {"credit-agricole.fr", "credit-agricole.com", "ca-paris.fr"},
    "societegenerale": {"societegenerale.fr", "societegenerale.com", "particuliers.sg.fr"},
    "labanquepostale": {"labanquepostale.fr"},
    "boursorama": {"boursorama.com", "boursorama-banque.com"},
    "revolut": {"revolut.com"},
    "binance": {"binance.com", "binance.us", "bnbstatic.com"},
    "coinbase": {"coinbase.com"},
    "metamask": {"metamask.io"},
    "attijariwafa": {"attijariwafabank.com", "attijarinet.com"},
    "cihbank": {"cihbank.ma"},
    "barid": {"barid.ma", "poste.ma", "albaridbank.ma"},
    "ebay": {"ebay.com", "ebay.fr", "ebay.co.uk", "ebaystatic.com"},
    "airbnb": {"airbnb.com", "airbnb.fr"},
    "booking": {"booking.com", "bstatic.com"},
    "orange": {"orange.fr", "orange.com", "orange.ma", "orange.tn", "orange-business.com"},
}

# Labels short or generic enough that plain-substring matching would be noisy.
GENERIC_BRANDS = {"apple", "orange", "booking", "steam", "outlook", "barid", "ameli", "antai"}

# Widely used, reputable registrable domains. A URL on these domains is only
# flagged if a threat feed lists the exact URL (they can host user content).
TOP_DOMAINS = {
    d for ds in BRANDS.values() for d in ds if "." in d
} | {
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
}

DANGEROUS_EXTENSIONS = {
    "exe", "scr", "pif", "com", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "hta", "msi", "msp", "cpl", "jar", "ps1", "psm1", "lnk", "reg", "dll", "sys", "inf",
    "apk", "app", "gadget", "msc", "url", "iso", "img", "vhd", "vhdx", "appx", "msix",
    "appinstaller", "chm", "xll", "one", "library-ms", "settingcontent-ms", "sct", "wsc",
}
DOCUMENT_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "odt", "ods", "jpg",
    "jpeg", "png", "gif", "bmp", "mp3", "mp4", "avi", "mkv", "csv", "html", "htm", "zip",
}

_IPV4_LOOSE = re.compile(r"^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$", re.I)


def is_ip_host(host: str) -> bool:
    """True for IPv4, IPv6 and obfuscated numeric hosts (decimal / hex)."""
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    return bool(_IPV4_LOOSE.match(h)) and not h.isalpha()


def registrable_domain(host: str) -> str:
    """Return the registrable domain (eTLD+1) of *host*, e.g. a.b.example.co.uk -> example.co.uk."""
    host = host.lower().strip(".").strip("[]")
    if not host or is_ip_host(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    for size in (3, 2):  # platform suffixes may have 2 or 3 labels (s3.amazonaws.com)
        suffix = ".".join(labels[-size:])
        if suffix in PLATFORM_SUFFIXES and len(labels) > size:
            return ".".join(labels[-(size + 1):])
    last2 = ".".join(labels[-2:])
    if last2 in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return last2


def platform_of(host: str) -> str | None:
    """Return the hosting platform suffix (e.g. 'pages.dev') if host is on one."""
    host = host.lower()
    for suffix in PLATFORM_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            return suffix
    return None


def domain_label(domain: str) -> str:
    """'paypal-secure.co.uk' -> 'paypal-secure' (registrable label without suffix)."""
    reg = registrable_domain(domain)
    labels = reg.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return labels[-3]
    platform = platform_of(reg)
    if platform:
        return reg[: -len(platform) - 1]
    return labels[0]


def tld(host: str) -> str:
    return host.rsplit(".", 1)[-1].lower() if "." in host else ""


def is_official_for(brand: str, host: str) -> bool:
    host = host.lower()
    reg = registrable_domain(host)
    official = BRANDS.get(brand, set())
    if reg in official or host in official:
        return True
    if platform_of(host):
        # user content on a shared platform (bucket.s3.amazonaws.com) is never official
        return False
    # brand TLDs such as ".bnpparibas" and official sub-domains
    return any(host.endswith("." + o) for o in official)


def is_reputable(host: str) -> bool:
    reg = registrable_domain(host)
    return reg in TOP_DOMAINS or host in TOP_DOMAINS


HOMOGLYPHS = [
    ("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"),
    ("5", "s"), ("7", "t"), ("8", "b"), ("$", "s"), ("@", "a"), ("!", "i"), ("|", "l"),
]


def deconfuse(label: str) -> str:
    out = label.lower()
    for src, dst in HOMOGLYPHS:
        out = out.replace(src, dst)
    return out


def levenshtein(a: str, b: str, limit: int = 3) -> int:
    """Edit distance with early exit when it exceeds *limit*."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        best = cur[0]
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            best = min(best, cur[j])
        if best > limit:
            return limit + 1
        prev = cur
    return prev[-1]


def official_labels() -> dict[str, str]:
    """Map 'paypal' -> brand 'paypal', 'steamcommunity' -> 'steam', ... (registrable labels)."""
    out: dict[str, str] = {}
    for brand, domains in BRANDS.items():
        for d in domains:
            if "." not in d:
                continue
            out.setdefault(domain_label(d), brand)
    return out


OFFICIAL_LABELS = official_labels()


def lookalike_brand(host: str) -> tuple[str, str] | None:
    """Detect typosquatting: return (brand, official_label) if host imitates a brand domain.

    Examples: paypa1.com, rnicrosoft.com, gooogle.com, arnazon.fr.
    """
    label = domain_label(host)
    if not label or len(label) < 4:
        return None
    for brand in BRANDS:
        if is_official_for(brand, host):
            return None
    clean = deconfuse(label)
    for official, brand in OFFICIAL_LABELS.items():
        if len(official) < 5 or label == official:
            continue
        if clean == official:
            return brand, official
        if len(official) >= 6 and brand not in GENERIC_BRANDS:
            limit = 1 if len(official) <= 7 else 2
            if abs(len(label) - len(official)) <= limit and \
                    levenshtein(label, official, limit) <= limit:
                return brand, official
    return None


def brand_mentions(host: str) -> list[str]:
    """Brands whose name appears in *host* while host is not an official domain."""
    host = host.lower()
    tokens = set(re.split(r"[.\-_]", host))
    found = []
    for brand in BRANDS:
        if is_official_for(brand, host):
            continue
        if brand in tokens:
            found.append(brand)
        elif brand not in GENERIC_BRANDS and len(brand) >= 5 and brand in host.replace("-", ""):
            found.append(brand)
    return found
