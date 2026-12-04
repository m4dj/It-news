import os
import re
import html
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher
from zoneinfo import ZoneInfo

import feedparser
import requests

# --- NASTAVITVE ---
DAYS_BACK = 7
OUTPUT_DIR = "dist"
OUTPUT_FILE = os.path.join(OUTPUT_DIR, "index.html")
LOCAL_TZ = ZoneInfo("Europe/Ljubljana")

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
}

COMMON_DEAL_EXCLUDE = [
    "black friday", "cyber monday", "prime day", "save $", "save up to",
    "price drop", "best deals", "gift guide", "giveaway", "discount code",
    "promo code", "cheapest", "best cases", "hands-on review", "apple tv+",
    "season 2", "trailer", "box office"
]

# Seznam vseh virov (kategorije: critical, malware, darkweb, windows, m365, entra, cyber, software, android, iphone)
FEEDS = [
    # 🔴 Kritična opozorila & uradni viri
    {"name": "SI-CERT", "url": "https://www.cert.si/feed/", "category": "critical", "priority": 10, "max_items": 15},
    {"name": "CISA Advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml", "category": "critical", "priority": 9, "max_items": 15},
    {"name": "MSRC Blog", "url": "https://msrc.microsoft.com/blog/feed", "category": "critical", "priority": 9, "max_items": 10},
    {"name": "MSRC Updates", "url": "https://api.msrc.microsoft.com/update-guide/rss", "category": "critical", "priority": 7, "max_items": 15},
    {"name": "ZDI Advisories", "url": "https://www.zerodayinitiative.com/rss/published", "category": "critical", "priority": 7, "max_items": 12},
    {"name": "Google TAG", "url": "https://blog.google/threat-analysis-group/rss/", "category": "critical", "priority": 9, "max_items": 10},

    # 🦠 Virus, Malware, Social Apps & Prevare
    {"name": "ESET WeLiveSecurity", "url": "https://www.welivesecurity.com/en/rss/feed/", "category": "malware", "priority": 9, "max_items": 15},
    {"name": "Malwarebytes Labs", "url": "https://www.malwarebytes.com/blog/feed/index.xml", "category": "malware", "priority": 9, "max_items": 15},
    {"name": "Sophos Threat Research", "url": "https://news.sophos.com/en-us/category/threat-research/feed/", "category": "malware", "priority": 8, "max_items": 12},
    {"name": "Check Point Research", "url": "https://research.checkpoint.com/feed/", "category": "malware", "priority": 8, "max_items": 12},
    {"name": "Kaspersky Securelist", "url": "https://securelist.com/feed/", "category": "malware", "priority": 8, "max_items": 12},

    # 🕵️ Darkweb, Uhajanje podatkov & Breaches
    {"name": "Have I Been Pwned", "url": "https://feeds.feedburner.com/HaveIBeenPwnedLatestBreaches", "category": "darkweb", "priority": 10, "max_items": 12},
    {"name": "DataBreaches.net", "url": "https://www.databreaches.net/feed/", "category": "darkweb", "priority": 9, "max_items": 18},
    {"name": "HackRead", "url": "https://www.hackread.com/feed/", "category": "darkweb", "priority": 8, "max_items": 18},

    # 🛡️ Cyber Security novice & analize
    {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/", "category": "cyber", "priority": 10, "max_items": 25},
    {"name": "The Hacker News", "url": "https://thehackernews.com/feeds/posts/default", "category": "cyber", "priority": 10, "max_items": 25},
    {"name": "SANS ISC", "url": "https://isc.sans.edu/rssfeed_full.xml", "category": "cyber", "priority": 9, "max_items": 15},
    {"name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/", "category": "cyber", "priority": 9, "max_items": 10},
    {"name": "SecurityWeek", "url": "https://www.securityweek.com/feed/", "category": "cyber", "priority": 8, "max_items": 20},
    {"name": "Dark Reading", "url": "https://www.darkreading.com/rss.xml", "category": "cyber", "priority": 7, "max_items": 15},
    {"name": "The Register Sec", "url": "https://www.theregister.com/security/headlines.atom", "category": "cyber", "priority": 8, "max_items": 15},
    {"name": "Ars Technica Sec", "url": "https://feeds.arstechnica.com/arstechnica/security", "category": "cyber", "priority": 8, "max_items": 15},
    {"name": "Cisco Talos", "url": "https://blog.talosintelligence.com/rss/", "category": "cyber", "priority": 7, "max_items": 10},
    {"name": "Google Security", "url": "https://blog.google/technology/safety-security/rss/", "category": "cyber", "priority": 8, "max_items": 12},
    {"name": "Microsoft Security", "url": "https://www.microsoft.com/en-us/security/blog/feed/", "category": "cyber", "priority": 8, "max_items": 12},

    # 🪟 Windows & Windows 11 Patching (združeno)
    {"name": "AskWoody", "url": "https://www.askwoody.com/feed/", "category": "windows", "priority": 10, "max_items": 15},
    {"name": "Windows Latest", "url": "https://www.windowslatest.com/feed/", "category": "windows", "priority": 9, "max_items": 20},
    {"name": "Neowin MS", "url": "https://www.neowin.net/news/rss/microsoft/", "category": "windows", "priority": 8, "max_items": 20},
    {
        "name": "Windows Central",
        "url": "https://www.windowscentral.com/feeds.xml",
        "category": "windows",
        "priority": 7,
        "max_items": 15,
        "exclude_keywords": COMMON_DEAL_EXCLUDE
    },
    {
        "name": "MakeUseOf Win",
        "url": "https://www.makeuseof.com/feed/category/windows/",
        "category": "windows",
        "priority": 6,
        "max_items": 15,
        "exclude_keywords": COMMON_DEAL_EXCLUDE
    },
    {
        "name": "HWUpgrade (IT)",
        "url": "http://feeds.hwupgrade.it/rss_hwup.xml",
        "category": "windows",
        "priority": 6,
        "max_items": 25,
        "include_keywords": ["microsoft", "windows", "sicurezza", "vulnerabilit", "patch", "ransomware", "zero-day", "aggiornament", "edge", "office", "defender", "android", "iphone", "ios"]
    },

    # ☁️ Microsoft 365 & Office
    {"name": "O365 for IT Pros", "url": "https://office365itpros.com/feed/", "category": "m365", "priority": 10, "max_items": 15},
    {"name": "Office Watch", "url": "https://office-watch.com/feed/", "category": "m365", "priority": 9, "max_items": 15},
    {"name": "O365 Reports", "url": "https://o365reports.com/feed/", "category": "m365", "priority": 8, "max_items": 12},
    {"name": "Petri IT", "url": "https://petri.com/feed/", "category": "m365", "priority": 8, "max_items": 15},
    {"name": "M365 Blog", "url": "https://www.microsoft.com/en-us/microsoft-365/blog/feed/", "category": "m365", "priority": 7, "max_items": 12},

    # 🔐 Microsoft Entra (Identiteta & Dostop)
    {
        "name": "MS Entra Blog",
        "url": "https://techcommunity.microsoft.com/t5/s/gxcuf89792/rss/board?board.id=microsoft-entra-blog",
        "category": "entra",
        "priority": 10,
        "max_items": 12
    },

    # 📦 Nadgradnje programov & sistemi
    {"name": "gHacks", "url": "https://www.ghacks.net/feed/", "category": "software", "priority": 8, "max_items": 15},
    {"name": "Neowin Software", "url": "https://www.neowin.net/news/rss/software/", "category": "software", "priority": 7, "max_items": 20},

    # 📱 Android & Mobilna varnost
    {
        "name": "9to5Google Android",
        "url": "https://9to5google.com/guides/android/feed/",
        "category": "android",
        "priority": 8,
        "max_items": 15,
        "include_keywords": ["android", "security", "patch", "update", "pixel", "play store", "play protect", "bug", "fix", "malware", "chrome", "gemini", "vulnerability", "rollout"],
        "exclude_keywords": COMMON_DEAL_EXCLUDE
    },
    {
        "name": "Android Authority",
        "url": "https://www.androidauthority.com/feed/",
        "category": "android",
        "priority": 7,
        "max_items": 15,
        "include_keywords": ["android", "security", "patch", "update", "one ui", "pixel", "samsung", "play store", "bug", "malware", "scam", "chrome", "zero-day", "fix"],
        "exclude_keywords": COMMON_DEAL_EXCLUDE
    },
    {
        "name": "Android Police",
        "url": "https://www.androidpolice.com/feed/",
        "category": "android",
        "priority": 7,
        "max_items": 15,
        "include_keywords": ["android", "security", "patch", "update", "one ui", "pixel", "samsung", "play store", "bug", "malware", "scam", "chrome", "vulnerability", "fix"],
        "exclude_keywords": COMMON_DEAL_EXCLUDE
    },

    # 🍎 iPhone / iOS & Apple varnost
    {
        "name": "9to5Mac",
        "url": "https://9to5mac.com/feed/",
        "category": "iphone",
        "priority": 8,
        "max_items": 15,
        "include_keywords": ["iphone", "ios ", "ipados", "security", "patch", "update", "bug", "fix", "zero-day", "safari", "imessage", "app store", "vulnerability", "scam"],
        "exclude_keywords": COMMON_DEAL_EXCLUDE
    },
    {
        "name": "MacRumors",
        "url": "https://feeds.macrumors.com/MacRumors-All",
        "category": "iphone",
        "priority": 7,
        "max_items": 15,
        "include_keywords": ["iphone", "ios ", "ipados", "security", "patch", "update", "bug", "fix", "zero-day", "safari", "psa:", "vulnerability", "malware"],
        "exclude_keywords": COMMON_DEAL_EXCLUDE
    },
    {
        "name": "Intego Apple Sec",
        "url": "https://www.intego.com/mac-security-blog/feed/",
        "category": "iphone",
        "priority": 9,
        "max_items": 10
    },
]

# Ključne besede za izračun pomembnosti
CRITICAL_KEYWORDS = [
    ("zero-day", 45), ("0-day", 45), ("actively exploited", 50), ("in the wild", 40),
    ("rce", 35), ("remote code execution", 35), ("critical", 25), ("kritičn", 35),
    ("emergency", 35), ("out-of-band", 35), ("patch tuesday", 30), ("ransomware", 25),
    ("authentication bypass", 35), ("security bypass", 30), ("privilege escalation", 20),
    ("ms-defcon", 35), ("bsod", 25), ("boot failure", 30), ("data breach", 24),
    ("backdoor", 30), ("botnet", 20), ("botched", 25), ("warning", 20), ("opozoril", 30),
    ("outage", 25), ("service degradation", 20), ("known issue", 22), ("breaks ", 20),
    ("infostealer", 25), ("stealer", 22), ("trojan", 22), ("phishing", 18), ("smishing", 22),
    ("dark web", 20), ("leaked", 18)
]

PRODUCT_KEYWORDS = [
    ("windows 11", 18), ("24h2", 14), ("25h2", 14), ("26h1", 14), ("kb50", 14),
    ("windows 10", 12), ("windows server", 18), ("defender", 15),
    ("microsoft 365", 16), ("office 365", 16), ("entra", 18), ("exchange", 20),
    ("teams", 12), ("intune", 15), ("sharepoint", 18), ("outlook", 14), ("onedrive", 12),
    ("whatsapp", 20), ("viber", 22), ("messenger", 18), ("telegram", 16), ("facebook", 14), ("instagram", 14),
    ("android", 14), ("play protect", 18), ("play store", 14), ("one ui", 12), ("pixel", 10),
    ("iphone", 14), ("ios ", 14), ("safari", 14), ("webkit", 18),
    ("chrome", 15), ("edge", 12), ("firefox", 14), ("7-zip", 18), ("winrar", 18), ("vlc", 12),
    ("fortinet", 20), ("fortigate", 20), ("cisco", 18), ("citrix", 20), ("vmware", 18),
    ("ivanti", 20), ("palo alto", 18), ("mikrotik", 20), ("openssh", 20), ("openssl", 20),
    ("linux kernel", 15), ("php", 15), ("wordpress", 12), ("docker", 14), ("python", 12),
    ("adobe", 14), ("nvidia", 12), ("intel", 12), ("amd", 12), ("bios", 15), ("uefi", 20)
]


def clean_html(raw_text: str) -> str:
    if not raw_text:
        return ""
    text = re.sub(r"<[^>]+>", " ", raw_text)
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > 260:
        text = text[:257].rsplit(" ", 1)[0] + "..."
    return text


def is_guid(text: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", text.strip(), re.I))


def extract_cves_and_kbs(text: str) -> list[str]:
    cves = set(re.findall(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE))
    kbs = set(re.findall(r"KB\d{6,8}", text, re.IGNORECASE))
    tags = sorted([c.upper() for c in cves]) + sorted([k.upper() for k in kbs])
    return tags[:5]


def normalize_title(title: str) -> str:
    t = title.lower()
    t = re.sub(r"[^a-z0-9čšž\s]", " ", t)
    stopwords = {"the", "a", "an", "in", "on", "of", "for", "to", "and", "with", "is", "are", "how", "new", "microsoft", "windows", "android", "iphone", "apple", "update", "flaw", "vulnerability"}
    words = [w for w in t.split() if w not in stopwords and len(w) > 2]
    return " ".join(words)


def assign_extra_categories(art: dict):
    title_low = art["title"].lower()
    text = f"{art['title']} {art['summary']}".lower()
    cats = {art["category"]}

    # Združeni Windows & Windows 11
    win_markers = ["windows 11", "win11", "24h2", "25h2", "26h1", "copilot+ pc", "windows 10", "windows server", "patch tuesday", "winre", "bitlocker", "kb50"]
    if any(k in text for k in win_markers):
        cats.add("windows")

    # Za lepo oznako na sami kartici ločimo, če gre izrecno za Windows 11
    if any(k in title_low for k in ["windows 11", "win11", "24h2", "25h2", "26h1"]) and art["category"] in ("windows", "software"):
        art["pill_override"] = "win11"

    # Microsoft 365
    if any(k in text for k in ["microsoft 365", "office 365", "m365", "exchange online", "microsoft teams", "sharepoint", "intune", "purview", "copilot", "onedrive"]):
        cats.add("m365")

    # Microsoft Entra
    if any(k in text for k in ["entra id", "microsoft entra", "azure ad", "conditional access", "global secure access", "identity protection"]):
        cats.add("entra")
        cats.add("m365")
        if any(k in title_low for k in ["entra", "azure ad"]) and art["category"] in ("m365", "cyber"):
            art["category"] = "entra"

    # Virus & Malware / Social Apps & Scams
    malware_markers = [
        "malware", "ransomware", "trojan", "stealer", "infostealer", "spyware",
        "botnet", "phishing", "smishing", "whatsapp", "viber", "messenger",
        "telegram", "instagram", "facebook", "tiktok", "prevara", "zlonamern",
        "scam", "virus", "worm", "backdoor", "loader", "rat "
    ]
    if any(k in text for k in malware_markers):
        cats.add("malware")
        if any(k in title_low for k in ["whatsapp", "viber", "messenger", "malware", "ransomware", "trojan", "stealer", "phishing", "smishing", "scam"]) and art["category"] == "cyber":
            art["category"] = "malware"

    # Darkweb, Data Breaches & Uhajanje podatkov
    darkweb_markers = [
        "dark web", "darkweb", "data breach", "data leak", "leaked", "breached",
        "stolen data", "extortion", "ransomware", "hacking forum", "breachforums",
        "pwned", "compromised accounts", "database leak", "credentials"
    ]
    if any(k in text for k in darkweb_markers):
        cats.add("darkweb")
        if any(k in title_low for k in ["dark web", "darkweb", "data breach", "breached", "leak", "stolen data", "pwned"]) and art["category"] in ("cyber", "malware"):
            art["category"] = "darkweb"

    # Android
    if any(k in text for k in ["android", "play store", "play protect", "one ui", "google pixel", "apk malware"]):
        cats.add("android")

    # iPhone / iOS
    if any(k in text for k in ["iphone", "ios ", "ipados", "webkit", "imessage", "apple zero-day", "app store"]):
        cats.add("iphone")

    art["categories"] = cats


def fetch_m365_status(now_utc: datetime) -> dict:
    """Preveri javni Microsoft 365 status na status.cloud.microsoft brez GUID šuma."""
    result = {
        "state": "unknown",  # ok | warning | unknown
        "active_count": 0,
        "headline": "Statusa ni bilo mogoče preveriti",
        "details": "Kliknite spodnjo povezavo za ročni vpogled v Microsoft Service Health.",
        "updated": "neznano",
        "incidents": [],
    }
    cutoff_48h = now_utc - timedelta(hours=48)
    found_items = []

    # 1. Poskusimo JSON endpoint (ignoriramo surove GUID-e)
    try:
        r = requests.get("https://status.cloud.microsoft/api/posts/mac", headers=HEADERS, timeout=12)
        if r.status_code == 200:
            data = r.json()
            result["state"] = "ok"
            items = data if isinstance(data, list) else ([data] if isinstance(data, dict) and data else [])
            for item in items:
                if not isinstance(item, dict):
                    continue
                raw_title = str(
                    item.get("Title") or item.get("title") or
                    item.get("Headline") or item.get("headline") or
                    item.get("Subject") or item.get("subject") or ""
                ).strip()
                raw_msg = str(
                    item.get("Message") or item.get("message") or
                    item.get("ImpactDescription") or item.get("impactDescription") or
                    item.get("Description") or item.get("description") or
                    item.get("Content") or item.get("content") or ""
                ).strip()
                status_val = str(item.get("Status") or item.get("status") or "").lower()
                is_resolved_flag = item.get("IsResolved") or item.get("isResolved")

                title_clean = clean_html(raw_title)
                msg_clean = clean_html(raw_msg)

                # Če je naslov prazen ali je le surov GUID brez vsebine, preskočimo
                if (not title_clean or is_guid(title_clean)) and not msg_clean:
                    continue
                if not title_clean or is_guid(title_clean):
                    title_clean = "Microsoft 365 obvestilo o storitvah"

                found_items.append({
                    "title": title_clean,
                    "summary": msg_clean,
                    "time": "nedavno",
                    "resolved": bool(is_resolved_flag) or ("resolved" in status_val or "restored" in status_val)
                })
    except Exception as e:
        print(f"[OPOZORILO] MS365 JSON status: {e}")

    # 2. Preverimo še uradni RSS feed na status.cloud.microsoft
    try:
        r_rss = requests.get("https://status.cloud.microsoft/api/feed/mac", headers=HEADERS, timeout=12)
        if r_rss.status_code == 200:
            if result["state"] == "unknown":
                result["state"] = "ok"
            parsed = feedparser.parse(r_rss.content)
            for entry in parsed.entries[:5]:
                t_struct = entry.get("published_parsed") or entry.get("updated_parsed")
                if not t_struct:
                    continue
                dt = datetime(*t_struct[:6], tzinfo=timezone.utc)
                if dt >= cutoff_48h:
                    title = clean_html(entry.get("title", "Microsoft 365 Status"))
                    desc = clean_html(entry.get("summary") or entry.get("description") or "")
                    if is_guid(title) and not desc:
                        continue
                    if is_guid(title):
                        title = "Microsoft 365 obvestilo"
                    dt_str = dt.astimezone(LOCAL_TZ).strftime("%d.%m. %H:%M")
                    found_items.append({
                        "title": title,
                        "summary": desc,
                        "time": dt_str,
                        "resolved": False
                    })
    except Exception as e:
        print(f"[OPOZORILO] MS365 RSS status: {e}")

    if found_items:
        active_items = []
        for it in found_items:
            blob = f"{it['title']} {it['summary']}".lower()
            text_resolved = any(w in blob for w in ["resolved", "restored", "all products are operational", "mitigated", "completed", "no active", "healthy"])
            if not it.get("resolved") and not text_resolved:
                active_items.append(it)

        result["incidents"] = found_items[:4]
        result["active_count"] = len(active_items)
        if active_items:
            result["state"] = "warning"
            result["headline"] = active_items[0]["title"]
            result["details"] = active_items[0]["summary"] or "Zaznana aktivna motnja storitev Microsoft 365."
        elif result["state"] == "ok":
            result["headline"] = "Vse storitve delujejo normalno"
            result["details"] = f"Nedavni razrešeni zapisi: {found_items[0]['title']}"
    elif result["state"] == "ok":
        result["headline"] = "Vse storitve delujejo normalno"
        result["details"] = "Na javnem portalu status.cloud.microsoft trenutno ni aktivnih globalnih izpadov."

    result["updated"] = now_utc.astimezone(LOCAL_TZ).strftime("%d.%m.%Y ob %H:%M")
    return result


def fetch_cisa_kev(cutoff_dt: datetime) -> tuple[list[dict], bool]:
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    articles = []
    ok = False
    try:
        resp = requests.get(url, headers=HEADERS, timeout=20)
        resp.raise_for_status()
        data = resp.json()
        ok = True
        for v in data.get("vulnerabilities", []):
            date_str = v.get("dateAdded", "")
            if not date_str:
                continue
            dt = datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            if dt < cutoff_dt:
                continue
            cve = v.get("cveID", "")
            vendor = v.get("vendorProject", "")
            product = v.get("product", "")
            name = v.get("vulnerabilityName", "")
            desc = v.get("shortDescription", "")
            action = v.get("requiredAction", "")
            ransom = v.get("knownRansomwareCampaignUse", "Unknown")

            title = f"[CISA KEV] {vendor} {product}: {name} ({cve})"
            summary = f"{desc} Ukrep: {action}"
            if ransom == "Known":
                summary = "⚠️ Povezano z izsiljevalskimi virusi (Ransomware)! " + summary

            art = {
                "title": title,
                "link": f"https://nvd.nist.gov/vuln/detail/{cve}",
                "summary": clean_html(summary),
                "published": dt,
                "source": "CISA KEV",
                "category": "critical",
                "categories": {"critical"},
                "priority": 12,
                "tags": [cve] if cve else [],
                "also_reported": [],
                "score": 85,
            }
            assign_extra_categories(art)
            articles.append(art)
    except Exception as e:
        print(f"[OPOZORILO] Napaka pri CISA KEV: {e}")
    return articles, ok


def fetch_rss_feed(cfg: dict, cutoff_dt: datetime) -> tuple[list[dict], bool]:
    articles = []
    ok = False
    try:
        resp = requests.get(cfg["url"], headers=HEADERS, timeout=18)
        resp.raise_for_status()
        parsed = feedparser.parse(resp.content)
        ok = True

        count = 0
        for entry in parsed.entries:
            if count >= cfg.get("max_items", 20):
                break

            t_struct = entry.get("published_parsed") or entry.get("updated_parsed")
            if not t_struct:
                continue
            dt = datetime(*t_struct[:6], tzinfo=timezone.utc)
            if dt < cutoff_dt:
                continue

            title = html.unescape(entry.get("title", "")).strip()
            link = entry.get("link", "").strip()
            if not title or not link:
                continue

            raw_summary = entry.get("summary") or entry.get("description") or ""
            summary = clean_html(raw_summary)
            full_text = f"{title} {summary}".lower()

            exclude_kws = cfg.get("exclude_keywords")
            if exclude_kws and any(kw in full_text for kw in exclude_kws):
                continue

            include_kws = cfg.get("include_keywords")
            if include_kws and not any(kw in full_text for kw in include_kws):
                continue

            tags = extract_cves_and_kbs(f"{title} {raw_summary}")
            art = {
                "title": title,
                "link": link,
                "summary": summary,
                "published": dt,
                "source": cfg["name"],
                "category": cfg["category"],
                "categories": {cfg["category"]},
                "priority": cfg["priority"],
                "tags": tags,
                "also_reported": [],
                "score": 0,
            }
            assign_extra_categories(art)
            articles.append(art)
            count += 1
    except Exception as e:
        print(f"[OPOZORILO] Napaka pri viru {cfg['name']}: {e}")
    return articles, ok


def score_article(art: dict, now_utc: datetime) -> int:
    text = f"{art['title']} {art['summary']}".lower()
    score = art.get("score", 0) + art["priority"] * 2

    for kw, pts in CRITICAL_KEYWORDS:
        if kw in text:
            score += pts

    for kw, pts in PRODUCT_KEYWORDS:
        if kw in text:
            score += pts

    if art["tags"]:
        score += 12

    age_hours = (now_utc - art["published"]).total_seconds() / 3600
    if age_hours <= 12:
        score += 18
    elif age_hours <= 24:
        score += 10
    elif age_hours <= 48:
        score += 4

    if score >= 85:
        art["categories"].add("critical")
        if art["category"] == "cyber":
            art["category"] = "critical"

    return score


def deduplicate(articles: list[dict]) -> list[dict]:
    articles.sort(key=lambda x: (x["priority"], x["published"]), reverse=True)
    kept = []

    for art in articles:
        norm_title = normalize_title(art["title"])
        art_cves = {t for t in art["tags"] if t.startswith("CVE-")}
        matched_parent = None

        for existing in kept:
            time_diff = abs((existing["published"] - art["published"]).total_seconds())
            if time_diff > 72 * 3600:
                continue

            existing_cves = {t for t in existing["tags"] if t.startswith("CVE-")}
            if art_cves and existing_cves and (art_cves & existing_cves):
                if len(art_cves) <= 2 and len(existing_cves) <= 2:
                    matched_parent = existing
                    break

            existing_norm = existing["_norm_title"]
            if norm_title and existing_norm:
                ratio = SequenceMatcher(None, norm_title, existing_norm).ratio()
                if ratio >= 0.56:
                    matched_parent = existing
                    break

        if matched_parent:
            if art["source"] != matched_parent["source"] and art["source"] not in matched_parent["also_reported"]:
                matched_parent["also_reported"].append(art["source"])
                matched_parent["score"] += 30
                matched_parent["categories"].update(art["categories"])
        else:
            art["_norm_title"] = norm_title
            kept.append(art)

    return kept


def format_time_ago(dt: datetime, now_utc: datetime) -> str:
    diff = now_utc - dt
    hours = int(diff.total_seconds() // 3600)
    if hours < 1:
        mins = max(1, int(diff.total_seconds() // 60))
        return f"pred {mins} min"
    if hours < 24:
        return f"pred {hours} h"
    days = hours // 24
    return "pred 1 dnevom" if days == 1 else f"pred {days} dnevi"


def build_sources_html(source_stats: list[dict]) -> str:
    cat_names = {
        "critical": "🔴 Kritična varnost & Opozorila",
        "malware": "🦠 Virus, Malware & Prevare",
        "darkweb": "🕵️ Darkweb & Uhajanje podatkov",
        "windows": "🪟 Windows & Windows 11",
        "m365": "☁️ Microsoft 365 & Office",
        "entra": "🔐 Microsoft Entra",
        "cyber": "🛡️ Cyber Security & Analize",
        "software": "📦 Programi & Posodobitve",
        "android": "📱 Android",
        "iphone": "🍎 iPhone / iOS",
    }
    groups = {}
    for s in source_stats:
        groups.setdefault(s["category"], []).append(s)

    blocks = []
    for cat_key, cat_title in cat_names.items():
        items = groups.get(cat_key, [])
        if not items:
            continue
        rows = []
        for s in items:
            dot = "🟢" if s["ok"] else "🔴"
            rows.append(
                f'<li><span class="src-name">{dot} {html.escape(s["name"])}</span>'
                f'<span class="src-count">{s["count"]} novic</span></li>'
            )
        blocks.append(f'<div class="src-group"><h4>{cat_title}</h4><ul>{"".join(rows)}</ul></div>')
    return "\n".join(blocks)


def build_m365_panel_html(m365_status: dict, articles: list[dict], now_utc: datetime) -> str:
    cutoff_48h = now_utc - timedelta(hours=48)
    outage_news = [
        a for a in articles
        if "m365" in a["categories"]
        and a["published"] >= cutoff_48h
        and any(k in f"{a['title']} {a['summary']}".lower() for k in ["outage", "down", "service health", "degradation", "incident", "unavailable"])
    ][:3]

    recent_24h_outage = any(a["published"] >= (now_utc - timedelta(hours=24)) for a in outage_news)
    if m365_status["state"] == "ok" and recent_24h_outage:
        m365_status["state"] = "warning"
        m365_status["active_count"] = max(1, m365_status.get("active_count", 0))
        m365_status["headline"] = "Poročila o možnih motnjah M365"
        m365_status["details"] = outage_news[0]["title"]

    incidents_html = ""
    if m365_status["incidents"]:
        lis = "".join(
            f'<li><strong>{html.escape(i["title"])}</strong> ({html.escape(i["time"])}): {html.escape(i["summary"])}</li>'
            for i in m365_status["incidents"]
        )
        incidents_html = f'<div class="health-sub"><strong>Zadnji zapisi s status.cloud.microsoft:</strong><ul>{lis}</ul></div>'

    news_html = ""
    if outage_news:
        n_lis = "".join(
            f'<li><a href="{html.escape(a["link"])}" target="_blank" rel="noopener noreferrer">{html.escape(a["title"])}</a> <span class="muted">({html.escape(a["source"])})</span></li>'
            for a in outage_news
        )
        news_html = f'<div class="health-sub"><strong>Novice o izpadih M365 (zadnjih 48h):</strong><ul>{n_lis}</ul></div>'

    return f"""
      <div class="health-top">
        <div>
          <div class="health-headline">{html.escape(m365_status["headline"])}</div>
          <div class="health-desc">{html.escape(m365_status["details"])}</div>
        </div>
        <div class="health-links">
          <a href="https://status.cloud.microsoft/m365/" target="_blank" rel="noopener noreferrer" class="health-link-btn">Odpri status.cloud.microsoft ↗</a>
          <a href="https://azure.status.microsoft/" target="_blank" rel="noopener noreferrer" class="health-link-btn">Azure Status ↗</a>
        </div>
      </div>
      {incidents_html}
      {news_html}
      <div class="health-foot">Preverjeno ob zadnji osvežitvi: {html.escape(m365_status["updated"])}</div>
    """


def build_html(articles: list[dict], source_stats: list[dict], m365_status: dict, now_utc: datetime) -> str:
    now_local = now_utc.astimezone(LOCAL_TZ).strftime("%d.%m.%Y ob %H:%M")
    total_count = len(articles)
    urgent_count = sum(1 for a in articles if a["score"] >= 75)
    kev_count = sum(1 for a in articles if a["source"] == "CISA KEV")
    source_count = len(source_stats)
    sources_modal_body = build_sources_html(source_stats)
    m365_panel_html = build_m365_panel_html(m365_status, articles, now_utc)

    active_alerts = m365_status.get("active_count", 0)
    if m365_status["state"] == "warning":
        m365_btn_cls = "health-warn"
        m365_dot = '<span class="dot-warn"></span>'
        m365_label = f"MS365 Health ({max(1, active_alerts)})"
    elif m365_status["state"] == "ok":
        m365_btn_cls = "health-ok"
        m365_dot = '<span class="dot-ok"></span>'
        m365_label = "MS365 Health: OK (0)"
    else:
        m365_btn_cls = "health-unk"
        m365_dot = "❔"
        m365_label = "MS365 Health"

    cloud_svg = '<svg class="ico-svg" viewBox="0 0 24 24" fill="#38bdf8" aria-hidden="true"><path d="M19.35 10.04A7.49 7.49 0 0 0 12 4C9.11 4 6.6 5.64 5.35 8.04A5.994 5.994 0 0 0 0 14c0 3.31 2.69 6 6 6h13c2.76 0 5-2.24 5-5 0-2.64-2.05-4.78-4.65-4.96z"/></svg>'
    cyber_shield_svg = '<svg class="ico-svg" viewBox="0 0 24 24" fill="#22c55e" aria-hidden="true"><path d="M12 2L4 5.5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5.5L12 2z"/></svg>'

    cards_html = []
    for art in articles:
        pill_key = art.get("pill_override") or art["category"]
        cats_str = " ".join(sorted(art["categories"]))
        score = art["score"]
        ts = int(art["published"].timestamp())

        if score >= 90:
            badge_html = '<span class="badge badge-urgent">🔥 NUJNO</span>'
        elif score >= 60:
            badge_html = '<span class="badge badge-imp">⚡ POMEMBNO</span>'
        else:
            badge_html = ""

        cat_labels = {
            "critical": ("🔴 Varnostno opozorilo", "cat-critical"),
            "malware": ("🦠 Virus & Malware", "cat-malware"),
            "darkweb": ("🕵️ Darkweb & Uhani", "cat-darkweb"),
            "win11": ("🪟 Windows 11", "cat-win11"),
            "windows": ("🪟 Windows & Patching", "cat-windows"),
            "m365": (f"{cloud_svg} Microsoft 365", "cat-m365"),
            "entra": ("🔐 MS Entra", "cat-entra"),
            "cyber": (f"{cyber_shield_svg} Cyber Security", "cat-cyber"),
            "software": ("📦 Programi", "cat-software"),
            "android": ("📱 Android", "cat-android"),
            "iphone": ("🍎 iPhone", "cat-iphone"),
        }
        cat_text, cat_cls = cat_labels.get(pill_key, ("📰 Novice", "cat-cyber"))

        tags_html = "".join(f'<span class="tag">{html.escape(t)}</span>' for t in art["tags"])
        also_html = ""
        if art["also_reported"]:
            others = ", ".join(html.escape(s) for s in art["also_reported"][:4])
            also_html = f'<div class="also">Poročajo tudi: <span>{others}</span></div>'

        local_dt_str = art["published"].astimezone(LOCAL_TZ).strftime("%d.%m.%Y %H:%M")
        time_ago = format_time_ago(art["published"], now_utc)
        link_esc = html.escape(art["link"])
        title_esc = html.escape(art["title"])
        summary_esc = html.escape(art["summary"])
        source_esc = html.escape(art["source"])

        cards_html.append(f"""
        <article class="card" data-categories="{cats_str}" data-score="{score}" data-ts="{ts}" data-url="{link_esc}" data-title="{title_esc}" data-source="{source_esc}" data-summary="{summary_esc}">
          <div class="card-meta">
            <span class="cat-pill {cat_cls}">{cat_text}</span>
            <span class="source">{source_esc}</span>
            <span class="time" title="{local_dt_str}">{time_ago}</span>
            {badge_html}
          </div>
          <h2 class="card-title">
            <a href="{link_esc}" target="_blank" rel="noopener noreferrer" onclick="markRead(this)">{title_esc}</a>
          </h2>
          <p class="card-summary">{summary_esc}</p>
          <div class="card-footer">
            <div class="tags">{tags_html}</div>
            {also_html}
          </div>
        </article>
        """)

    cards_joined = "\n".join(cards_html)

    template = """<!DOCTYPE html>
<html lang="sl">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>IT & Security Radar — Zadnjih 7 dni</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@600;700&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #131a26;
      --surface-hover: #1a2333;
      --border: #243047;
      --text: #e6edf3;
      --muted: #8b9bb4;
      --accent: #3b82f6;
      --urgent: #ef4444;
      --imp: #f59e0b;
      --title-grad: linear-gradient(95deg, #e2e8f0 0%, #38bdf8 28%, #ffffff 50%, #4ade80 72%, #e2e8f0 100%);
    }
    body.light {
      --bg: #f1f5f9;
      --surface: #ffffff;
      --surface-hover: #f8fafc;
      --border: #cbd5e1;
      --text: #0f172a;
      --muted: #475569;
      --title-grad: linear-gradient(95deg, #0f172a 0%, #0284c7 30%, #22c55e 50%, #1d4ed8 72%, #0f172a 100%);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    .container {
      max-width: 1200px;
      margin: 0 auto;
      padding: 20px 16px 60px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 14px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 14px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .shield-wrap {
      position: relative;
      display: flex;
      align-items: center;
      justify-content: center;
      width: 40px;
      height: 40px;
      flex-shrink: 0;
    }
    .shield-ring {
      position: absolute;
      inset: 2px;
      border-radius: 50%;
      border: 2px solid rgba(34, 197, 94, 0.55);
      animation: radarRipple 2.8s ease-out infinite;
      pointer-events: none;
    }
    .shield-svg {
      width: 32px;
      height: 32px;
      color: #22c55e;
      filter: drop-shadow(0 0 8px rgba(34, 197, 94, 0.55));
      animation: shieldPulse 2.8s ease-in-out infinite;
    }
    @keyframes shieldPulse {
      0%, 100% { transform: scale(1); filter: drop-shadow(0 0 6px rgba(34, 197, 94, 0.45)); }
      50% { transform: scale(1.07); filter: drop-shadow(0 0 14px rgba(74, 222, 128, 0.9)); }
    }
    @keyframes radarRipple {
      0% { transform: scale(0.85); opacity: 0.85; }
      100% { transform: scale(1.45); opacity: 0; }
    }
    h1.radar-title {
      margin: 0;
      font-family: "Space Grotesk", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      font-size: 1.72rem;
      font-weight: 700;
      letter-spacing: -0.025em;
      background: var(--title-grad);
      background-size: 240% auto;
      -webkit-background-clip: text;
      background-clip: text;
      color: transparent;
      animation: titleShimmer 6s linear infinite;
    }
    @keyframes titleShimmer {
      0% { background-position: 200% center; }
      100% { background-position: -40% center; }
    }
    .subtitle {
      color: var(--muted);
      font-size: 0.87rem;
      margin-top: 2px;
    }
    .header-right {
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      gap: 8px;
    }
    @media (max-width: 720px) {
      .header-right { align-items: flex-start; }
    }
    .stats {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }
    .stat-box {
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 6px 11px;
      border-radius: 8px;
      font-size: 0.83rem;
    }

    /* MS365 Health gumb & panel */
    .health-btn {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 6px 12px;
      border-radius: 8px;
      font-size: 0.83rem;
      font-weight: 600;
      cursor: pointer;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      transition: 0.15s;
    }
    .health-btn.health-ok {
      border-color: rgba(34, 197, 94, 0.7);
      color: #4ade80;
    }
    body.light .health-btn.health-ok { color: #15803d; }
    .health-btn.health-warn {
      border-color: rgba(239, 68, 68, 0.78);
      background: rgba(239, 68, 68, 0.13);
      color: #fca5a5;
    }
    body.light .health-btn.health-warn { color: #b91c1c; }
    .dot-ok {
      width: 9px;
      height: 9px;
      border-radius: 50%;
      background: #22c55e;
      box-shadow: 0 0 8px #22c55e;
      display: inline-block;
    }
    .dot-warn {
      width: 9px;
      height: 9px;
      border-radius: 50%;
      background: #ef4444;
      box-shadow: 0 0 8px #ef4444;
      display: inline-block;
    }
    .crit-dot {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: #ef4444;
      display: inline-block;
      box-shadow: 0 0 8px rgba(239, 68, 68, 0.85);
      animation: critPulse 1.7s ease-in-out infinite;
    }
    @keyframes critPulse {
      0%, 100% { transform: scale(1); box-shadow: 0 0 5px rgba(239, 68, 68, 0.6); opacity: 1; }
      50% { transform: scale(1.25); box-shadow: 0 0 13px rgba(248, 113, 113, 1); opacity: 0.85; }
    }
    .health-panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      margin-bottom: 16px;
      font-size: 0.88rem;
    }
    .health-top {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
    }
    .health-headline { font-weight: 700; font-size: 0.98rem; margin-bottom: 4px; }
    .health-desc { color: var(--muted); }
    .health-links { display: flex; gap: 8px; flex-wrap: wrap; }
    .health-link-btn {
      text-decoration: none;
      color: var(--accent);
      border: 1px solid rgba(59,130,246,0.35);
      background: rgba(59,130,246,0.1);
      padding: 5px 10px;
      border-radius: 7px;
      font-size: 0.81rem;
      font-weight: 600;
    }
    .health-sub {
      margin-top: 12px;
      padding-top: 10px;
      border-top: 1px solid var(--border);
    }
    .health-sub ul { margin: 6px 0 0; padding-left: 18px; color: var(--muted); }
    .health-sub li { margin-bottom: 4px; }
    .health-sub a { color: var(--text); }
    .health-foot { margin-top: 10px; font-size: 0.78rem; color: var(--muted); }

    /* Kontrole & zavihki */
    .controls {
      display: flex;
      flex-direction: column;
      gap: 10px;
      margin-bottom: 18px;
    }
    .tabs {
      display: flex;
      flex-wrap: wrap;
      gap: 7px;
    }
    .tab-btn {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 7px 12px;
      border-radius: 999px;
      cursor: pointer;
      font-size: 0.84rem;
      font-weight: 500;
      transition: 0.15s;
    }
    .tab-btn:hover, .tab-btn.active {
      background: var(--accent);
      border-color: var(--accent);
      color: #fff;
    }
    .ico-svg {
      width: 14px;
      height: 14px;
      vertical-align: -2px;
      flex-shrink: 0;
    }
    .right-controls {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      align-items: center;
    }
    input[type="search"], select {
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 8px 11px;
      border-radius: 8px;
      font-size: 0.87rem;
      outline: none;
    }
    input[type="search"] { width: 220px; }
    .icon-btn {
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 8px 11px;
      border-radius: 8px;
      cursor: pointer;
      font-size: 0.84rem;
      transition: border-color 0.15s;
    }
    .icon-btn:hover, .icon-btn.active-btn {
      border-color: var(--accent);
      color: var(--accent);
    }

    /* Povzetek box */
    .briefing-box {
      background: linear-gradient(180deg, rgba(59,130,246,0.09), rgba(16,185,129,0.05));
      border: 1px solid rgba(59,130,246,0.4);
      border-radius: 12px;
      padding: 16px 18px;
      margin-bottom: 18px;
    }
    .briefing-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      margin-bottom: 6px;
    }
    .briefing-head h3 { margin: 0; font-size: 1rem; }
    .briefing-meta { font-size: 0.83rem; color: var(--muted); margin-bottom: 10px; }
    .briefing-list { margin: 0; padding-left: 20px; }
    .briefing-list li { margin-bottom: 8px; font-size: 0.89rem; }
    .briefing-list a { color: var(--text); font-weight: 600; text-decoration: none; }
    .briefing-list a:hover { color: var(--accent); text-decoration: underline; }
    .briefing-src { font-size: 0.8rem; color: var(--muted); margin-left: 6px; }
    .briefing-sum { font-size: 0.82rem; color: var(--muted); margin-top: 2px; }

    /* Mreža & kartice */
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));
      gap: 14px;
    }
    .card {
      position: relative;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      transition: transform 0.12s, border-color 0.12s, opacity 0.2s;
    }
    .card:hover {
      border-color: var(--accent);
      background: var(--surface-hover);
    }

    /* Prebrani članki: skrčeni + dobro viden poševni napis PREBRANO */
    .card.is-read {
      overflow: hidden;
      padding: 11px 16px;
      border-style: dashed;
      justify-content: center;
    }
    .card.is-read .card-summary,
    .card.is-read .card-footer {
      display: none;
    }
    .card.is-read .card-meta {
      margin-bottom: 5px;
      opacity: 0.65;
    }
    .card.is-read .card-title {
      margin-bottom: 0;
      font-size: 0.93rem;
      position: relative;
      z-index: 2;
      opacity: 0.72;
    }
    .card.is-read::after {
      content: "PREBRANO";
      position: absolute;
      top: 52%;
      right: 16px;
      transform: translateY(-50%) rotate(-10deg);
      font-size: 1.35rem;
      font-weight: 800;
      letter-spacing: 0.16em;
      color: #4ade80;
      opacity: 0.38;
      pointer-events: none;
      user-select: none;
      z-index: 1;
    }
    body.light .card.is-read::after {
      color: #16a34a;
      opacity: 0.32;
    }

    .card-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      font-size: 0.78rem;
      color: var(--muted);
      margin-bottom: 8px;
      position: relative;
      z-index: 2;
    }
    .cat-pill {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 8px;
      border-radius: 6px;
      font-weight: 600;
      font-size: 0.74rem;
    }
    .cat-critical { background: rgba(239,68,68,0.16); color: #f87171; }
    .cat-malware { background: rgba(244,63,94,0.16); color: #fb7185; }
    .cat-darkweb { background: rgba(148,163,184,0.16); color: #e2e8f0; border: 1px solid rgba(148,163,184,0.3); }
    body.light .cat-darkweb { color: #1e293b; }
    .cat-win11 { background: rgba(56,189,248,0.18); color: #38bdf8; border: 1px solid rgba(56,189,248,0.35); }
    .cat-windows { background: rgba(14,165,233,0.14); color: #60a5fa; }
    .cat-m365 { background: rgba(56,189,248,0.14); color: #7dd3fc; }
    .cat-entra { background: rgba(99,102,241,0.18); color: #818cf8; }
    .cat-cyber { background: rgba(34,197,94,0.14); color: #4ade80; }
    .cat-software { background: rgba(20,184,166,0.16); color: #2dd4bf; }
    .cat-android { background: rgba(34,197,94,0.14); color: #86efac; }
    .cat-iphone { background: rgba(148,163,184,0.2); color: #cbd5e1; }
    body.light .cat-iphone { color: #334155; }

    .source { font-weight: 600; color: var(--text); }
    .badge {
      padding: 2px 7px;
      border-radius: 6px;
      font-weight: 700;
      font-size: 0.72rem;
      margin-left: auto;
    }
    .badge-urgent {
      background: linear-gradient(135deg, #ef4444, #dc2626);
      color: #fff;
      box-shadow: 0 0 8px rgba(239, 68, 68, 0.5);
    }
    .badge-imp { background: rgba(245,158,11,0.2); color: #fbbf24; border: 1px solid rgba(245,158,11,0.4); }
    .card-title {
      margin: 0 0 8px;
      font-size: 1.02rem;
      line-height: 1.35;
    }
    .card-title a {
      color: var(--text);
      text-decoration: none;
    }
    .card-title a:hover {
      color: var(--accent);
      text-decoration: underline;
    }
    .card-summary {
      margin: 0 0 12px;
      font-size: 0.87rem;
      color: var(--muted);
      flex-grow: 1;
    }
    .card-footer {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .tags {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }
    .tag {
      background: rgba(59,130,246,0.15);
      color: #60a5fa;
      border: 1px solid rgba(59,130,246,0.3);
      padding: 1px 6px;
      border-radius: 4px;
      font-size: 0.73rem;
      font-family: monospace;
    }
    .also {
      font-size: 0.77rem;
      color: var(--muted);
    }
    .also span {
      color: var(--text);
      font-weight: 500;
    }
    .hidden { display: none !important; }
    .muted { color: var(--muted); }

    /* Modal za vire */
    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(0, 0, 0, 0.65);
      backdrop-filter: blur(4px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
      z-index: 999;
    }
    .modal-box {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      max-width: 820px;
      width: 100%;
      max-height: 82vh;
      display: flex;
      flex-direction: column;
      box-shadow: 0 20px 50px rgba(0,0,0,0.5);
    }
    .modal-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 14px 18px;
      border-bottom: 1px solid var(--border);
    }
    .modal-header h3 { margin: 0; font-size: 1.05rem; }
    .modal-close {
      background: transparent;
      border: 1px solid var(--border);
      color: var(--text);
      border-radius: 8px;
      padding: 4px 10px;
      cursor: pointer;
      font-size: 0.95rem;
    }
    .modal-body {
      padding: 16px 18px;
      overflow-y: auto;
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(230px, 1fr));
      gap: 14px;
    }
    .src-group h4 {
      margin: 0 0 8px;
      font-size: 0.86rem;
      color: var(--text);
      border-bottom: 1px solid var(--border);
      padding-bottom: 4px;
    }
    .src-group ul {
      list-style: none;
      margin: 0;
      padding: 0;
      font-size: 0.82rem;
    }
    .src-group li {
      display: flex;
      justify-content: space-between;
      gap: 8px;
      padding: 3px 0;
      color: var(--muted);
    }
    .src-name { color: var(--text); }
    .src-count { font-size: 0.78rem; white-space: nowrap; }

    @media (max-width: 600px) {
      .grid { grid-template-columns: 1fr; }
      input[type="search"] { width: 100%; }
      h1.radar-title { font-size: 1.42rem; }
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <div class="shield-wrap" aria-hidden="true">
          <span class="shield-ring"></span>
          <svg class="shield-svg" viewBox="0 0 24 24" fill="currentColor">
            <path d="M12 2L4 5.5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5.5L12 2zm-1.05 13.54l-3.3-3.3 1.41-1.41 1.89 1.88 4.44-4.44 1.41 1.42-5.85 5.85z"/>
          </svg>
        </div>
        <div>
          <h1 class="radar-title">IT &amp; Security Radar</h1>
          <div class="subtitle">Zadnja osvežitev: <strong>__NOW_LOCAL__</strong></div>
        </div>
      </div>
      <div class="header-right">
        <div class="stats">
          <div class="stat-box">👁️ <strong id="visibleCount">__TOTAL_COUNT__</strong> / __TOTAL_COUNT__</div>
          <div class="stat-box">🔥 Nujno: <strong>__URGENT_COUNT__</strong></div>
          <div class="stat-box">🚨 KEV: <strong>__KEV_COUNT__</strong></div>
        </div>
        <button class="health-btn __M365_BTN_CLASS__" onclick="toggleHealthPanel()" title="Klikni za podrobnosti stanja Microsoft 365">
          __M365_DOT__ <span>__M365_LABEL__</span> ▾
        </button>
      </div>
    </header>

    <section id="healthPanel" class="health-panel hidden">
      __M365_PANEL_HTML__
    </section>

    <div class="controls">
      <div class="tabs">
        <button class="tab-btn active" onclick="setCategory('all', this, 'Vse kategorije')">Vse</button>
        <button class="tab-btn" onclick="setCategory('critical', this, '🔴 Kritično')"><span class="crit-dot"></span> Kritično</button>
        <button class="tab-btn" onclick="setCategory('malware', this, '🦠 Virus & Malware')">🦠 Virus &amp; Malware</button>
        <button class="tab-btn" onclick="setCategory('darkweb', this, '🕵️ Darkweb')">🕵️ Darkweb</button>
        <button class="tab-btn" onclick="setCategory('windows', this, '🪟 Windows & Win 11')">🪟 Windows &amp; Win 11</button>
        <button class="tab-btn" onclick="setCategory('m365', this, '☁️ Microsoft 365')"><svg class="ico-svg" viewBox="0 0 24 24" fill="#38bdf8"><path d="M19.35 10.04A7.49 7.49 0 0 0 12 4C9.11 4 6.6 5.64 5.35 8.04A5.994 5.994 0 0 0 0 14c0 3.31 2.69 6 6 6h13c2.76 0 5-2.24 5-5 0-2.64-2.05-4.78-4.65-4.96z"/></svg> M365</button>
        <button class="tab-btn" onclick="setCategory('entra', this, '🔐 MS Entra')">🔐 MS Entra</button>
        <button class="tab-btn" onclick="setCategory('cyber', this, '🛡️ Cyber Security')"><svg class="ico-svg" viewBox="0 0 24 24" fill="#22c55e"><path d="M12 2L4 5.5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5.5L12 2z"/></svg> Cyber</button>
        <button class="tab-btn" onclick="setCategory('software', this, '📦 Programi')">📦 Programi</button>
        <button class="tab-btn" onclick="setCategory('android', this, '📱 Android')">📱 Android</button>
        <button class="tab-btn" onclick="setCategory('iphone', this, '🍎 iPhone')">🍎 iPhone</button>
      </div>
      <div class="right-controls">
        <input type="search" id="searchInput" placeholder="Išči (npr. Darkweb, Viber, Win 11, CVE)..." oninput="applyFilters()">
        <select id="daysSelect" onchange="applyFilters()" title="Časovno obdobje">
          <option value="7">Zadnjih 7 dni</option>
          <option value="3">Zadnje 3 dni</option>
          <option value="1">Zadnjih 24 ur</option>
        </select>
        <select id="sortSelect" onchange="sortCards()" title="Razvrščanje">
          <option value="score">Po pomembnosti</option>
          <option value="date">Najnovejše najprej</option>
        </select>
        <button class="icon-btn" id="briefingBtn" onclick="toggleBriefing()" title="Hitri povzetek trenutne kategorije">📋 Povzetek</button>
        <button class="icon-btn" id="hideReadBtn" onclick="toggleHideRead()">Skrij prebrane</button>
        <button class="icon-btn" onclick="openSourcesModal()" title="Prikaži aktivne vire">📡 Viri (__SOURCE_COUNT__)</button>
        <button class="icon-btn" onclick="toggleTheme()" title="Preklopi temo">🌓</button>
      </div>
    </div>

    <section id="briefingBox" class="briefing-box hidden"></section>

    <main class="grid" id="newsGrid">
      __CARDS_HTML__
    </main>
  </div>

  <!-- Nevsiljivo okno s seznamom aktivnih virov -->
  <div id="sourcesModal" class="modal-backdrop hidden" onclick="if(event.target === this) closeSourcesModal()">
    <div class="modal-box" role="dialog" aria-modal="true" aria-label="Aktivni viri novic">
      <div class="modal-header">
        <h3>📡 Aktivni viri (__SOURCE_COUNT__)</h3>
        <button class="modal-close" onclick="closeSourcesModal()">✕ Zapri</button>
      </div>
      <div class="modal-body">
        __SOURCES_HTML__
      </div>
    </div>
  </div>

  <script>
    let currentCategory = 'all';
    let currentCategoryLabel = 'Vse kategorije';
    let hideRead = false;
    let briefingOpen = false;
    const READ_KEY = 'cyber_radar_read_urls';
    let readUrls = new Set(JSON.parse(localStorage.getItem(READ_KEY) || '[]'));

    const grid = document.getElementById('newsGrid');
    const allCards = Array.from(grid.querySelectorAll('.card'));
    allCards.forEach((c, idx) => {
      c.dataset.origOrder = idx;
      if (readUrls.has(c.dataset.url)) c.classList.add('is-read');
    });

    if (localStorage.getItem('cyber_radar_theme') === 'light') {
      document.body.classList.add('light');
    }

    function toggleTheme() {
      document.body.classList.toggle('light');
      localStorage.setItem('cyber_radar_theme', document.body.classList.contains('light') ? 'light' : 'dark');
    }

    function toggleHealthPanel() {
      document.getElementById('healthPanel').classList.toggle('hidden');
    }

    function openSourcesModal() {
      document.getElementById('sourcesModal').classList.remove('hidden');
    }

    function closeSourcesModal() {
      document.getElementById('sourcesModal').classList.add('hidden');
    }

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closeSourcesModal();
    });

    function markRead(linkEl) {
      const card = linkEl.closest('.card');
      const url = card.dataset.url;
      readUrls.add(url);
      const arr = Array.from(readUrls).slice(-500);
      localStorage.setItem(READ_KEY, JSON.stringify(arr));
      card.classList.add('is-read');
      if (hideRead) applyFilters();
    }

    function toggleHideRead() {
      hideRead = !hideRead;
      const btn = document.getElementById('hideReadBtn');
      btn.textContent = hideRead ? 'Prikaži prebrane' : 'Skrij prebrane';
      applyFilters();
    }

    function setCategory(cat, btn, label) {
      currentCategory = cat;
      currentCategoryLabel = label;
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      applyFilters();
    }

    function toggleBriefing() {
      briefingOpen = !briefingOpen;
      document.getElementById('briefingBtn').classList.toggle('active-btn', briefingOpen);
      const box = document.getElementById('briefingBox');
      box.classList.toggle('hidden', !briefingOpen);
      if (briefingOpen) renderBriefing();
    }

    function escHtml(str) {
      return str.replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
    }

    function renderBriefing() {
      const box = document.getElementById('briefingBox');
      const daysTxt = document.getElementById('daysSelect').selectedOptions[0].text;
      const visibleCards = allCards.filter(c => !c.classList.contains('hidden'));
      const topCards = [...visibleCards].sort((a, b) => Number(b.dataset.score) - Number(a.dataset.score)).slice(0, 5);
      const urgentInCat = visibleCards.filter(c => Number(c.dataset.score) >= 75).length;

      if (topCards.length === 0) {
        box.innerHTML = `<div class="briefing-head"><h3>📋 Povzetek: ${escHtml(currentCategoryLabel)}</h3><button class="modal-close" onclick="toggleBriefing()">✕</button></div><p class="muted">V tem filtru trenutno ni novic za povzetek.</p>`;
        return;
      }

      const itemsHtml = topCards.map(c => {
        const title = escHtml(c.dataset.title);
        const url = escHtml(c.dataset.url);
        const src = escHtml(c.dataset.source);
        const sum = escHtml(c.dataset.summary);
        const score = Number(c.dataset.score);
        const icon = score >= 90 ? '🔥 ' : (score >= 60 ? '⚡ ' : '');
        return `<li>
          ${icon}<a href="${url}" target="_blank" rel="noopener noreferrer">${title}</a>
          <span class="briefing-src">(${src})</span>
          <div class="briefing-sum">${sum}</div>
        </li>`;
      }).join('');

      box.innerHTML = `
        <div class="briefing-head">
          <h3>📋 Najpomembnejše v rubriki: ${escHtml(currentCategoryLabel)}</h3>
          <button class="modal-close" onclick="toggleBriefing()">✕</button>
        </div>
        <div class="briefing-meta">Obdobje: <strong>${escHtml(daysTxt)}</strong> • Skupaj novic: <strong>${visibleCards.length}</strong> • Visoke prioritete: <strong>${urgentInCat}</strong> • Spodaj je Top ${topCards.length} povzetkov:</div>
        <ol class="briefing-list">${itemsHtml}</ol>
      `;
    }

    function applyFilters() {
      const q = document.getElementById('searchInput').value.toLowerCase().trim();
      const maxDays = Number(document.getElementById('daysSelect').value);
      const nowSec = Math.floor(Date.now() / 1000);
      const maxAgeSec = maxDays * 86400;

      let visible = 0;
      allCards.forEach(card => {
        const cats = (card.dataset.categories || '').split(' ');
        const matchCat = currentCategory === 'all' || cats.includes(currentCategory);
        const matchText = !q || card.innerText.toLowerCase().includes(q);
        const matchRead = !hideRead || !card.classList.contains('is-read');
        const matchDays = (nowSec - Number(card.dataset.ts)) <= maxAgeSec;

        const show = matchCat && matchText && matchRead && matchDays;
        card.classList.toggle('hidden', !show);
        if (show) visible++;
      });
      document.getElementById('visibleCount').textContent = visible;
      if (briefingOpen) renderBriefing();
    }

    function sortCards() {
      const mode = document.getElementById('sortSelect').value;
      const sorted = [...allCards].sort((a, b) => {
        if (mode === 'score') {
          return Number(b.dataset.score) - Number(a.dataset.score);
        }
        return Number(a.dataset.origOrder) - Number(b.dataset.origOrder);
      });
      sorted.forEach(c => grid.appendChild(c));
    }

    sortCards();
    applyFilters();
  </script>
</body>
</html>
"""

    return (
        template
        .replace("__NOW_LOCAL__", now_local)
        .replace("__TOTAL_COUNT__", str(total_count))
        .replace("__URGENT_COUNT__", str(urgent_count))
        .replace("__KEV_COUNT__", str(kev_count))
        .replace("__SOURCE_COUNT__", str(source_count))
        .replace("__M365_BTN_CLASS__", m365_btn_cls)
        .replace("__M365_DOT__", m365_dot)
        .replace("__M365_LABEL__", html.escape(m365_label))
        .replace("__M365_PANEL_HTML__", m365_panel_html)
        .replace("__CARDS_HTML__", cards_joined)
        .replace("__SOURCES_HTML__", sources_modal_body)
    )


def main():
    now_utc = datetime.now(timezone.utc)
    cutoff_dt = now_utc - timedelta(days=DAYS_BACK)

    print("Preverjam MS365 Service Health...")
    m365_status = fetch_m365_status(now_utc)

    all_articles = []
    source_stats = []

    print("Pridobivam CISA KEV...")
    kev_items, kev_ok = fetch_cisa_kev(cutoff_dt)
    all_articles.extend(kev_items)
    source_stats.append({"name": "CISA KEV", "category": "critical", "count": len(kev_items), "ok": kev_ok})

    for cfg in FEEDS:
        print(f"Pridobivam {cfg['name']}...")
        items, ok = fetch_rss_feed(cfg, cutoff_dt)
        all_articles.extend(items)
        source_stats.append({"name": cfg["name"], "category": cfg["category"], "count": len(items), "ok": ok})

    print(f"Skupaj najdenih surovih novic (zadnjih {DAYS_BACK} dni): {len(all_articles)}")

    for art in all_articles:
        art["score"] = score_article(art, now_utc)

    unique_articles = deduplicate(all_articles)
    unique_articles.sort(key=lambda x: x["published"], reverse=True)

    print(f"Po odstranitvi dvojnikov: {len(unique_articles)} novic")

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    html_content = build_html(unique_articles, source_stats, m365_status, now_utc)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write(html_content)

    print(f"Ustvarjeno: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
