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
    "promo code", "cheapest", "best cases", "hands-on review"
]

EU_PRIORITY_COUNTRIES = {"SI", "AT", "HR", "IT", "HU", "DE", "CH", "FR", "GB", "NL", "BE", "PL", "CZ", "SK", "ES"}

# Seznam vseh virov (kategorije: critical, windows, m365, android, darkweb, cyber, software)
FEEDS = [
    # 🔴 Kritična opozorila & uradni viri
    {"name": "SI-CERT", "url": "https://www.cert.si/feed/", "category": "critical", "priority": 10, "max_items": 15},
    {"name": "CISA Advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml", "category": "critical", "priority": 9, "max_items": 15},
    {"name": "MSRC Blog", "url": "https://msrc.microsoft.com/blog/feed", "category": "critical", "priority": 9, "max_items": 10},
    {"name": "MSRC Updates", "url": "https://api.msrc.microsoft.com/update-guide/rss", "category": "critical", "priority": 7, "max_items": 15},
    {"name": "ZDI Advisories", "url": "https://www.zerodayinitiative.com/rss/published", "category": "critical", "priority": 7, "max_items": 12},
    {"name": "Google TAG", "url": "https://blog.google/threat-analysis-group/rss/", "category": "critical", "priority": 9, "max_items": 10},

    # 🕳️ Dark Web, Uhajanja podatkov & Cybercrime
    {"name": "DataBreaches.net", "url": "https://www.databreaches.net/feed/", "category": "darkweb", "priority": 10, "max_items": 20},
    {"name": "The Record", "url": "https://therecord.media/feed/", "category": "darkweb", "priority": 9, "max_items": 18},
    {"name": "DataBreachToday", "url": "https://ransomware.databreachtoday.com/rssFeeds.php?type=main", "category": "darkweb", "priority": 8, "max_items": 15},
    {"name": "Security Affairs", "url": "https://securityaffairs.com/feed", "category": "darkweb", "priority": 8, "max_items": 18},
    {"name": "HackRead", "url": "https://www.hackread.com/feed/", "category": "darkweb", "priority": 8, "max_items": 18},

    # 🛡️ Cyber Security novice & analize
    {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/", "category": "cyber", "priority": 10, "max_items": 25},
    {"name": "The Hacker News", "url": "https://thehackernews.com/feeds/posts/default", "category": "cyber", "priority": 10, "max_items": 25},
    {"name": "Infosecurity Mag", "url": "https://www.infosecurity-magazine.com/rss/news/", "category": "cyber", "priority": 9, "max_items": 20},
    {"name": "SANS ISC", "url": "https://isc.sans.edu/rssfeed_full.xml", "category": "cyber", "priority": 9, "max_items": 15},
    {"name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/", "category": "cyber", "priority": 9, "max_items": 10},
    {"name": "SecurityWeek", "url": "https://www.securityweek.com/feed/", "category": "cyber", "priority": 8, "max_items": 20},
    {"name": "Dark Reading", "url": "https://www.darkreading.com/rss.xml", "category": "cyber", "priority": 7, "max_items": 15},
    {"name": "The Register Sec", "url": "https://www.theregister.com/security/headlines.atom", "category": "cyber", "priority": 8, "max_items": 15},
    {"name": "Ars Technica Sec", "url": "https://feeds.arstechnica.com/arstechnica/security", "category": "cyber", "priority": 8, "max_items": 15},
    {"name": "Malwarebytes Labs", "url": "https://www.malwarebytes.com/blog/feed/index.xml", "category": "cyber", "priority": 7, "max_items": 12},
    {"name": "Cisco Talos", "url": "https://blog.talosintelligence.com/rss/", "category": "cyber", "priority": 7, "max_items": 10},
    {"name": "Google Security", "url": "https://blog.google/technology/safety-security/rss/", "category": "cyber", "priority": 8, "max_items": 12},
    {"name": "Microsoft Security", "url": "https://www.microsoft.com/en-us/security/blog/feed/", "category": "cyber", "priority": 8, "max_items": 12},

    # 🪟 Windows OS & Patching (vključno z Windows 11)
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
        "include_keywords": ["microsoft", "windows", "sicurezza", "vulnerabilit", "patch", "ransomware", "zero-day", "aggiornament", "edge", "office", "defender", "android"]
    },

    # ☁️ Microsoft 365 & Office
    {"name": "O365 for IT Pros", "url": "https://office365itpros.com/feed/", "category": "m365", "priority": 10, "max_items": 15},
    {"name": "Office Watch", "url": "https://office-watch.com/feed/", "category": "m365", "priority": 9, "max_items": 15},
    {"name": "O365 Reports", "url": "https://o365reports.com/feed/", "category": "m365", "priority": 8, "max_items": 12},
    {"name": "Petri IT", "url": "https://petri.com/feed/", "category": "m365", "priority": 8, "max_items": 15},
    {"name": "M365 Blog", "url": "https://www.microsoft.com/en-us/microsoft-365/blog/feed/", "category": "m365", "priority": 7, "max_items": 12},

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

    # 📦 Nadgradnje programov & sistemi
    {"name": "gHacks", "url": "https://www.ghacks.net/feed/", "category": "software", "priority": 8, "max_items": 15},
    {"name": "Neowin Software", "url": "https://www.neowin.net/news/rss/software/", "category": "software", "priority": 7, "max_items": 20},
]

# Ključne besede za izračun pomembnosti
CRITICAL_KEYWORDS = [
    ("zero-day", 45), ("0-day", 45), ("actively exploited", 50), ("in the wild", 40),
    ("rce", 35), ("remote code execution", 35), ("critical", 25), ("kritičn", 35),
    ("emergency", 35), ("out-of-band", 35), ("patch tuesday", 30), ("ransomware", 25),
    ("authentication bypass", 35), ("security bypass", 30), ("privilege escalation", 20),
    ("ms-defcon", 35), ("bsod", 25), ("boot failure", 30), ("data breach", 24),
    ("dark web", 20), ("infostealer", 25), ("stealer log", 25), ("leaked", 18),
    ("backdoor", 30), ("botnet", 20), ("botched", 25), ("warning", 20), ("opozoril", 30),
    ("outage", 25), ("service degradation", 20), ("known issue", 22), ("breaks ", 20)
]

PRODUCT_KEYWORDS = [
    ("windows 11", 18), ("24h2", 14), ("25h2", 14), ("26h1", 14), ("kb50", 14),
    ("windows 10", 12), ("windows server", 18), ("defender", 15),
    ("microsoft 365", 16), ("office 365", 16), ("entra", 16), ("exchange", 20),
    ("teams", 12), ("intune", 15), ("sharepoint", 18), ("outlook", 14), ("onedrive", 12),
    ("android", 14), ("play protect", 18), ("play store", 14), ("one ui", 12), ("pixel", 10),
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


def extract_cves_and_kbs(text: str) -> list[str]:
    cves = set(re.findall(r"CVE-\d{4}-\d{4,7}", text, re.IGNORECASE))
    kbs = set(re.findall(r"KB\d{6,8}", text, re.IGNORECASE))
    tags = sorted([c.upper() for c in cves]) + sorted([k.upper() for k in kbs])
    return tags[:5]


def normalize_title(title: str) -> str:
    t = title.lower()
    t = re.sub(r"[^a-z0-9čšž\s]", " ", t)
    stopwords = {"the", "a", "an", "in", "on", "of", "for", "to", "and", "with", "is", "are", "how", "new", "microsoft", "windows", "android", "update", "flaw", "vulnerability"}
    words = [w for w in t.split() if w not in stopwords and len(w) > 2]
    return " ".join(words)


def assign_extra_categories(art: dict):
    text = f"{art['title']} {art['summary']}".lower()
    cats = {art["category"]}

    # Windows (vključno z Windows 11, popravki in bugi)
    if any(k in text for k in ["windows 11", "win11", "windows 10", "windows server", "24h2", "25h2", "26h1", "patch tuesday", "winre", "bitlocker", "kb50"]):
        cats.add("windows")

    # Android
    if any(k in text for k in ["android", "play store", "play protect", "one ui", "google pixel", "apk malware"]):
        cats.add("android")

    # Microsoft 365
    if any(k in text for k in ["microsoft 365", "office 365", "m365", "entra id", "exchange online", "microsoft teams", "sharepoint", "intune", "purview", "copilot", "onedrive"]):
        cats.add("m365")

    # Dark Web & Uhajanja podatkov
    if any(k in text for k in ["dark web", "darkweb", "data breach", "leak site", "leaked", "ransomware", "infostealer", "stealer log", "extortion", "hacker forum", "cybercrime", "stolen data", "uhajanje"]):
        cats.add("darkweb")

    art["categories"] = cats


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


def fetch_ransomware_live(cutoff_dt: datetime) -> tuple[list[dict], bool]:
    url = "https://api.ransomware.live/v2/recentvictims"
    articles = []
    ok = False
    try:
        resp = requests.get(url, headers=HEADERS, timeout=20)
        resp.raise_for_status()
        data = resp.json()
        ok = True
        if not isinstance(data, list):
            return [], False

        candidates = []
        for v in data:
            victim = (v.get("victim") or v.get("post_title") or "").strip()
            group = (v.get("group") or v.get("group_name") or "neznana").strip()
            date_raw = (v.get("discovered") or v.get("attackdate") or "").strip()
            if not victim or len(date_raw) < 10:
                continue
            try:
                dt = datetime.strptime(date_raw[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if dt < cutoff_dt:
                continue

            country = (v.get("country") or "").upper()
            website = (v.get("website") or "").strip()
            infostealer = v.get("infostealer") or {}
            press = v.get("press") or []

            relevance = 0
            if country == "SI":
                relevance += 100
            elif country in EU_PRIORITY_COUNTRIES:
                relevance += 40
            if infostealer:
                relevance += 20
            if press:
                relevance += 15

            c_label = f" [{country}]" if country else ""
            title = f"[Dark Web Leak] Skupina {group} objavila žrtev: {victim}{c_label}"
            parts = [f"Izsiljevalska skupina '{group}' je na svoji dark web strani objavila zahtevek za {victim}."]
            if website:
                parts.append(f"Domena: {website}.")
            if infostealer:
                parts.append("Najdena povezava s krajo gesel (infostealer).")
            summary = clean_html(" ".join(parts))

            link = v.get("permalink") or "https://www.ransomware.live/"
            base_score = 45 + (30 if country == "SI" else (15 if country in EU_PRIORITY_COUNTRIES else 0))

            candidates.append((relevance, dt, {
                "title": title,
                "link": link,
                "summary": summary,
                "published": dt,
                "source": "Ransomware.live",
                "category": "darkweb",
                "categories": {"darkweb"},
                "priority": 7,
                "tags": [country] if country else [],
                "also_reported": [],
                "score": base_score,
            }))

        candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
        for _, _, art in candidates[:12]:
            assign_extra_categories(art)
            articles.append(art)

    except Exception as e:
        print(f"[OPOZORILO] Napaka pri Ransomware.live: {e}")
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
        "darkweb": "🕳️ Dark Web & Uhajanja podatkov",
        "cyber": "🛡️ Cyber Security & Analize",
        "windows": "🪟 Windows & Patching",
        "m365": "☁️ Microsoft 365 & Office",
        "android": "📱 Android & Mobilna varnost",
        "software": "📦 Programi & Posodobitve",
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


def build_html(articles: list[dict], source_stats: list[dict], now_utc: datetime) -> str:
    now_local = now_utc.astimezone(LOCAL_TZ).strftime("%d.%m.%Y ob %H:%M")
    total_count = len(articles)
    urgent_count = sum(1 for a in articles if a["score"] >= 75)
    kev_count = sum(1 for a in articles if a["source"] == "CISA KEV")
    source_count = len(source_stats)
    sources_modal_body = build_sources_html(source_stats)

    cards_html = []
    for art in articles:
        cat = art["category"]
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
            "darkweb": ("🕳️ Dark Web & Leaks", "cat-darkweb"),
            "windows": ("🪟 Windows & Patching", "cat-windows"),
            "m365": ("☁️ Microsoft 365", "cat-m365"),
            "android": ("📱 Android", "cat-android"),
            "software": ("📦 Programi", "cat-software"),
            "cyber": ("🛡️ Cyber Security", "cat-cyber"),
        }
        cat_text, cat_cls = cat_labels.get(cat, ("📰 Novice", "cat-cyber"))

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
        <article class="card" data-categories="{cats_str}" data-score="{score}" data-ts="{ts}" data-url="{link_esc}">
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
      max-width: 1180px;
      margin: 0 auto;
      padding: 20px 16px 60px;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 14px;
      padding-bottom: 18px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 18px;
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
      0%, 100% {
        transform: scale(1);
        filter: drop-shadow(0 0 6px rgba(34, 197, 94, 0.45));
      }
      50% {
        transform: scale(1.07);
        filter: drop-shadow(0 0 14px rgba(74, 222, 128, 0.9));
      }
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
      font-size: 0.88rem;
      margin-top: 2px;
    }
    .stats {
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
    }
    .stat-box {
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 6px 12px;
      border-radius: 8px;
      font-size: 0.84rem;
    }
    .controls {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 20px;
    }
    .tabs {
      display: flex;
      flex-wrap: wrap;
      gap: 7px;
    }
    .tab-btn {
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 7px 12px;
      border-radius: 999px;
      cursor: pointer;
      font-size: 0.85rem;
      font-weight: 500;
      transition: 0.15s;
    }
    .tab-btn:hover, .tab-btn.active {
      background: var(--accent);
      border-color: var(--accent);
      color: #fff;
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
      font-size: 0.88rem;
      outline: none;
    }
    input[type="search"] { width: 210px; }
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
    .icon-btn:hover {
      border-color: var(--accent);
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));
      gap: 14px;
    }
    .card {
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
    .card.is-read {
      opacity: 0.48;
    }
    .card-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      font-size: 0.78rem;
      color: var(--muted);
      margin-bottom: 8px;
    }
    .cat-pill {
      padding: 2px 8px;
      border-radius: 6px;
      font-weight: 600;
      font-size: 0.74rem;
    }
    .cat-critical { background: rgba(239,68,68,0.16); color: #f87171; }
    .cat-darkweb { background: rgba(244,63,94,0.18); color: #fb7185; border: 1px solid rgba(244,63,94,0.3); }
    .cat-windows { background: rgba(14,165,233,0.16); color: #38bdf8; }
    .cat-m365 { background: rgba(99,102,241,0.18); color: #818cf8; }
    .cat-android { background: rgba(34,197,94,0.16); color: #4ade80; }
    .cat-software { background: rgba(20,184,166,0.16); color: #2dd4bf; }
    .cat-cyber { background: rgba(168,85,247,0.16); color: #c084fc; }
    .source { font-weight: 600; color: var(--text); }
    .badge {
      padding: 2px 7px;
      border-radius: 6px;
      font-weight: 700;
      font-size: 0.72rem;
      margin-left: auto;
    }
    .badge-urgent { background: var(--urgent); color: #fff; }
    .badge-imp { background: rgba(245,158,11,0.2); color: #fbbf24; border: 1px solid rgba(245,158,11,0.4); }
    .card-title {
      margin: 0 0 8px;
      font-size: 1.03rem;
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
      max-width: 800px;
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
      <div class="stats">
        <div class="stat-box">👁️ Prikazano: <strong id="visibleCount">__TOTAL_COUNT__</strong> / __TOTAL_COUNT__</div>
        <div class="stat-box">🔥 Nujno: <strong>__URGENT_COUNT__</strong></div>
        <div class="stat-box">🚨 CISA KEV: <strong>__KEV_COUNT__</strong></div>
      </div>
    </header>

    <div class="controls">
      <div class="tabs">
        <button class="tab-btn active" onclick="setCategory('all', this)">Vse</button>
        <button class="tab-btn" onclick="setCategory('critical', this)">🔴 Kritično</button>
        <button class="tab-btn" onclick="setCategory('windows', this)">🪟 Windows</button>
        <button class="tab-btn" onclick="setCategory('m365', this)">☁️ M365</button>
        <button class="tab-btn" onclick="setCategory('android', this)">📱 Android</button>
        <button class="tab-btn" onclick="setCategory('darkweb', this)">🕳️ Dark Web &amp; Leaks</button>
        <button class="tab-btn" onclick="setCategory('cyber', this)">🛡️ Cyber</button>
        <button class="tab-btn" onclick="setCategory('software', this)">📦 Programi</button>
      </div>
      <div class="right-controls">
        <input type="search" id="searchInput" placeholder="Išči (npr. Windows, leak, CVE)..." oninput="applyFilters()">
        <select id="daysSelect" onchange="applyFilters()" title="Časovno obdobje">
          <option value="7">Zadnjih 7 dni</option>
          <option value="3">Zadnje 3 dni</option>
          <option value="1">Zadnjih 24 ur</option>
        </select>
        <select id="sortSelect" onchange="sortCards()" title="Razvrščanje">
          <option value="score">Po pomembnosti</option>
          <option value="date">Najnovejše najprej</option>
        </select>
        <button class="icon-btn" id="hideReadBtn" onclick="toggleHideRead()">Skrij prebrane</button>
        <button class="icon-btn" onclick="openSourcesModal()" title="Prikaži aktivne vire">📡 Viri (__SOURCE_COUNT__)</button>
        <button class="icon-btn" onclick="toggleTheme()" title="Preklopi temo">🌓</button>
      </div>
    </div>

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
    let hideRead = false;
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

    function setCategory(cat, btn) {
      currentCategory = cat;
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      applyFilters();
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
        .replace("__CARDS_HTML__", cards_joined)
        .replace("__SOURCES_HTML__", sources_modal_body)
    )


def main():
    now_utc = datetime.now(timezone.utc)
    cutoff_dt = now_utc - timedelta(days=DAYS_BACK)

    all_articles = []
    source_stats = []

    print("Pridobivam CISA KEV...")
    kev_items, kev_ok = fetch_cisa_kev(cutoff_dt)
    all_articles.extend(kev_items)
    source_stats.append({"name": "CISA KEV", "category": "critical", "count": len(kev_items), "ok": kev_ok})

    print("Pridobivam Ransomware.live...")
    rl_items, rl_ok = fetch_ransomware_live(cutoff_dt)
    all_articles.extend(rl_items)
    source_stats.append({"name": "Ransomware.live", "category": "darkweb", "count": len(rl_items), "ok": rl_ok})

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
    html_content = build_html(unique_articles, source_stats, now_utc)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write(html_content)

    print(f"Ustvarjeno: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
