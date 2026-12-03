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

# Seznam vseh virov (kategorije: critical, win11, windows, m365, android, cyber, software)
FEEDS = [
    # 🔴 Kritična opozorila & uradni viri
    {"name": "SI-CERT", "url": "https://www.cert.si/feed/", "category": "critical", "priority": 10, "max_items": 15},
    {"name": "CISA Advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml", "category": "critical", "priority": 9, "max_items": 15},
    {"name": "MSRC Blog", "url": "https://msrc.microsoft.com/blog/feed", "category": "critical", "priority": 9, "max_items": 10},
    {"name": "MSRC Updates", "url": "https://api.msrc.microsoft.com/update-guide/rss", "category": "critical", "priority": 7, "max_items": 15},
    {"name": "ZDI Advisories", "url": "https://www.zerodayinitiative.com/rss/published", "category": "critical", "priority": 7, "max_items": 12},
    {"name": "Google TAG", "url": "https://blog.google/threat-analysis-group/rss/", "category": "critical", "priority": 9, "max_items": 10},

    # 🛡️ Cyber Security novice & analize
    {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/", "category": "cyber", "priority": 10, "max_items": 25},
    {"name": "The Hacker News", "url": "https://thehackernews.com/feeds/posts/default", "category": "cyber", "priority": 10, "max_items": 25},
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

    # 🪟 Windows OS & Windows 11 Patching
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
    ("ms-defcon", 35), ("bsod", 25), ("boot failure", 30), ("data breach", 20),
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
    title_low = art["title"].lower()
    text = f"{art['title']} {art['summary']}".lower()
    cats = {art["category"]}

    # Windows 11 (popravki, novosti, bugi, znane težave)
    win11_markers = ["windows 11", "win11", "24h2", "25h2", "26h1", "copilot+ pc"]
    if any(k in text for k in win11_markers) or ("patch tuesday" in text and "windows" in text):
        cats.add("win11")
        cats.add("windows")
        if any(k in title_low for k in ["windows 11", "win11", "24h2", "25h2", "26h1"]) and art["category"] in ("windows", "software"):
            art["category"] = "win11"

    # Windows splošno
    if any(k in text for k in ["windows 10", "windows server", "patch tuesday", "winre", "bitlocker"]):
        cats.add("windows")

    # Android
    if any(k in text for k in ["android", "play store", "play protect", "one ui", "google pixel", "apk malware"]):
        cats.add("android")

    # Microsoft 365
    if any(k in text for k in ["microsoft 365", "office 365", "m365", "entra id", "exchange online", "microsoft teams", "sharepoint", "intune", "purview", "copilot", "onedrive"]):
        cats.add("m365")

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
        "cyber": "🛡️ Cyber Security & Analize",
        "windows": "🪟 Windows & Patching (vklj. Windows 11)",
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
            "win11": ("🪟 Windows 11", "cat-win11"),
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
      --title-grad: l
