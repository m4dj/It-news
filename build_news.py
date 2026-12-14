import os
import re
import html
import json
import math
import zlib
import struct
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher
from zoneinfo import ZoneInfo

import feedparser
import requests

# --- NASTAVITVE ---
DAYS_BACK = 7
WINTER_THEME = True  # Za izklop zimske preobleke spremeni True v False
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

# Seznam vseh virov
FEEDS = [
    # 🔴 Kritična opozorila & uradni viri
    {"name": "SI-CERT", "url": "https://www.cert.si/feed/", "category": "critical", "priority": 10, "max_items": 15},
    {"name": "CISA Advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml", "category": "critical", "priority": 9, "max_items": 15},
    {"name": "MSRC Blog", "url": "https://msrc.microsoft.com/blog/feed", "category": "critical", "priority": 9, "max_items": 10},
    {"name": "MSRC Updates", "url": "https://api.msrc.microsoft.com/update-guide/rss", "category": "critical", "priority": 7, "max_items": 15},
    {"name": "ZDI Advisories", "url": "https://www.zerodayinitiative.com/rss/published", "category": "critical", "priority": 7, "max_items": 12},
    {"name": "Google TAG", "url": "https://blog.google/threat-analysis-group/rss/", "category": "critical", "priority": 9, "max_items": 10},

    # 🦠 Malware, Social Apps & Prevare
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
    {"name": "M365 Message Center", "url": "https://mc.merill.net/rss.xml", "category": "m365", "priority": 9, "max_items": 18},
    {"name": "O365 for IT Pros", "url": "https://office365itpros.com/feed/", "category": "m365", "priority": 10, "max_items": 15},
    {"name": "Office Watch", "url": "https://office-watch.com/feed/", "category": "m365", "priority": 9, "max_items": 15},
    {"name": "O365 Reports", "url": "https://o365reports.com/feed/", "category": "m365", "priority": 8, "max_items": 12},
    {"name": "Petri IT", "url": "https://petri.com/feed/", "category": "m365", "priority": 8, "max_items": 15},
    {"name": "M365 Blog", "url": "https://www.microsoft.com/en-us/microsoft-365/blog/feed/", "category": "m365", "priority": 7, "max_items": 12},

    # 🔐 Microsoft Azure & Entra (Oblačna infrastruktura & Identiteta)
    {
        "name": "MS Entra Blog",
        "url": "https://techcommunity.microsoft.com/t5/s/gxcuf89792/rss/board?board.id=microsoft-entra-blog",
        "category": "entra",
        "priority": 10,
        "max_items": 12
    },
    {
        "name": "Azure Blog",
        "url": "https://azure.microsoft.com/en-us/blog/feed/",
        "category": "entra",
        "priority": 8,
        "max_items": 10
    },
    {
        "name": "Azure Updates",
        "url": "https://www.microsoft.com/releasecommunications/api/v2/azure/rss",
        "category": "entra",
        "priority": 7,
        "max_items": 10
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

    # 🍎 Apple / iOS varnost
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
    ("dark web", 20), ("leaked", 18),
    ("major change", 24), ("retirement", 20), ("admin impact", 16), ("action required", 24)
]

PRODUCT_KEYWORDS = [
    ("windows 11", 18), ("24h2", 14), ("25h2", 14), ("26h1", 14), ("kb50", 14),
    ("windows 10", 12), ("windows server", 18), ("defender", 15),
    ("microsoft 365", 16), ("office 365", 16), ("entra", 18), ("azure", 16), ("key vault", 16), ("exchange", 20),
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


# --- GENERATOR IKON ŠČITA ZA TELEFON ---
def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    chunk = chunk_type + data
    return struct.pack("!I", len(data)) + chunk + struct.pack("!I", zlib.crc32(chunk) & 0xFFFFFFFF)


def _dist_to_seg(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
    dx, dy = x2 - x1, y2 - y1
    l2 = dx * dx + dy * dy
    if l2 == 0.0:
        return math.hypot(px - x1, py - y1)
    t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / l2))
    return math.hypot(px - (x1 + t * dx), py - (y1 + t * dy))


def _render_shield_rgba(size: int, transparent_outside: bool = True) -> list[bytes]:
    pts = [
        (0.0, -0.68), (0.56, -0.46), (0.56, -0.02), (0.48, 0.26),
        (0.28, 0.50), (0.0, 0.70), (-0.28, 0.50), (-0.48, 0.26),
        (-0.56, -0.02), (-0.56, -0.46)
    ]
    n_pts = len(pts)
    aa = 2.4 / size
    shield_scale = 0.66
    aa_s = aa / shield_scale

    box_half = 0.91 if transparent_outside else 0.80
    box_rad = 0.28 if transparent_outside else 0.24
    rows = []

    for y in range(size):
        ny = (y + 0.5) / size * 2.0 - 1.0
        row = bytearray(size * 4)
        for x in range(size):
            nx = (x + 0.5) / size * 2.0 - 1.0

            qx = abs(nx) - (box_half - box_rad)
            qy = abs(ny) - (box_half - box_rad)
            d_box = math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - box_rad

            if transparent_outside:
                box_a = max(0.0, min(1.0, -d_box / aa + 0.5))
                if box_a <= 0.0:
                    idx = x * 4
                    row[idx] = row[idx + 1] = row[idx + 2] = row[idx + 3] = 0
                    continue
            else:
                box_a = 1.0

            r2 = nx * nx + ny * ny
            glow = max(0.0, 1.0 - r2 * 1.45)
            out_r = 11 + int(10 * glow)
            out_g = 15 + int(42 * glow)
            out_b = 23 + int(34 * glow)

            border_dist = abs(d_box + 0.022)
            if border_dist < 0.028 and d_box <= 0.01:
                b_a = max(0.0, min(1.0, (0.026 - border_dist) / aa))
                t_diag = max(0.0, min(1.0, (nx + ny + 1.8) / 3.6))
                br_r = int(56 + (34 - 56) * t_diag)
                br_g = int(189 + (197 - 189) * t_diag)
                br_b = int(248 + (94 - 248) * t_diag)
                out_r = int(out_r * (1.0 - b_a * 0.85) + br_r * (b_a * 0.85))
                out_g = int(out_g * (1.0 - b_a * 0.85) + br_g * (b_a * 0.85))
                out_b = int(out_b * (1.0 - b_a * 0.85) + br_b * (b_a * 0.85))

            sx = nx / shield_scale
            sy = ny / shield_scale
            inside = True
            min_d = 999.0
            for i in range(n_pts):
                x1, y1 = pts[i]
                x2, y2 = pts[(i + 1) % n_pts]
                cross = (x2 - x1) * (sy - y1) - (y2 - y1) * (sx - x1)
                if cross < 0.0:
                    inside = False
                d = _dist_to_seg(sx, sy, x1, y1, x2, y2)
                if d < min_d:
                    min_d = d

            sd = min_d if inside else -min_d
            shield_a = max(0.0, min(1.0, sd / aa_s + 0.5))

            if shield_a > 0.0:
                t_grad = max(0.0, min(1.0, (sy + 0.68) / 1.38))
                sh_r = int(56 + (22 - 56) * t_grad)
                sh_g = int(189 + (197 - 189) * t_grad)
                sh_b = int(248 + (94 - 248) * t_grad)

                if 0.0 < sd < 0.055:
                    sh_r = min(255, sh_r + 50)
                    sh_g = min(255, sh_g + 40)
                    sh_b = min(255, sh_b + 35)

                d_chk = min(
                    _dist_to_seg(sx, sy, -0.22, 0.03, -0.04, 0.21),
                    _dist_to_seg(sx, sy, -0.04, 0.21, 0.27, -0.15)
                )
                chk_a = max(0.0, min(1.0, (0.072 - d_chk) / aa_s + 0.5))
                if chk_a > 0.0:
                    sh_r = int(sh_r * (1.0 - chk_a) + 255 * chk_a)
                    sh_g = int(sh_g * (1.0 - chk_a) + 255 * chk_a)
                    sh_b = int(sh_b * (1.0 - chk_a) + 255 * chk_a)

                out_r = int(out_r * (1.0 - shield_a) + sh_r * shield_a)
                out_g = int(out_g * (1.0 - shield_a) + sh_g * shield_a)
                out_b = int(out_b * (1.0 - shield_a) + sh_b * shield_a)

            idx = x * 4
            row[idx] = out_r
            row[idx + 1] = out_g
            row[idx + 2] = out_b
            row[idx + 3] = int(255 * box_a)
        rows.append(bytes(row))
    return rows


def _write_png(filepath: str, rows: list[bytes], size: int):
    raw = b"".join(b"\x00" + r for r in rows)
    ihdr = struct.pack("!IIBBBBB", size, size, 8, 6, 0, 0, 0)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n" +
        _png_chunk(b"IHDR", ihdr) +
        _png_chunk(b"IDAT", zlib.compress(raw, level=6)) +
        _png_chunk(b"IEND", b"")
    )
    with open(filepath, "wb") as f:
        f.write(png_bytes)


def _upscale_2x(rows_256: list[bytes]) -> list[bytes]:
    rows_512 = []
    for r in rows_256:
        doubled = bytearray(512 * 4)
        for x in range(256):
            px = r[x * 4:(x + 1) * 4]
            doubled[x * 8:x * 8 + 4] = px
            doubled[x * 8 + 4:x * 8 + 8] = px
        b_row = bytes(doubled)
        rows_512.append(b_row)
        rows_512.append(b_row)
    return rows_512


def generate_pwa_assets(output_dir: str):
    _write_png(os.path.join(output_dir, "icon-192.png"), _render_shield_rgba(192, True), 192)
    _write_png(os.path.join(output_dir, "icon-512.png"), _upscale_2x(_render_shield_rgba(256, True)), 512)
    _write_png(os.path.join(output_dir, "apple-touch-icon.png"), _render_shield_rgba(192, False), 192)
    _write_png(os.path.join(output_dir, "icon-maskable-512.png"), _upscale_2x(_render_shield_rgba(256, False)), 512)

    svg_icon = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="cyberB" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="100%" stop-color="#22c55e"/>
    </linearGradient>
  </defs>
  <rect x="3" y="3" width="58" height="58" rx="16" fill="#0b0f17" stroke="url(#cyberB)" stroke-width="2.2"/>
  <path d="M32 16L19 21.5v9.2c0 8.2 5.4 15.5 13 17.5 7.6-2 13-9.3 13-17.5v-9.2L32 16z" fill="url(#cyberB)" stroke="#a7f3d0" stroke-width="1"/>
  <path d="M27 32.5l3.5 3.5 7-7.5" fill="none" stroke="#ffffff" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"""
    with open(os.path.join(output_dir, "favicon.svg"), "w", encoding="utf-8") as f:
        f.write(svg_icon)

    manifest = {
        "name": "IT & Security Radar",
        "short_name": "IT Radar",
        "description": "Sveže varnostne, Windows, M365 in mobilne novice zadnjih 7 dni.",
        "start_url": "./",
        "display": "standalone",
        "background_color": "#0b0f17",
        "theme_color": "#0b0f17",
        "icons": [
            {"src": "icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
            {"src": "icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
            {"src": "icon-maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"}
        ]
    }
    with open(os.path.join(output_dir, "manifest.webmanifest"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)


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

    if any(k in title_low for k in ["windows 11", "win11", "24h2", "25h2", "26h1"]) and art["category"] in ("windows", "software"):
        art["pill_override"] = "win11"

    # Microsoft 365
    if any(k in text for k in ["microsoft 365", "office 365", "m365", "exchange online", "microsoft teams", "sharepoint", "intune", "purview", "copilot", "onedrive"]):
        cats.add("m365")

    # Microsoft Azure & Entra
    if any(k in text for k in ["entra id", "microsoft entra", "azure", "aks ", "key vault", "cosmos db", "app service", "conditional access", "global secure access", "identity protection"]):
        cats.add("entra")
        if any(k in title_low for k in ["entra", "azure"]) and art["category"] in ("m365", "cyber"):
            art["category"] = "entra"
        if any(k in text for k in ["entra id", "microsoft entra", "azure ad", "conditional access"]):
            cats.add("m365")

    # Malware / Social Apps & Scams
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

    # Apple / iPhone / iOS
    if any(k in text for k in ["iphone", "ios ", "ipados", "webkit", "imessage", "apple zero-day", "app store"]):
        cats.add("iphone")

    art["categories"] = cats


def fetch_m365_status(now_utc: datetime) -> dict:
    result = {
        "state": "unknown",
        "active_count": 0,
        "headline": "Statusa ni bilo mogoče preveriti",
        "headline_en": "Unable to verify status",
        "details": "Kliknite spodnjo povezavo za ročni vpogled v Microsoft Service Health.",
        "details_en": "Click the link below to open Microsoft Service Health directly.",
        "updated": "neznano",
        "incidents": [],
    }
    cutoff_48h = now_utc - timedelta(hours=48)
    found_items = []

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
                if (not title_clean or is_guid(title_clean)) and not msg_clean:
                    continue
                if not title_clean or is_guid(title_clean):
                    title_clean = "Microsoft 365 Service Notice"

                found_items.append({
                    "title": title_clean,
                    "summary": msg_clean,
                    "time": "recent",
                    "resolved": bool(is_resolved_flag) or ("resolved" in status_val or "restored" in status_val)
                })
    except Exception as e:
        print(f"[OPOZORILO] MS365 JSON status: {e}")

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
                        title = "Microsoft 365 Service Notice"
                    dt_str = dt.astimezone(LOCAL_TZ).strftime("%d.%m. %H:%M")
                    found_items.append({
                        "title": title,
                        "summary": desc,
                        "time": dt_str,
                        "resolved": False
                    })
    except Exception as e:
        print(f"[OPOZORILO] MS365 RSS status: {e}")

    # 3. Uradni Azure Status RSS (vpliva na jedrno infrastrukturo, Entra & M365)
    for az_url in (
        "https://rssfeed.azure.status.microsoft/en-us/status/feed/",
        "https://azure.status.microsoft/en-us/status/feed/",
    ):
        try:
            r_az = requests.get(az_url, headers=HEADERS, timeout=12)
            if r_az.status_code == 200:
                if result["state"] == "unknown":
                    result["state"] = "ok"
                parsed_az = feedparser.parse(r_az.content)
                for entry in parsed_az.entries[:5]:
                    t_struct = entry.get("published_parsed") or entry.get("updated_parsed")
                    if not t_struct:
                        continue
                    dt = datetime(*t_struct[:6], tzinfo=timezone.utc)
                    if dt >= cutoff_48h:
                        title = clean_html(entry.get("title", "Azure Status"))
                        desc = clean_html(entry.get("summary") or entry.get("description") or "")
                        dt_str = dt.astimezone(LOCAL_TZ).strftime("%d.%m. %H:%M")
                        found_items.append({
                            "title": f"[Azure] {title}",
                            "summary": desc,
                            "time": dt_str,
                            "resolved": False
                        })
                break
        except Exception as e:
            print(f"[OPOZORILO] Azure RSS status ({az_url}): {e}")

    if found_items:
        active_items = []
        for it in found_items:
            blob = f"{it['title']} {it['summary']}".lower()
            text_resolved = any(w in blob for w in ["resolved", "restored", "all products are operational", "mitigated", "completed", "no active", "healthy", "operating normally"])
            if not it.get("resolved") and not text_resolved:
                active_items.append(it)

        result["incidents"] = found_items[:4]
        result["active_count"] = len(active_items)
        if active_items:
            result["state"] = "warning"
            result["headline"] = active_items[0]["title"]
            result["headline_en"] = active_items[0]["title"]
            result["details"] = active_items[0]["summary"] or "Zaznana aktivna motnja storitev Microsoft 365 / Azure."
            result["details_en"] = active_items[0]["summary"] or "Active Microsoft 365 / Azure service disruption detected."
        elif result["state"] == "ok":
            result["headline"] = "Vse storitve delujejo normalno"
            result["headline_en"] = "All services are operational"
            result["details"] = f"Nedavni razrešeni zapisi: {found_items[0]['title']}"
            result["details_en"] = f"Recently resolved: {found_items[0]['title']}"
    elif result["state"] == "ok":
        result["headline"] = "Vse storitve delujejo normalno"
        result["headline_en"] = "All services are operational"
        result["details"] = "Na javnih portalih M365 in Azure Status trenutno ni aktivnih globalnih izpadov."
        result["details_en"] = "No active global outages reported on M365 or Azure Status portals."

    result["updated"] = now_utc.astimezone(LOCAL_TZ).strftime("%d.%m.%y ob %H:%M")
    return result


def fetch_impossible_cloud_status(now_utc: datetime) -> dict:
    """Preveri status storitev na status.impossiblecloud.com (vključno z 24h opozorilom)."""
    result = {
        "state": "unknown",
        "active_count": 0,
        "recent_24h_count": 0,
        "headline": "Statusa ni bilo mogoče preveriti",
        "headline_en": "Unable to verify status",
        "details": "Kliknite povezavo za neposreden vpogled na status.impossiblecloud.com.",
        "details_en": "Click the link to view status.impossiblecloud.com directly.",
        "updated": now_utc.astimezone(LOCAL_TZ).strftime("%d.%m.%y ob %H:%M"),
        "components": [],
        "incidents": [],
    }
    cutoff_7d = now_utc - timedelta(days=7)
    cutoff_24h = now_utc - timedelta(hours=24)

    try:
        r = requests.get("https://status.impossiblecloud.com/api/v2/summary.json", headers=HEADERS, timeout=14)
        if r.status_code == 200:
            data = r.json()
            status_obj = data.get("status", {})
            indicator = str(status_obj.get("indicator", "none")).lower()
            desc = str(status_obj.get("description", "All Systems Operational"))

            comps = []
            degraded_comps = []
            for c in data.get("components", []):
                cname = c.get("name", "")
                cstatus = c.get("status", "operational")
                if not cname or c.get("group", False):
                    continue
                comps.append({"name": cname, "status": cstatus})
                if cstatus != "operational":
                    degraded_comps.append(f"{cname} ({cstatus})")
            result["components"] = comps

            active_incs = []
            for inc in data.get("incidents", []):
                inc_name = inc.get("name", "Incident")
                inc_status = inc.get("status", "")
                updates = inc.get("incident_updates", [])
                latest_msg = clean_html(updates[0].get("body", "")) if updates else ""
                active_incs.append({
                    "title": inc_name,
                    "status": inc_status,
                    "summary": latest_msg,
                    "time": "aktivno"
                })

            result["active_count"] = len(active_incs) + (1 if (not active_incs and (indicator != "none" or degraded_comps)) else 0)
            if result["active_count"] > 0 or indicator != "none":
                result["state"] = "warning"
                result["headline"] = active_incs[0]["title"] if active_incs else desc
                result["headline_en"] = result["headline"]
                if active_incs and active_incs[0]["summary"]:
                    result["details"] = active_incs[0]["summary"]
                elif degraded_comps:
                    result["details"] = "Prizadete komponente: " + ", ".join(degraded_comps)
                else:
                    result["details"] = desc
                result["details_en"] = result["details"]
            else:
                result["state"] = "ok"
                result["headline"] = "Vsi sistemi delujejo normalno"
                result["headline_en"] = "All Systems Operational"
                result["details"] = f"Status: {desc} ({len(comps)} komponent preverjenih)."
                result["details_en"] = f"Status: {desc} ({len(comps)} components checked)."

            try:
                r_inc = requests.get("https://status.impossiblecloud.com/api/v2/incidents.json", headers=HEADERS, timeout=14)
                if r_inc.status_code == 200:
                    inc_data = r_inc.json()
                    seen_titles = set()
                    recent_list = []
                    recent_24h = 0
                    for inc in active_incs:
                        seen_titles.add(inc["title"])
                        recent_list.append(inc)
                    for inc in inc_data.get("incidents", [])[:10]:
                        created = inc.get("created_at", "")
                        updated = inc.get("updated_at") or created
                        if not created:
                            continue
                        try:
                            dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                            dt_upd = datetime.fromisoformat(updated.replace("Z", "+00:00"))
                        except Exception:
                            continue
                        if dt < cutoff_7d and dt_upd < cutoff_7d:
                            continue
                        if dt >= cutoff_24h or dt_upd >= cutoff_24h:
                            recent_24h += 1
                        inc_name = inc.get("name", "Incident")
                        if inc_name in seen_titles:
                            continue
                        seen_titles.add(inc_name)
                        inc_status = inc.get("status", "resolved")
                        updates = inc.get("incident_updates", [])
                        latest_msg = clean_html(updates[0].get("body", "")) if updates else ""
                        recent_list.append({
                            "title": inc_name,
                            "status": inc_status,
                            "summary": latest_msg,
                            "time": dt.astimezone(LOCAL_TZ).strftime("%d.%m. %H:%M")
                        })
                    result["incidents"] = recent_list[:5]
                    result["recent_24h_count"] = recent_24h
                    if result["state"] == "ok" and recent_24h > 0:
                        result["state"] = "recent"
                        result["headline"] = "Nedavni incident v zadnjih 24 urah (razrešen)"
                        result["headline_en"] = "Recent incident in the last 24h (resolved)"
                        if recent_list:
                            result["details"] = f"Zadnji dogodek: {recent_list[0]['title']}"
                            result["details_en"] = f"Latest event: {recent_list[0]['title']}"
            except Exception as e:
                print(f"[OPOZORILO] Impossible Cloud incidents.json: {e}")

            return result
    except Exception as e:
        print(f"[OPOZORILO] Impossible Cloud v2 summary: {e}")

    for feed_url in ("https://status.impossiblecloud.com/history.atom", "https://status.impossiblecloud.com/history.rss"):
        try:
            r_feed = requests.get(feed_url, headers=HEADERS, timeout=12)
            if r_feed.status_code == 200:
                parsed = feedparser.parse(r_feed.content)
                result["state"] = "ok"
                result["headline"] = "Preverjeno prek statusnega RSS"
                result["headline_en"] = "Checked via status RSS"
                recent_list = []
                active_cnt = 0
                recent_24h = 0
                for entry in parsed.entries[:6]:
                    t_struct = entry.get("published_parsed") or entry.get("updated_parsed")
                    if not t_struct:
                        continue
                    dt = datetime(*t_struct[:6], tzinfo=timezone.utc)
                    if dt < cutoff_7d:
                        continue
                    if dt >= cutoff_24h:
                        recent_24h += 1
                    t_txt = clean_html(entry.get("title", "Obvestilo"))
                    s_txt = clean_html(entry.get("summary") or entry.get("description") or "")
                    blob = f"{t_txt} {s_txt}".lower()
                    is_res = any(w in blob for w in ["resolved", "completed", "operational", "restored"])
                    if not is_res and dt >= (now_utc - timedelta(hours=36)):
                        active_cnt += 1
                    recent_list.append({
                        "title": t_txt,
                        "status": "resolved" if is_res else "active",
                        "summary": s_txt,
                        "time": dt.astimezone(LOCAL_TZ).strftime("%d.%m. %H:%M")
                    })
                result["incidents"] = recent_list[:5]
                result["active_count"] = active_cnt
                result["recent_24h_count"] = recent_24h
                if active_cnt > 0:
                    result["state"] = "warning"
                    result["headline"] = recent_list[0]["title"]
                    result["headline_en"] = recent_list[0]["title"]
                    result["details"] = recent_list[0]["summary"]
                    result["details_en"] = recent_list[0]["summary"]
                elif recent_24h > 0:
                    result["state"] = "recent"
                    result["headline"] = "Nedavni incident v zadnjih 24 urah (razrešen)"
                    result["headline_en"] = "Recent incident in the last 24h (resolved)"
                    result["details"] = recent_list[0]["title"]
                    result["details_en"] = recent_list[0]["title"]
                else:
                    result["details"] = "Trenutno ni aktivnih incidentov."
                    result["details_en"] = "No active incidents right now."
                return result
        except Exception:
            pass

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
            summary = f"{desc} Action: {action}"
            if ransom == "Known":
                summary = "⚠️ Ransomware campaign linked! " + summary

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


def format_time_ago_pair(dt: datetime, now_utc: datetime) -> tuple[str, str]:
    diff = now_utc - dt
    hours = int(diff.total_seconds() // 3600)
    if hours < 1:
        mins = max(1, int(diff.total_seconds() // 60))
        return f"pred {mins} min", f"{mins}m ago"
    if hours < 24:
        return f"pred {hours} h", f"{hours}h ago"
    days = hours // 24
    sl = "pred 1 dnevom" if days == 1 else f"pred {days} dnevi"
    en = f"{days}d ago"
    return sl, en


def build_sources_html(source_stats: list[dict]) -> str:
    cat_names = {
        "critical": ("🔴 Kritična varnost & Opozorila", "🔴 Critical Security & Advisories"),
        "cyber": ("🛡️ Cyber Security & Analize", "🛡️ Cyber Security & Analysis"),
        "malware": ("🦠 Malware & Prevare", "🦠 Malware & Scams"),
        "darkweb": ("🕵️ Darkweb & Uhajanje podatkov", "🕵️ Darkweb & Data Breaches"),
        "m365": ("☁️ Microsoft 365 & Office", "☁️ Microsoft 365 & Office"),
        "entra": ("🔐 Azure & Entra", "🔐 Azure & Entra"),
        "windows": ("🪟 Windows & Windows 11", "🪟 Windows & Windows 11"),
        "software": ("📦 Programi & Posodobitve", "📦 Software & Updates"),
        "android": ("📱 Android", "📱 Android"),
        "iphone": ("🍎 Apple / iOS", "🍎 Apple / iOS"),
    }
    groups = {}
    for s in source_stats:
        groups.setdefault(s["category"], []).append(s)

    blocks = []
    for cat_key, (title_sl, title_en) in cat_names.items():
        items = groups.get(cat_key, [])
        if not items:
            continue
        rows = []
        for s in items:
            dot = "🟢" if s["ok"] else "🔴"
            rows.append(
                f'<li><span class="src-name">{dot} {html.escape(s["name"])}</span>'
                f'<span class="src-count">{s["count"]} <span class="i18n" data-sl="novic" data-en="items">novic</span></span></li>'
            )
        blocks.append(
            f'<div class="src-group"><h4 class="i18n" data-sl="{html.escape(title_sl)}" data-en="{html.escape(title_en)}">{html.escape(title_sl)}</h4><ul>{"".join(rows)}</ul></div>'
        )
    return "\n".join(blocks)


def build_m365_panel_html(m365_status: dict, articles: list[dict], now_utc: datetime) -> str:
    cutoff_48h = now_utc - timedelta(hours=48)
    outage_news = [
        a for a in articles
        if ("m365" in a["categories"] or "entra" in a["categories"])
        and a["published"] >= cutoff_48h
        and any(k in f"{a['title']} {a['summary']}".lower() for k in ["outage", "down", "service health", "degradation", "incident", "unavailable"])
    ][:3]

    recent_24h_outage = any(a["published"] >= (now_utc - timedelta(hours=24)) for a in outage_news)
    if m365_status["state"] == "ok" and recent_24h_outage:
        m365_status["state"] = "warning"
        m365_status["active_count"] = max(1, m365_status.get("active_count", 0))
        m365_status["headline"] = "Poročila o možnih motnjah M365 / Azure"
        m365_status["headline_en"] = "Potential M365 / Azure disruption reports"
        m365_status["details"] = outage_news[0]["title"]
        m365_status["details_en"] = outage_news[0]["title"]

    incidents_html = ""
    if m365_status["incidents"]:
        lis = "".join(
            f'<li><strong>{html.escape(i["title"])}</strong> ({html.escape(i["time"])}): {html.escape(i["summary"])}</li>'
            for i in m365_status["incidents"]
        )
        incidents_html = (
            '<div class="health-sub">'
            '<strong class="i18n" data-sl="Zadnji zapisi (M365 & Azure Status):" data-en="Recent entries (M365 & Azure Status):">Zadnji zapisi (M365 &amp; Azure Status):</strong>'
            f'<ul>{lis}</ul></div>'
        )

    news_html = ""
    if outage_news:
        n_lis = "".join(
            f'<li><a href="{html.escape(a["link"])}" target="_blank" rel="noopener noreferrer">{html.escape(a["title"])}</a> <span class="muted">({html.escape(a["source"])})</span></li>'
            for a in outage_news
        )
        news_html = (
            '<div class="health-sub">'
            '<strong class="i18n" data-sl="Novice o izpadih M365 / Azure (zadnjih 48h):" data-en="M365 / Azure outage reports (last 48h):">Novice o izpadih M365 / Azure (zadnjih 48h):</strong>'
            f'<ul>{n_lis}</ul></div>'
        )

    return f"""
      <div class="health-top">
        <div>
          <div class="health-headline i18n" data-sl="{html.escape(m365_status['headline'])}" data-en="{html.escape(m365_status['headline_en'])}">{html.escape(m365_status["headline"])}</div>
          <div class="health-desc i18n" data-sl="{html.escape(m365_status['details'])}" data-en="{html.escape(m365_status['details_en'])}">{html.escape(m365_status["details"])}</div>
        </div>
        <div class="health-links">
          <a href="https://status.cloud.microsoft/m365/" target="_blank" rel="noopener noreferrer" class="health-link-btn"><span class="i18n" data-sl="Odpri status.cloud.microsoft" data-en="Open status.cloud.microsoft">Odpri status.cloud.microsoft</span> ↗</a>
          <a href="https://azure.status.microsoft/" target="_blank" rel="noopener noreferrer" class="health-link-btn">Azure Status ↗</a>
        </div>
      </div>
      {incidents_html}
      {news_html}
      <div class="health-foot"><span class="i18n" data-sl="Preverjeno ob zadnji osvežitvi:" data-en="Checked at last refresh:">Preverjeno ob zadnji osvežitvi:</span> {html.escape(m365_status["updated"])}</div>
    """


def build_ic_panel_html(ic_status: dict) -> str:
    comps_html = ""
    if ic_status["components"]:
        pills = []
        for c in ic_status["components"]:
            st = c["status"]
            cls = "comp-ok" if st == "operational" else "comp-warn"
            dot = "🟢" if st == "operational" else "🔴"
            pills.append(f'<span class="comp-pill {cls}">{dot} {html.escape(c["name"])}</span>')
        comps_html = (
            '<div class="health-sub">'
            '<strong class="i18n" data-sl="Stanje komponent:" data-en="Components status:">Stanje komponent:</strong>'
            f'<div class="comp-grid">{"".join(pills)}</div></div>'
        )

    incidents_html = ""
    if ic_status["incidents"]:
        lis = "".join(
            f'<li><strong>{html.escape(i["title"])}</strong> <span class="muted">[{html.escape(i["status"])} • {html.escape(i["time"])}]</span>'
            + (f'<div class="muted">{html.escape(i["summary"])}</div>' if i["summary"] else "")
            + '</li>'
            for i in ic_status["incidents"]
        )
        incidents_html = (
            '<div class="health-sub">'
            '<strong class="i18n" data-sl="Nedavni incidenti in obvestila (zadnjih 7 dni):" data-en="Recent incidents & notices (last 7 days):">Nedavni incidenti in obvestila (zadnjih 7 dni):</strong>'
            f'<ul>{lis}</ul></div>'
        )

    return f"""
      <div class="health-top">
        <div>
          <div class="health-headline i18n" data-sl="{html.escape(ic_status['headline'])}" data-en="{html.escape(ic_status['headline_en'])}">{html.escape(ic_status["headline"])}</div>
          <div class="health-desc i18n" data-sl="{html.escape(ic_status['details'])}" data-en="{html.escape(ic_status['details_en'])}">{html.escape(ic_status["details"])}</div>
        </div>
        <div class="health-links">
          <a href="https://status.impossiblecloud.com/" target="_blank" rel="noopener noreferrer" class="health-link-btn"><span class="i18n" data-sl="Odpri status.impossiblecloud.com" data-en="Open status.impossiblecloud.com">Odpri status.impossiblecloud.com</span> ↗</a>
        </div>
      </div>
      {comps_html}
      {incidents_html}
      <div class="health-foot"><span class="i18n" data-sl="Preverjeno ob zadnji osvežitvi:" data-en="Checked at last refresh:">Preverjeno ob zadnji osvežitvi:</span> {html.escape(ic_status["updated"])}</div>
    """


def build_html(articles: list[dict], source_stats: list[dict], m365_status: dict, ic_status: dict, now_utc: datetime) -> str:
    now_local = now_utc.astimezone(LOCAL_TZ).strftime("%d.%m.%y ob %H:%M")
    now_local_en = now_utc.astimezone(LOCAL_TZ).strftime("%d.%m.%y at %H:%M")
    total_count = len(articles)
    urgent_count = sum(1 for a in articles if a["score"] >= 75)
    kev_count = sum(1 for a in articles if a["source"] == "CISA KEV")
    source_count = len(source_stats)
    sources_modal_body = build_sources_html(source_stats)
    m365_panel_html = build_m365_panel_html(m365_status, articles, now_utc)
    ic_panel_html = build_ic_panel_html(ic_status)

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

    ic_cloud_svg = '<svg class="ico-svg" viewBox="0 0 24 24" fill="#ffffff" stroke="rgba(100,116,139,0.55)" stroke-width="1.2" aria-hidden="true"><path d="M19.35 10.04A7.49 7.49 0 0 0 12 4C9.11 4 6.6 5.64 5.35 8.04A5.994 5.994 0 0 0 0 14c0 3.31 2.69 6 6 6h13c2.76 0 5-2.24 5-5 0-2.64-2.05-4.78-4.65-4.96z"/></svg>'
    ic_alerts = ic_status.get("active_count", 0)
    if ic_status["state"] == "warning":
        ic_btn_cls = "health-warn"
        ic_dot = '<span class="dot-warn"></span>'
        ic_label = f"Impossible {ic_cloud_svg} ({max(1, ic_alerts)})"
    elif ic_status["state"] == "recent":
        ic_btn_cls = "health-recent"
        ic_dot = '<span class="dot-recent"></span>'
        ic_label = f"Impossible {ic_cloud_svg}: OK (24h: {ic_status.get('recent_24h_count', 1)})"
    elif ic_status["state"] == "ok":
        ic_btn_cls = "health-ok"
        ic_dot = '<span class="dot-ok"></span>'
        ic_label = f"Impossible {ic_cloud_svg}: OK (0)"
    else:
        ic_btn_cls = "health-unk"
        ic_dot = "❔"
        ic_label = f"Impossible {ic_cloud_svg}"

    cloud_svg = '<svg class="ico-svg" viewBox="0 0 24 24" fill="#38bdf8" aria-hidden="true"><path d="M19.35 10.04A7.49 7.49 0 0 0 12 4C9.11 4 6.6 5.64 5.35 8.04A5.994 5.994 0 0 0 0 14c0 3.31 2.69 6 6 6h13c2.76 0 5-2.24 5-5 0-2.64-2.05-4.78-4.65-4.96z"/></svg>'
    cyber_shield_svg = '<svg class="ico-svg" viewBox="0 0 24 24" fill="#22c55e" aria-hidden="true"><path d="M12 2L4 5.5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5.5L12 2z"/></svg>'
    share_svg = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>'

    cards_html = []
    for art in articles:
        pill_key = art.get("pill_override") or art["category"]
        cats_str = " ".join(sorted(art["categories"]))
        score = art["score"]
        ts = int(art["published"].timestamp())

        if score >= 90:
            badge_html = '<span class="badge badge-urgent i18n" data-sl="🔥 NUJNO" data-en="🔥 URGENT">🔥 NUJNO</span>'
        elif score >= 60:
            badge_html = '<span class="badge badge-imp i18n" data-sl="⚡ POMEMBNO" data-en="⚡ IMPORTANT">⚡ POMEMBNO</span>'
        else:
            badge_html = ""

        cat_labels = {
            "critical": ("🔴 Varnostno opozorilo", "🔴 Security Alert", "cat-critical", ""),
            "cyber": ("Cyber Security", "Cyber Security", "cat-cyber", cyber_shield_svg),
            "malware": ("🦠 Malware", "🦠 Malware", "cat-malware", ""),
            "darkweb": ("🕵️ Darkweb & Uhani", "🕵️ Darkweb & Leaks", "cat-darkweb", ""),
            "m365": ("Microsoft 365", "Microsoft 365", "cat-m365", cloud_svg),
            "entra": ("🔐 Azure & Entra", "🔐 Azure & Entra", "cat-entra", ""),
            "win11": ("🪟 Windows 11", "🪟 Windows 11", "cat-win11", ""),
            "windows": ("🪟 Windows & Patching", "🪟 Windows & Patching", "cat-windows", ""),
            "software": ("📦 Programi", "📦 Software", "cat-software", ""),
            "android": ("📱 Android", "📱 Android", "cat-android", ""),
            "iphone": ("🍎 Apple", "🍎 Apple", "cat-iphone", ""),
        }
        lbl_sl, lbl_en, cat_cls, icon_svg = cat_labels.get(pill_key, ("📰 Novice", "📰 News", "cat-cyber", ""))
        cat_inner = f'{icon_svg}<span class="i18n" data-sl="{html.escape(lbl_sl)}" data-en="{html.escape(lbl_en)}">{html.escape(lbl_sl)}</span>'

        tags_html = "".join(f'<span class="tag">{html.escape(t)}</span>' for t in art["tags"])
        also_html = ""
        if art["also_reported"]:
            others = ", ".join(html.escape(s) for s in art["also_reported"][:4])
            also_html = f'<div class="also"><span class="i18n" data-sl="Poročajo tudi:" data-en="Also reported by:">Poročajo tudi:</span> <span>{others}</span></div>'

        local_dt_str = art["published"].astimezone(LOCAL_TZ).strftime("%d.%m.%y %H:%M")
        ago_sl, ago_en = format_time_ago_pair(art["published"], now_utc)
        link_esc = html.escape(art["link"])
        title_esc = html.escape(art["title"])
        summary_esc = html.escape(art["summary"])
        source_esc = html.escape(art["source"])

        cards_html.append(f"""
        <article class="card" data-categories="{cats_str}" data-score="{score}" data-ts="{ts}" data-url="{link_esc}" data-title="{title_esc}" data-source="{source_esc}" data-summary="{summary_esc}">
          <div class="card-meta">
            <span class="cat-pill {cat_cls}">{cat_inner}</span>
            <span class="source">{source_esc}</span>
            <span class="time i18n" title="{local_dt_str}" data-sl="{ago_sl}" data-en="{ago_en}">{ago_sl}</span>
            {badge_html}
          </div>
          <h2 class="card-title">
            <a href="{link_esc}" target="_blank" rel="noopener noreferrer" onclick="markRead(this)">{title_esc}</a>
          </h2>
          <p class="card-summary">{summary_esc}</p>
          <div class="card-footer">
            <div class="card-footer-info">
              <div class="tags">{tags_html}</div>
              {also_html}
            </div>
            <button class="share-btn" type="button" onclick="shareArticle(this)" title="Deli objavo / Share" aria-label="Deli objavo / Share">{share_svg}</button>
          </div>
        </article>
        """)

    cards_joined = "\n".join(cards_html)

    template = """<!DOCTYPE html>
<html lang="sl">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>IT &amp; Security Radar</title>
  <meta name="theme-color" content="#0b0f17">
  <link rel="manifest" href="manifest.webmanifest">
  <link rel="icon" type="image/svg+xml" href="favicon.svg">
  <link rel="icon" type="image/png" sizes="192x192" href="icon-192.png">
  <link rel="apple-touch-icon" href="apple-touch-icon.png">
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

    /* Cyber ozadje za zgornjo glavo */
    header {
      position: relative;
      overflow: hidden;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 14px;
      padding: 15px 16px;
      border: 1px solid var(--border);
      border-radius: 14px;
      margin-bottom: 16px;
      background-color: var(--surface);
      background-image:
        radial-gradient(circle at 82% 20%, rgba(56, 189, 248, 0.11), transparent 52%),
        radial-gradient(circle at 12% 75%, rgba(34, 197, 94, 0.10), transparent 48%),
        linear-gradient(rgba(56, 189, 248, 0.045) 1px, transparent 1px),
        linear-gradient(90deg, rgba(56, 189, 248, 0.045) 1px, transparent 1px);
      background-size: 100% 100%, 100% 100%, 22px 22px, 22px 22px;
    }
    body.light header {
      background-image:
        radial-gradient(circle at 82% 20%, rgba(14, 165, 233, 0.09), transparent 52%),
        radial-gradient(circle at 12% 75%, rgba(34, 197, 94, 0.08), transparent 48%),
        linear-gradient(rgba(14, 165, 233, 0.06) 1px, transparent 1px),
        linear-gradient(90deg, rgba(14, 165, 233, 0.06) 1px, transparent 1px);
    }
    .header-main {
      position: relative;
      z-index: 2;
      display: flex;
      align-items: center;
      flex: 1 1 auto;
      min-width: 0;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
      min-width: 0;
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
      font-size: 1.7rem;
      font-weight: 700;
      letter-spacing: -0.025em;
      background: var(--title-grad);
      background-size: 240% auto;
      -webkit-background-clip: text;
      background-clip: text;
      color: transparent;
      animation: titleShimmer 6s linear infinite;
      line-height: 1.15;
    }
    @keyframes titleShimmer {
      0% { background-position: 200% center; }
      100% { background-position: -40% center; }
    }
    .subtitle {
      color: var(--muted);
      font-size: 0.85rem;
      margin-top: 2px;
    }

    /* Kompakten mini radar + Next scan pod napisom Zadnja osvežitev */
    .radar-widget {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      margin-top: 6px;
      padding: 3px 9px;
      border-radius: 7px;
      border: 1px solid rgba(56, 189, 248, 0.22);
      background: rgba(11, 15, 23, 0.45);
      font-size: 0.78rem;
      color: var(--muted);
      line-height: 1.25;
    }
    body.light .radar-widget {
      background: rgba(241, 245, 249, 0.9);
      border-color: rgba(2, 132, 199, 0.25);
    }
    .radar-mini-svg {
      width: 17px;
      height: 17px;
      flex-shrink: 0;
    }
    .radar-sweep {
      transform-origin: 20px 20px;
      animation: radarSpin 4s linear infinite;
    }
    @keyframes radarSpin {
      from { transform: rotate(0deg); }
      to { transform: rotate(360deg); }
    }
    .radar-blip {
      animation: blipFade 4s ease-out infinite;
    }
    @keyframes blipFade {
      0%, 20% { opacity: 0.95; r: 2; }
      70%, 100% { opacity: 0.15; r: 1.3; }
    }
    .radar-lbl, .radar-at {
      color: inherit;
      font-family: inherit;
      font-weight: 500;
      font-size: inherit;
    }

    .header-right {
      position: relative;
      z-index: 2;
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      gap: 8px;
    }
    .health-row {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      justify-content: flex-end;
      align-items: center;
    }
    @media (max-width: 820px) {
      .header-main { width: 100%; }
      .header-right { width: 100%; align-items: flex-start; }
      .health-row { justify-content: flex-start; }
    }
    .stats {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }
    .stat-box {
      background: rgba(11, 15, 23, 0.55);
      border: 1px solid var(--border);
      padding: 5px 10px;
      border-radius: 8px;
      font-size: 0.82rem;
    }
    body.light .stat-box { background: rgba(241, 245, 249, 0.85); }

    /* Health gumbi & panela */
    .health-btn {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 6px 11px;
      border-radius: 8px;
      font-size: 0.82rem;
      font-weight: 600;
      cursor: pointer;
      border: 1px solid var(--border);
      background: rgba(11, 15, 23, 0.6);
      color: var(--text);
      transition: 0.15s;
    }
    body.light .health-btn { background: rgba(241, 245, 249, 0.9); }
    .health-btn.health-ok {
      border-color: rgba(34, 197, 94, 0.7);
      color: #4ade80;
    }
    body.light .health-btn.health-ok { color: #15803d; }
    .health-btn.health-recent {
      border-color: rgba(245, 158, 11, 0.78);
      background: rgba(245, 158, 11, 0.13);
      color: #fbbf24;
    }
    body.light .health-btn.health-recent { color: #b45309; }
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
    .dot-recent {
      width: 9px;
      height: 9px;
      border-radius: 50%;
      background: #f59e0b;
      box-shadow: 0 0 8px #f59e0b;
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
    .health-sub li { margin-bottom: 6px; }
    .health-sub a { color: var(--text); }
    .health-foot { margin-top: 10px; font-size: 0.78rem; color: var(--muted); }
    .comp-grid {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-top: 8px;
    }
    .comp-pill {
      font-size: 0.78rem;
      padding: 3px 9px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--bg);
    }
    .comp-warn {
      border-color: rgba(239, 68, 68, 0.6);
      color: #fca5a5;
    }

    /* Rubrika s kategorijami, filtri in jezikom v tankem okvirčku */
    .controls {
      display: flex;
      flex-direction: column;
      gap: 12px;
      margin-bottom: 18px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px;
    }
    .tabs {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }
    .tab-btn {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 7px 12px;
      border-radius: 999px;
      cursor: pointer;
      font-size: 0.84rem;
      font-weight: 500;
      transition: 0.15s;
    }
    .tab-btn:hover {
      border-color: var(--accent);
    }
    .tab-btn.active {
      background: var(--accent);
      border: 1.5px solid #fbbf24;
      color: #fff;
      box-shadow: 0 0 0 1px rgba(251, 191, 36, 0.35), 0 0 10px rgba(251, 191, 36, 0.45);
      animation: activeGoldGlow 2.8s ease-in-out infinite;
    }
    @keyframes activeGoldGlow {
      0%, 100% { box-shadow: 0 0 0 1px rgba(251, 191, 36, 0.28), 0 0 7px rgba(251, 191, 36, 0.35); }
      50% { box-shadow: 0 0 0 1.5px rgba(253, 224, 71, 0.65), 0 0 15px rgba(251, 191, 36, 0.68); }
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
      padding-top: 10px;
      border-top: 1px solid var(--border);
    }
    .controls input[type="search"], .controls select {
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 8px 11px;
      border-radius: 8px;
      font-size: 0.87rem;
      outline: none;
    }
    .controls input[type="search"] { width: 220px; }
    .controls .icon-btn {
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 8px 11px;
      border-radius: 8px;
      cursor: pointer;
      font-size: 0.84rem;
      transition: border-color 0.15s;
    }
    .controls .icon-btn:hover, .controls .icon-btn.active-btn {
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
/* Prebrani članki: skrčeni + dobro viden PREBRANO na sredini + aktiven gumb za deljenje */
    .card.is-read {
      overflow: hidden;
      padding: 13px 16px;
      border-style: dashed;
      justify-content: center;
    }
    .card.is-read .card-summary,
    .card.is-read .card-footer-info {
      display: none;
    }
    .card.is-read .card-meta {
      margin-bottom: 5px;
      opacity: 0.62;
    }
    .card.is-read .card-title {
      margin-bottom: 0;
      font-size: 0.93rem;
      position: relative;
      z-index: 2;
      opacity: 0.72;
    }
    .card.is-read .card-footer {
      justify-content: flex-end;
      margin-top: 4px;
      position: relative;
      z-index: 2;
    }
    .card.is-read::after {
      content: "PREBRANO";
      position: absolute;
      top: 50%;
      left: 50%;
      transform: translate(-50%, -50%) rotate(-8deg);
      font-size: 1.68rem;
      font-weight: 800;
      letter-spacing: 0.36em;
      white-space: nowrap;
      color: #86efac;
      opacity: 0.5;
      text-shadow: 0 0 12px rgba(134, 239, 172, 0.28);
      pointer-events: none;
      user-select: none;
      z-index: 1;
    }
    body.lang-en .card.is-read::after {
      content: "READ";
    }
    body.light .card.is-read::after {
      color: #16a34a;
      opacity: 0.36;
      text-shadow: none;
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
      align-items: flex-end;
      justify-content: space-between;
      gap: 10px;
    }
    .card-footer-info {
      display: flex;
      flex-direction: column;
      gap: 6px;
      min-width: 0;
    }
    .share-btn {
      flex-shrink: 0;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 30px;
      height: 30px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--muted);
      cursor: pointer;
      transition: 0.15s;
      padding: 0;
    }
    .share-btn svg {
      width: 15px;
      height: 15px;
    }
    .share-btn:hover {
      border-color: var(--accent);
      color: var(--accent);
      background: rgba(59, 130, 246, 0.12);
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

    /* Modal za vire in za deljenje na računalniku */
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
    .share-modal-box {
      max-width: 390px;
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
    .share-modal-body {
      padding: 16px 18px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .share-article-title {
      font-size: 0.88rem;
      color: var(--muted);
      margin-bottom: 4px;
    }
    .share-actions {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
    }
    .share-opt-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding: 9px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      text-decoration: none;
      font-size: 0.85rem;
      font-weight: 600;
      cursor: pointer;
      transition: 0.15s;
    }
    .share-opt-btn:hover { border-color: var(--accent); color: var(--accent); }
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
      .controls input[type="search"] { width: 100%; }
      header { padding: 12px; gap: 10px; }
      h1.radar-title { font-size: 1.42rem; }
      .subtitle { font-size: 0.8rem; }
      .health-row { flex-wrap: nowrap; gap: 6px; width: 100%; }
      .health-btn { padding: 5px 8px; font-size: 0.72rem; gap: 5px; white-space: nowrap; }
      .health-btn .ico-svg { width: 12px; height: 12px; }
      .card.is-read::after { font-size: 1.4rem; letter-spacing: 0.28em; }
    }
__WINTER_CSS__
  </style>
</head>
<body>
  <div class="container">
    <header>
      __WINTER_SLEIGH__
      <div class="header-main">
        <div class="brand">
          <div class="shield-wrap" aria-hidden="true">
            <span class="shield-ring"></span>
            <svg class="shield-svg" viewBox="0 0 24 24" fill="currentColor">
              <path d="M12 2L4 5.5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5.5L12 2zm-1.05 13.54l-3.3-3.3 1.41-1.41 1.89 1.88 4.44-4.44 1.41 1.42-5.85 5.85z"/>
            </svg>
          </div>
          <div>
            <h1 class="radar-title">IT &amp; Security Radar</h1>
            <div class="subtitle">
              <span class="i18n" data-sl="Zadnja osvežitev:" data-en="Last updated:">Zadnja osvežitev:</span>
              <strong class="i18n" data-sl="__NOW_LOCAL__" data-en="__NOW_LOCAL_EN__">__NOW_LOCAL__</strong>
            </div>
            <div class="radar-widget" id="radarWidget" title="Samodejno osveževanje vsake 4 ure">
              <svg class="radar-mini-svg" viewBox="0 0 40 40" aria-hidden="true">
                <circle cx="20" cy="20" r="17" fill="rgba(16,185,129,0.06)" stroke="rgba(56,189,248,0.38)" stroke-width="1"/>
                <circle cx="20" cy="20" r="10.5" fill="none" stroke="rgba(56,189,248,0.22)" stroke-width="0.9"/>
                <circle cx="20" cy="20" r="4" fill="none" stroke="rgba(56,189,248,0.22)" stroke-width="0.9"/>
                <line x1="20" y1="3" x2="20" y2="37" stroke="rgba(56,189,248,0.16)" stroke-width="0.8"/>
                <line x1="3" y1="20" x2="37" y2="20" stroke="rgba(56,189,248,0.16)" stroke-width="0.8"/>
                <g class="radar-sweep">
                  <path d="M20 20 L20 3 A17 17 0 0 1 35 12 Z" fill="rgba(74,222,128,0.32)"/>
                  <line x1="20" y1="20" x2="20" y2="3" stroke="#4ade80" stroke-width="1.5" stroke-linecap="round"/>
                </g>
                <circle cx="27" cy="13" r="1.6" fill="#4ade80" class="radar-blip"/>
                <circle cx="20" cy="20" r="1.8" fill="#38bdf8"/>
              </svg>
              <span class="radar-lbl i18n" data-sl="Next scan ob" data-en="Next scan at">Next scan ob</span>
              <span class="radar-at" id="nextScanAt">--:--</span>
            </div>
          </div>
        </div>
      </div>
      <div class="header-right">
        <div class="stats">
          <div class="stat-box">👁️ <strong id="visibleCount">__TOTAL_COUNT__</strong> / __TOTAL_COUNT__</div>
          <div class="stat-box">🔥 <span class="i18n" data-sl="Nujno:" data-en="Urgent:">Nujno:</span> <strong>__URGENT_COUNT__</strong></div>
          <div class="stat-box">🚨 KEV: <strong>__KEV_COUNT__</strong></div>
        </div>
        <div class="health-row">
          <button class="health-btn __M365_BTN_CLASS__" onclick="toggleHealthPanel('m365')" title="MS365 &amp; Azure Service Health">
            __M365_DOT__ <span>__M365_LABEL__</span> ▾
          </button>
          <button class="health-btn __IC_BTN_CLASS__" onclick="toggleHealthPanel('ic')" title="Impossible Cloud Status">
            __IC_DOT__ <span>__IC_LABEL__</span> ▾
          </button>
        </div>
      </div>
    </header>

    <section id="healthPanel" class="health-panel hidden">
      __M365_PANEL_HTML__
    </section>

    <section id="icHealthPanel" class="health-panel hidden">
      __IC_PANEL_HTML__
    </section>

    <div class="controls">
      <div class="tabs">
        <button class="tab-btn active" onclick="setCategory('all', this, 'Vse kategorije', 'All categories')"><span class="i18n" data-sl="Vse" data-en="All">Vse</span></button>
        <button class="tab-btn" onclick="setCategory('critical', this, '🔴 Kritično', '🔴 Critical')"><span class="crit-dot"></span> <span class="i18n" data-sl="Kritično" data-en="Critical">Kritično</span></button>
        <button class="tab-btn" onclick="setCategory('cyber', this, '🛡️ Cyber Security', '🛡️ Cyber Security')"><svg class="ico-svg" viewBox="0 0 24 24" fill="#22c55e"><path d="M12 2L4 5.5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5.5L12 2z"/></svg> Cyber</button>
        <button class="tab-btn" onclick="setCategory('malware', this, '🦠 Malware', '🦠 Malware')">🦠 Malware</button>
        <button class="tab-btn" onclick="setCategory('darkweb', this, '🕵️ Darkweb', '🕵️ Darkweb')">🕵️ Darkweb</button>
        <button class="tab-btn" onclick="setCategory('m365', this, '☁️ Microsoft 365', '☁️ Microsoft 365')"><svg class="ico-svg" viewBox="0 0 24 24" fill="#38bdf8"><path d="M19.35 10.04A7.49 7.49 0 0 0 12 4C9.11 4 6.6 5.64 5.35 8.04A5.994 5.994 0 0 0 0 14c0 3.31 2.69 6 6 6h13c2.76 0 5-2.24 5-5 0-2.64-2.05-4.78-4.65-4.96z"/></svg> M365</button>
        <button class="tab-btn" onclick="setCategory('entra', this, '🔐 Azure & Entra', '🔐 Azure & Entra')">🔐 Azure &amp; Entra</button>
        <button class="tab-btn" onclick="setCategory('windows', this, '🪟 Windows', '🪟 Windows')">🪟 Windows</button>
        <button class="tab-btn" onclick="setCategory('software', this, '📦 Programi', '📦 Software')">📦 <span class="i18n" data-sl="Programi" data-en="Software">Programi</span></button>
        <button class="tab-btn" onclick="setCategory('android', this, '📱 Android', '📱 Android')">📱 Android</button>
        <button class="tab-btn" onclick="setCategory('iphone', this, '🍎 Apple', '🍎 Apple')">🍎 Apple</button>
      </div>
      <div class="right-controls">
        <input type="search" id="searchInput" placeholder="Išči (npr. Azure, Darkweb, Win 11, CVE)..." data-ph-sl="Išči (npr. Azure, Darkweb, Win 11, CVE)..." data-ph-en="Search (e.g. Azure, Darkweb, Win 11, CVE)..." oninput="applyFilters()">
        <select id="daysSelect" onchange="applyFilters()">
          <option value="7" class="i18n" data-sl="Zadnjih 7 dni" data-en="Last 7 days">Zadnjih 7 dni</option>
          <option value="3" class="i18n" data-sl="Zadnje 3 dni" data-en="Last 3 days">Zadnje 3 dni</option>
          <option value="1" class="i18n" data-sl="Zadnjih 24 ur" data-en="Last 24 hours">Zadnjih 24 ur</option>
        </select>
        <select id="sortSelect" onchange="sortCards()">
          <option value="score" class="i18n" data-sl="Po pomembnosti" data-en="By importance">Po pomembnosti</option>
          <option value="date" class="i18n" data-sl="Najnovejše najprej" data-en="Newest first">Najnovejše najprej</option>
        </select>
        <button class="icon-btn" id="briefingBtn" onclick="toggleBriefing()">📋 <span class="i18n" data-sl="Povzetek" data-en="Summary">Povzetek</span></button>
        <button class="icon-btn" id="hideReadBtn" onclick="toggleHideRead()">Skrij prebrane</button>
        <button class="icon-btn" onclick="openSourcesModal()">📡 <span class="i18n" data-sl="Viri" data-en="Sources">Viri</span> (__SOURCE_COUNT__)</button>
        <button class="icon-btn" id="langBtn" onclick="toggleLang()" title="Switch language / Preklopi jezik">🇬🇧 ENG</button>
        <button class="icon-btn" onclick="toggleTheme()" title="Theme / Tema">🌓</button>
      </div>
    </div>

    <section id="briefingBox" class="briefing-box hidden"></section>

    <main class="grid" id="newsGrid">
      __CARDS_HTML__
    </main>
  </div>

  <!-- Nevsiljivo okno s seznamom aktivnih virov -->
  <div id="sourcesModal" class="modal-backdrop hidden" onclick="if(event.target === this) closeSourcesModal()">
    <div class="modal-box" role="dialog" aria-modal="true" aria-label="Active news sources">
      <div class="modal-header">
        <h3>📡 <span class="i18n" data-sl="Aktivni viri" data-en="Active sources">Aktivni viri</span> (__SOURCE_COUNT__)</h3>
        <button class="modal-close" onclick="closeSourcesModal()">✕ <span class="i18n" data-sl="Zapri" data-en="Close">Zapri</span></button>
      </div>
      <div class="modal-body">
        __SOURCES_HTML__
      </div>
    </div>
  </div>

  <!-- Okno za deljenje (rezerva za računalnik, kjer ni sistemskega Share menija) -->
  <div id="shareModal" class="modal-backdrop hidden" onclick="if(event.target === this) closeShareModal()">
    <div class="modal-box share-modal-box" role="dialog" aria-modal="true" aria-label="Share article">
      <div class="modal-header">
        <h3>🔗 <span class="i18n" data-sl="Deli novico" data-en="Share article">Deli novico</span></h3>
        <button class="modal-close" onclick="closeShareModal()">✕</button>
      </div>
      <div class="share-modal-body">
        <div id="shareModalTitle" class="share-article-title"></div>
        <div class="share-actions">
          <a id="shareViberLink" href="#" class="share-opt-btn">💜 Viber</a>
          <a id="shareWaLink" href="#" target="_blank" rel="noopener noreferrer" class="share-opt-btn">💚 WhatsApp</a>
          <a id="shareMailLink" href="#" class="share-opt-btn">✉️ E-mail</a>
          <button type="button" id="shareCopyBtn" class="share-opt-btn" onclick="copyShareUrl()">📋 <span id="shareCopyLbl">Kopiraj</span></button>
        </div>
      </div>
    </div>
  </div>

  <script>
    let currentCategory = 'all';
    let currentLabelSl = 'Vse kategorije';
    let currentLabelEn = 'All categories';
    let hideRead = false;
    let briefingOpen = false;
    let currentLang = localStorage.getItem('cyber_radar_lang') || 'sl';
    let pendingShareUrl = '';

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

    function toggleLang() {
      currentLang = currentLang === 'sl' ? 'en' : 'sl';
      localStorage.setItem('cyber_radar_lang', currentLang);
      applyLanguage();
    }

    function updateHideReadText() {
      const btn = document.getElementById('hideReadBtn');
      if (currentLang === 'en') {
        btn.textContent = hideRead ? 'Show read' : 'Hide read';
      } else {
        btn.textContent = hideRead ? 'Prikaži prebrane' : 'Skrij prebrane';
      }
    }

    function applyLanguage() {
      document.documentElement.lang = currentLang;
      document.body.classList.toggle('lang-en', currentLang === 'en');
      document.getElementById('langBtn').textContent = currentLang === 'en' ? '🇸🇮 SLO' : '🇬🇧 ENG';

      document.querySelectorAll('.i18n').forEach(el => {
        const val = el.dataset[currentLang];
        if (val !== undefined) el.textContent = val;
      });

      const search = document.getElementById('searchInput');
      search.placeholder = currentLang === 'en' ? search.dataset.phEn : search.dataset.phSl;

      updateHideReadText();
      updateNextScan();
      if (briefingOpen) renderBriefing();
    }

    function updateNextScan() {
      const now = new Date();
      const nextUtcHour = (Math.floor(now.getUTCHours() / 4) + 1) * 4;
      const nextScan = new Date(Date.UTC(
        now.getUTCFullYear(),
        now.getUTCMonth(),
        now.getUTCDate(),
        nextUtcHour, 0, 0, 0
      ));
      const localTime = nextScan.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      const atEl = document.getElementById('nextScanAt');
      if (atEl) atEl.textContent = localTime;
    }

    async function shareArticle(btn) {
      const card = btn.closest('.card');
      const title = card.dataset.title;
      const url = card.dataset.url;
      if (navigator.share) {
        try {
          await navigator.share({ title: title, text: title, url: url });
          return;
        } catch (err) {
          if (err && err.name === 'AbortError') return;
        }
      }
      pendingShareUrl = url;
      const encoded = encodeURIComponent(`${title}\n${url}`);
      document.getElementById('shareModalTitle').textContent = title;
      document.getElementById('shareViberLink').href = `viber://forward?text=${encoded}`;
      document.getElementById('shareWaLink').href = `https://wa.me/?text=${encoded}`;
      document.getElementById('shareMailLink').href = `mailto:?subject=${encodeURIComponent(title)}&body=${encoded}`;
      document.getElementById('shareCopyLbl').textContent = currentLang === 'en' ? 'Copy link' : 'Kopiraj';
      document.getElementById('shareModal').classList.remove('hidden');
    }

    function closeShareModal() {
      document.getElementById('shareModal').classList.add('hidden');
    }

    async function copyShareUrl() {
      try {
        await navigator.clipboard.writeText(pendingShareUrl);
        document.getElementById('shareCopyLbl').textContent = currentLang === 'en' ? 'Copied!' : 'Kopirano!';
      } catch (e) {
        prompt(currentLang === 'en' ? 'Copy link:' : 'Kopiraj povezavo:', pendingShareUrl);
      }
    }

    function toggleHealthPanel(which) {
      const m365 = document.getElementById('healthPanel');
      const ic = document.getElementById('icHealthPanel');
      if (which === 'ic') {
        m365.classList.add('hidden');
        ic.classList.toggle('hidden');
      } else {
        ic.classList.add('hidden');
        m365.classList.toggle('hidden');
      }
    }

    function openSourcesModal() {
      document.getElementById('sourcesModal').classList.remove('hidden');
    }

    function closeSourcesModal() {
      document.getElementById('sourcesModal').classList.add('hidden');
    }

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeSourcesModal();
        closeShareModal();
      }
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
      updateHideReadText();
      applyFilters();
    }

    function setCategory(cat, btn, labelSl, labelEn) {
      currentCategory = cat;
      currentLabelSl = labelSl;
      currentLabelEn = labelEn;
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
      const catLabel = currentLang === 'en' ? currentLabelEn : currentLabelSl;
      const visibleCards = allCards.filter(c => !c.classList.contains('hidden'));
      const topCards = [...visibleCards].sort((a, b) => Number(b.dataset.score) - Number(a.dataset.score)).slice(0, 5);
      const urgentInCat = visibleCards.filter(c => Number(c.dataset.score) >= 75).length;

      if (topCards.length === 0) {
        const emptyMsg = currentLang === 'en' ? 'No articles in this filter to summarize.' : 'V tem filtru trenutno ni novic za povzetek.';
        const headTxt = currentLang === 'en' ? 'Summary:' : 'Povzetek:';
        box.innerHTML = `<div class="briefing-head"><h3>📋 ${headTxt} ${escHtml(catLabel)}</h3><button class="modal-close" onclick="toggleBriefing()">✕</button></div><p class="muted">${emptyMsg}</p>`;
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

      const heading = currentLang === 'en'
        ? `📋 Top stories in: ${escHtml(catLabel)}`
        : `📋 Najpomembnejše v rubriki: ${escHtml(catLabel)}`;
      const meta = currentLang === 'en'
        ? `Period: <strong>${escHtml(daysTxt)}</strong> • Total: <strong>${visibleCards.length}</strong> • High priority: <strong>${urgentInCat}</strong> • Top ${topCards.length} highlights:`
        : `Obdobje: <strong>${escHtml(daysTxt)}</strong> • Skupaj novic: <strong>${visibleCards.length}</strong> • Visoke prioritete: <strong>${urgentInCat}</strong> • Spodaj je Top ${topCards.length} povzetkov:`;

      box.innerHTML = `
        <div class="briefing-head">
          <h3>${heading}</h3>
          <button class="modal-close" onclick="toggleBriefing()">✕</button>
        </div>
        <div class="briefing-meta">${meta}</div>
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
    updateNextScan();
    setInterval(updateNextScan, 30000);
    if (currentLang === 'en') applyLanguage();
  </script>
__WINTER_SNOW__
</body>
</html>
"""

    if WINTER_THEME:
        winter_css = """
    header .header-main, header .header-right { position: relative; z-index: 2; }
    .holo-sleigh-track {
      position: absolute;
      inset: 0;
      pointer-events: none;
      overflow: hidden;
      z-index: 1;
    }
    .holo-sleigh {
      position: absolute;
      top: 6px;
      left: -260px;
      width: 220px;
      height: auto;
      opacity: 0;
      filter: drop-shadow(0 0 7px rgba(56, 189, 248, 0.55)) drop-shadow(0 0 14px rgba(74, 222, 128, 0.35));
      animation: sleighFly 15s linear infinite, holoFlicker 3.2s ease-in-out infinite;
    }
    @keyframes sleighFly {
      0% { transform: translateX(0) translateY(4px); opacity: 0; }
      8% { opacity: 0.48; }
      28% { transform: translateX(36vw) translateY(-4px); opacity: 0.55; }
      48% { transform: translateX(68vw) translateY(3px); opacity: 0.50; }
      62% { transform: translateX(102vw) translateY(-3px); opacity: 0; }
      100% { transform: translateX(102vw) translateY(-3px); opacity: 0; }
    }
    @keyframes holoFlicker {
      0%, 100% { filter: drop-shadow(0 0 6px rgba(56, 189, 248, 0.45)) drop-shadow(0 0 12px rgba(74, 222, 128, 0.3)); }
      50% { filter: drop-shadow(0 0 11px rgba(56, 189, 248, 0.75)) drop-shadow(0 0 18px rgba(74, 222, 128, 0.5)); }
    }
    #snowCanvas {
      position: fixed;
      inset: 0;
      width: 100%;
      height: 100%;
      pointer-events: none;
      z-index: 50;
    }"""

        winter_sleigh = """<div class="holo-sleigh-track" aria-hidden="true">
        <svg class="holo-sleigh" viewBox="0 0 260 68" fill="none" xmlns="http://www.w3.org/2000/svg">
          <defs>
            <linearGradient id="holoGrad" x1="0" y1="0" x2="260" y2="0" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stop-color="#4ade80" stop-opacity="0.35"/>
              <stop offset="50%" stop-color="#38bdf8" stop-opacity="0.95"/>
              <stop offset="100%" stop-color="#4ade80" stop-opacity="0.95"/>
            </linearGradient>
          </defs>
          <circle cx="8" cy="48" r="1.4" fill="#38bdf8" opacity="0.5"/>
          <circle cx="15" cy="42" r="1.1" fill="#4ade80" opacity="0.45"/>
          <circle cx="4" cy="54" r="1" fill="#4ade80" opacity="0.35"/>
          <path d="M18 53 Q26 58 40 56 L86 56 Q95 56 99 49" stroke="url(#holoGrad)" stroke-width="1.8" stroke-linecap="round"/>
          <path d="M36 56 L40 46 M72 56 L76 46" stroke="url(#holoGrad)" stroke-width="1.4"/>
          <path d="M24 34 Q22 46 36 47 L80 47 Q90 45 90 36 L78 36 Q71 42 58 40 Q45 36 40 27 Z" fill="rgba(56,189,248,0.14)" stroke="url(#holoGrad)" stroke-width="1.5"/>
          <path d="M28 33 Q30 23 39 26 L41 34" fill="rgba(74,222,128,0.16)" stroke="url(#holoGrad)" stroke-width="1.3"/>
          <circle cx="47" cy="21" r="3.6" fill="rgba(56,189,248,0.2)" stroke="url(#holoGrad)" stroke-width="1.3"/>
          <path d="M43 18 L47 11 L52 18" stroke="url(#holoGrad)" stroke-width="1.3" stroke-linejoin="round"/>
          <path d="M41 35 Q45 25 53 27 L60 31" stroke="url(#holoGrad)" stroke-width="1.5" stroke-linecap="round"/>
          <path d="M60 31 Q105 37 154 32" stroke="#38bdf8" stroke-width="0.9" stroke-dasharray="3 2" opacity="0.7"/>
          <path d="M60 31 Q122 40 206 30" stroke="#4ade80" stroke-width="0.9" stroke-dasharray="3 2" opacity="0.7"/>
          <path d="M138 38 Q150 32 162 36 L170 24 L178 24 L176 28 L170 30 L166 41 L164 53 M162 41 L158 52 M142 41 L138 53 M144 41 L148 52" stroke="url(#holoGrad)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
          <path d="M171 24 L169 14 M170 18 L175 16 M173 24 L177 15" stroke="url(#holoGrad)" stroke-width="1.2" stroke-linecap="round"/>
          <path d="M192 35 Q204 29 216 33 L224 21 L232 21 L230 25 L224 27 L220 38 L218 50 M216 38 L212 49 M196 38 L192 50 M198 38 L202 49" stroke="url(#holoGrad)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>
          <path d="M225 21 L223 11 M224 15 L229 13 M227 21 L231 12" stroke="url(#holoGrad)" stroke-width="1.2" stroke-linecap="round"/>
          <circle cx="233" cy="23" r="2" fill="#4ade80"/>
        </svg>
      </div>"""

        winter_snow = """<canvas id="snowCanvas" aria-hidden="true"></canvas>
  <script>
    (function() {
      const c = document.getElementById('snowCanvas');
      if (!c) return;
      const ctx = c.getContext('2d');
      let w = c.width = window.innerWidth;
      let h = c.height = window.innerHeight;
      window.addEventListener('resize', () => {
        w = c.width = window.innerWidth;
        h = c.height = window.innerHeight;
      });
      const flakeCount = window.innerWidth < 600 ? 6 : 12;
      const flakes = Array.from({length: flakeCount}, () => ({
        x: Math.random() * w,
        y: Math.random() * h,
        r: 1.1 + Math.random() * 1.5,
        vy: 0.35 + Math.random() * 0.65,
        vx: (Math.random() - 0.5) * 0.35,
        a: 0.16 + Math.random() * 0.28
      }));
      function draw() {
        ctx.clearRect(0, 0, w, h);
        const isLight = document.body.classList.contains('light');
        for (const f of flakes) {
          f.y += f.vy;
          f.x += f.vx + Math.sin(f.y * 0.015) * 0.22;
          if (f.y > h + 5) { f.y = -5; f.x = Math.random() * w; }
          if (f.x > w + 5) f.x = -5;
          if (f.x < -5) f.x = w + 5;
          ctx.beginPath();
          ctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
          ctx.fillStyle = isLight ? `rgba(14, 165, 233, ${f.a})` : `rgba(224, 242, 254, ${f.a})`;
          ctx.fill();
        }
        requestAnimationFrame(draw);
      }
      draw();
    })();
  </script>"""
    else:
        winter_css = ""
        winter_sleigh = ""
        winter_snow = ""

    return (
        template
        .replace("__NOW_LOCAL__", now_local)
        .replace("__NOW_LOCAL_EN__", now_local_en)
        .replace("__TOTAL_COUNT__", str(total_count))
        .replace("__URGENT_COUNT__", str(urgent_count))
        .replace("__KEV_COUNT__", str(kev_count))
        .replace("__SOURCE_COUNT__", str(source_count))
        .replace("__M365_BTN_CLASS__", m365_btn_cls)
        .replace("__M365_DOT__", m365_dot)
        .replace("__M365_LABEL__", html.escape(m365_label))
        .replace("__M365_PANEL_HTML__", m365_panel_html)
        .replace("__IC_BTN_CLASS__", ic_btn_cls)
        .replace("__IC_DOT__", ic_dot)
        .replace("__IC_LABEL__", ic_label)
        .replace("__IC_PANEL_HTML__", ic_panel_html)
        .replace("__CARDS_HTML__", cards_joined)
        .replace("__SOURCES_HTML__", sources_modal_body)
        .replace("__WINTER_CSS__", winter_css)
        .replace("__WINTER_SLEIGH__", winter_sleigh)
        .replace("__WINTER_SNOW__", winter_snow)
    )


def main():
    now_utc = datetime.now(timezone.utc)
    cutoff_dt = now_utc - timedelta(days=DAYS_BACK)

    print("Preverjam MS365 & Azure Service Health...")
    m365_status = fetch_m365_status(now_utc)

    print("Preverjam Impossible Cloud Status...")
    ic_status = fetch_impossible_cloud_status(now_utc)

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
    print("Generiram ikone in manifest za telefon...")
    generate_pwa_assets(OUTPUT_DIR)

    html_content = build_html(unique_articles, source_stats, m365_status, ic_status, now_utc)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write(html_content)

    print(f"Ustvarjeno: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
