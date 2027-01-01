"""String extraction, decoding layers and indicator extraction (pure stdlib)."""
from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
from collections import OrderedDict

ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
UTF16BE_RE = re.compile(rb"(?:\x00[\x20-\x7e]){4,}")
MAX_STRING_LEN = 4096


def _decode_utf16le(raw: bytes) -> str:
    try:
        return raw.decode("utf-16-le", errors="replace")
    except Exception:
        return ""


def extract_strings(data: bytes, max_unique: int = 80000) -> tuple[list[dict], dict]:
    """Return (strings, stats). Each string: offset, enc, text, count."""
    seen: "OrderedDict[str, dict]" = OrderedDict()
    total = 0

    def add(offset: int, enc: str, text: str) -> None:
        nonlocal total
        if len(text) < 4:
            return
        if len(text) > MAX_STRING_LEN:
            text = text[:MAX_STRING_LEN]
        total += 1
        existing = seen.get(text)
        if existing is not None:
            existing["count"] += 1
            return
        if len(seen) >= max_unique:
            return
        seen[text] = {"offset": offset, "enc": enc, "text": text, "count": 1}

    for m in ASCII_RE.finditer(data):
        add(m.start(), "ascii", m.group(0).decode("ascii", errors="replace"))
    for m in UTF16LE_RE.finditer(data):
        add(m.start(), "utf-16le", _decode_utf16le(m.group(0)))
    for m in UTF16BE_RE.finditer(data):
        try:
            add(m.start(), "utf-16be", m.group(0).decode("utf-16-be", errors="replace"))
        except Exception:
            pass

    stats = {
        "total_occurrences": total,
        "unique": len(seen),
        "truncated": len(seen) >= max_unique,
        "ascii": sum(1 for s in seen.values() if s["enc"] == "ascii"),
        "utf16": sum(1 for s in seen.values() if s["enc"] != "ascii"),
    }
    return list(seen.values()), stats


def _mostly_printable(raw: bytes, threshold: float = 0.88) -> bool:
    if not raw:
        return False
    good = sum(1 for b in raw if 32 <= b <= 126 or b in (9, 10, 13))
    return good / len(raw) >= threshold


def decode_blob(raw: bytes) -> str | None:
    """Decode bytes as UTF-8 text; handle UTF-16LE when clearly text. None if binary."""
    if not raw:
        return None
    try:
        text = raw.decode("utf-8")
        if all(31 < ord(c) or c in "\t\r\n" for c in text[:4096]) and len(text.strip()) >= 4:
            return text
    except UnicodeDecodeError:
        pass
    if len(raw) >= 8 and len(raw) % 2 == 0:
        try:
            t = raw.decode("utf-16-le")
            if _mostly_printable(t.encode("utf-8", errors="ignore"), 0.9) and sum(c.isprintable() for c in t[:512]) >= 0.85 * max(1, len(t[:512])):
                return t
        except UnicodeDecodeError:
            pass
    return None


PS_ENC_RE = re.compile(
    r"(?:-enc(?:odedcommand)?\s+|FromBase64String\(\s*['\"])([A-Za-z0-9+/=]{16,})", re.I)
B64_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{16,})(?![0-9A-Fa-f])")
URLENC_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){2,}")


def decode_strings(strings: list[dict], max_decoded: int = 300) -> list[dict]:
    """Second-layer decoding: base64, hex, URL-encoding, PowerShell encoded commands."""
    out: list[dict] = []
    seen = set()

    def push(enc: str, source: dict, decoded: str) -> None:
        if not decoded:
            return
        decoded = decoded.strip("\x00")
        if len(decoded) < 4 or decoded in seen:
            return
        if len(out) >= max_decoded:
            return
        if decoded == source.get("text"):
            return
        if sum(c.isprintable() or c in "\r\n\t" for c in decoded[:512]) < 0.9 * max(1, len(decoded[:512])):
            return
        seen.add(decoded)
        out.append({
            "encoding": enc,
            "source": source.get("text", "")[:160],
            "source_offset": source.get("offset"),
            "text": decoded[:2048],
        })

    for s in strings:
        text = s["text"]
        for m in PS_ENC_RE.finditer(text):
            try:
                raw = base64.b64decode(m.group(1) + "=" * ((4 - len(m.group(1)) % 4) % 4), validate=False)
            except (binascii.Error, ValueError):
                continue
            dec = decode_blob(raw) or raw.decode("latin-1", errors="replace")
            push("powershell-base64", s, dec)
        if len(out) < max_decoded:
            for m in B64_RE.finditer(text):
                tok = m.group(1)
                if len(tok) > 4096:
                    continue
                if re.fullmatch(r"[A-Za-z]+", tok):
                    continue
                try:
                    raw = base64.b64decode(tok + "=" * ((4 - len(tok) % 4) % 4), validate=False)
                except (binascii.Error, ValueError):
                    continue
                if len(raw) < 4:
                    continue
                dec = decode_blob(raw)
                if dec:
                    push("base64", s, dec)
        if len(out) < max_decoded:
            for m in HEX_RE.finditer(text):
                hx = m.group(1)
                if len(hx) % 2:
                    hx = hx[:-1]
                try:
                    raw = bytes.fromhex(hx)
                except ValueError:
                    continue
                dec = decode_blob(raw)
                if dec:
                    push("hex", s, dec)
        for m in URLENC_RE.finditer(text):
            try:
                dec = urllib.parse.unquote(m.group(0), errors="replace")
            except Exception:
                continue
            if dec and dec != m.group(0):
                push("urlenc", s, dec)
    return out



TLDS = (
    "com|net|org|io|ru|cn|onion|xyz|top|info|biz|co|me|dev|app|site|online|club|su|cc|"
    "ws|tk|ml|ga|cf|gq|to|pro|shop|live|life|icu|buzz|monster|rest|bar|cyou|sbs|pw|link|"
    "click|support|work|today|world|space|website|tech|store|email|cloud|host|press|digital|"
    "agency|solutions|services|network|systems|software|finance|capital|money|market|bid|win|"
    "loan|date|party|review|trade|stream|download|racing|accountant|cricket|faith|science|"
    "men|loan|gdn|ovh|ua|by|kz|ro|pl|de|fr|nl|uk|us|ca|au|jp|kr|in|br|mx|es|it|se|no|fi|ch|eu"
)
URL_RE = re.compile(r"\b(?:https?|ftp|wss?|tcp|udp)://[^\s\"'<>\\]{4,}", re.I)
DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:%s)\b" % TLDS, re.I)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
BTC_RE = re.compile(r"\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
XMR_RE = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
ONION_RE = re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.I)
REGISTRY_RE = re.compile(
    r"(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU|HKCC)"
    r"\\[^\s\"']{2,200}|Software\\\\?[A-Za-z0-9 _.-]{2,80}(?:\\\\?[A-Za-z0-9 _.-]{1,80}){1,8}")
UNIX_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9._-])/(?:etc|tmp|var|usr|bin|sbin|opt|home|root|dev|proc|lib|boot|srv|run)"
    r"/[A-Za-z0-9._+@%/-]{1,120}")
WIN_PATH_RE = re.compile(r"\b[A-Za-z]:\\[^\s\"'<>|]{2,200}")
ENV_PATH_RE = re.compile(r"%[A-Za-z_][A-Za-z0-9_]{1,30}%\\[^\s\"'<>|]{1,200}")
TELEGRAM_RE = re.compile(r"\bbot[0-9]{8,12}:[A-Za-z0-9_-]{30,50}\b")
DISCORD_HOOK_RE = re.compile(r"https://(?:discord|discordapp)\.com/api/webhooks/\d+/[A-Za-z0-9_-]+", re.I)

COMMAND_PATTERNS = [
    r"vssadmin\s+delete\s+shadows[^\n\"']{0,80}", r"bcdedit\s+/set[^\n\"']{0,80}",
    r"wbadmin\s+delete[^\n\"']{0,80}", r"wevtutil\s+cl[^\n\"']{0,80}",
    r"cipher\s+/w[^\n\"']{0,80}", r"schtasks\s+/create[^\n\"']{0,120}",
    r"reg\s+(?:add|delete)\s+[^\n\"']{0,140}", r"sc\s+create\s+[^\n\"']{0,100}",
    r"net\s+(?:user|localgroup|use)\s+[^\n\"']{0,100}", r"powershell(?:\.exe)?\s+-[a-z]*enc[a-z]*\s+[A-Za-z0-9+/=]{8,}",
    r"powershell(?:\.exe)?\s+-[a-z]*w(?:in(?:dow)?)?\s*hidden[^\n\"']{0,100}",
    r"cmd(?:\.exe)?\s+/c\s+[^\n\"']{0,140}", r"certutil(?:\.exe)?\s+-urlcache[^\n\"']{0,100}",
    r"bitsadmin(?:\.exe)?\s+/transfer[^\n\"']{0,100}", r"mshta(?:\.exe)?\s+[^\n\"']{0,100}",
    r"rundll32(?:\.exe)?\s+[^\n\"']{0,100}", r"regsvr32(?:\.exe)?\s+[^\n\"']{0,100}",
    r"wmic\s+[^\n\"']{0,100}", r"taskkill\s+[^\n\"']{0,100}", r"pkill\s+[^\n\"']{0,80}",
    r"killall\s+[^\n\"']{0,80}", r"shutdown\s+[^\n\"']{0,80}",
    r"crontab\s+[^\n\"']{0,80}", r"systemctl\s+(?:enable|start)\s+[^\n\"']{0,80}",
    r"launchctl\s+load\s+[^\n\"']{0,80}", r"chmod\s+\+x\s+[^\n\"']{0,80}",
    r"curl\s+[^\n\"']{0,120}", r"wget\s+[^\n\"']{0,120}", r"rm\s+-rf\s+[^\n\"']{0,80}",
    r"nc\s+-e\s+[^\n\"']{0,80}", r"/dev/tcp/[^\s\"']{1,80}",
    r"bash\s+-i\s+>&[^\s\"']{0,20}", r"base64\s+-d[^\n\"']{0,80}",
    r"python[23]?\s+-c\s+[^\n\"']{0,100}", r"perl\s+-e\s+[^\n\"']{0,100}",
]
COMMAND_RES = [re.compile(p, re.I) for p in COMMAND_PATTERNS]

BENIGN_DOMAIN_SUFFIXES = (
    "w3.org", "gnu.org", "gcc.gnu.org", "gnome.org", "kernel.org", "python.org",
    "schemas.microsoft.com", "microsoft.com", "windows.com", "mozilla.org",
    "github.com", "githubusercontent.com", "npmjs.org", "pypi.org", "llvm.org",
    "sourceware.org", "freedesktop.org", "debian.org", "ubuntu.com", "archlinux.org",
    "openssl.org", "zlib.net", "ietf.org", "iana.org", "verisign.com", "digicert.com",
    "sectigo.com", "globalsign.com", "letsencrypt.org", "example.com", "example.org",
)

CATEGORY_KEYS = (
    "urls", "domains", "ips", "emails", "wallets", "onion", "registry", "win_paths",
    "unix_paths", "commands", "telegram_tokens", "discord_webhooks",
)


def _clean_url(u: str) -> str:
    return u.rstrip(".,;:)]}'\"`>")


def _is_benign_domain(d: str) -> bool:
    dl = d.lower()
    for suf in BENIGN_DOMAIN_SUFFIXES:
        if dl == suf or dl.endswith("." + suf):
            return True
    return False


def extract_indicators(texts, max_per_cat: int = 400) -> dict:
    """texts: iterable of (text, where). Returns categorized deduped indicators."""
    cats: dict[str, "OrderedDict[str, dict]"] = {k: OrderedDict() for k in CATEGORY_KEYS}

    def add(cat: str, value: str, where: str, **extra) -> None:
        value = value.strip()
        if not value:
            return
        bucket = cats[cat]
        if value in bucket:
            bucket[value]["count"] += 1
            return
        if len(bucket) >= max_per_cat:
            return
        entry = {"value": value, "where": where, "count": 1}
        entry.update(extra)
        bucket[value] = entry

    for text, where in texts:
        if not text:
            continue
        for m in URL_RE.finditer(text):
            u = _clean_url(m.group(0))
            if len(u) < 8:
                continue
            add("urls", u, where)
            if DISCORD_HOOK_RE.match(u):
                add("discord_webhooks", u, where)
        for m in DOMAIN_RE.finditer(text):
            d = m.group(0).strip(".")
            if d.lower().endswith(".onion"):
                continue
            if len(d) > 253:
                continue
            start = m.start()
            if start > 0 and text[start - 1] == "@":
                continue
            add("domains", d.lower(), where, benign=_is_benign_domain(d))
        for m in ONION_RE.finditer(text):
            add("onion", m.group(0).lower(), where)
        for m in IPV4_RE.finditer(text):
            ip = m.group(0)
            parts = ip.split(".")
            if ip in ("0.0.0.0", "255.255.255.255"):
                continue
            if parts[0] == "0" or parts[0] == "255":
                continue
            add("ips", ip, where)
        for m in EMAIL_RE.finditer(text):
            add("emails", m.group(0), where)
        for m in BTC_RE.finditer(text):
            add("wallets", m.group(0), where, chain="bitcoin")
        for m in ETH_RE.finditer(text):
            add("wallets", m.group(0), where, chain="ethereum")
        for m in XMR_RE.finditer(text):
            add("wallets", m.group(0), where, chain="monero")
        for m in REGISTRY_RE.finditer(text):
            add("registry", m.group(0), where)
        for m in WIN_PATH_RE.finditer(text):
            add("win_paths", m.group(0), where)
        for m in ENV_PATH_RE.finditer(text):
            add("win_paths", m.group(0), where)
        for m in UNIX_PATH_RE.finditer(text):
            v = m.group(0)
            if len(v) >= 5:
                add("unix_paths", v, where)
        for rx in COMMAND_RES:
            for m in rx.finditer(text):
                add("commands", m.group(0).strip(), where)
        for m in TELEGRAM_RE.finditer(text):
            add("telegram_tokens", m.group(0), where)

    return {k: list(v.values()) for k, v in cats.items()}


def summarize_indicators(indicators: dict) -> dict:
    return {k: len(v) for k, v in indicators.items()}
