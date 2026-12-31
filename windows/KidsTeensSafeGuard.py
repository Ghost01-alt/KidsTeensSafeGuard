#!/usr/bin/env python3
r"""
Kids/Teens SafeGuard v3.0 — Zero-Setup Connected Windows Parental Control
- No console window or desktop menu; everything is controlled remotely from the
  Kids/Teens SafeGuard website or Android app.
- Auto-pairs using a short-lived single-use token embedded by the authenticated
  /download endpoint (never stores passwords).
- Installs to C:\Program Files\KidsTeensSafeGuard, starts automatically with
  Windows, displays a visible system tray icon, filters Chrome/Edge/Firefox
  with blocked sites + Cloudflare Family DNS (1.1.1.3 / 1.0.0.3), and supports
  remote uninstall from the website.
"""

import atexit
import base64
import getpass
import hashlib
import hmac
import http.server
import json
import secrets
import socketserver
import os
import ntpath
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

try:
    import ctypes
    from ctypes import wintypes
except ImportError:
    ctypes = None
    wintypes = None

try:
    import winreg
except ImportError:
    winreg = None

APP_NAME = "Kids/Teens SafeGuard"
APP_VERSION = "4.0.1"
DEFAULT_SERVER = "https://kidsteens-safeguard.kidsteenssafeguard.workers.dev"
USER_AGENT = f"KidsTeensSafeGuardWindows/{APP_VERSION} (Windows NT; Python)"
POLL_INTERVAL = 5.0
PROXY_HOST = "127.0.0.1"
PROXY_PORT = 8080
IPC_HOST = "127.0.0.1"
IPC_DEFAULT_PORT = 18765
IPC_PORT_FILE = "ipc_port.json"
IPC_SECRET_FILE = "ipc_secret.key"
START_MENU_SHORTCUT_NAME = "SafeGuard Menu.lnk"

PAIR_MAGIC_START = b"KTSPAIR1"
PAIR_MAGIC_END = b"KTSEND01"

INSTALL_DIR = os.path.join(os.environ.get("ProgramFiles") or r"C:\Program Files", "KidsTeensSafeGuard")
INSTALL_EXE = os.path.join(INSTALL_DIR, "KidsTeensSafeGuard.exe")
UNINSTALL_REG_PATH = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\KidsTeensSafeGuard"
TASK_NAME = "KidsTeensSafeGuard"
TRAY_TASK_NAME = "KidsTeensSafeGuardTray"
TRAY_MUTEX_NAME = r"Local\KidsTeensSafeGuardTrayMutex"
SERVICE_MUTEX_NAME = r"Global\KidsTeensSafeGuardServiceMutex"

HOSTS_PATH = r"C:\Windows\System32\drivers\etc\hosts"
HOSTS_START = "# KIDSTEENS-SAFEGUARD-START"
HOSTS_END = "# KIDSTEENS-SAFEGUARD-END"
OLD_HOSTS_START = "# KIZITO-PARENTAL-START"
OLD_HOSTS_END = "# KIZITO-PARENTAL-END"

FAMILY_DNS_SERVERS = ("1.1.1.3", "1.0.0.3")
FAMILY_DNS_PORT = 53
FAMILY_DNS_TIMEOUT = 1.2
FAMILY_DNS_TTL = 600.0

DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
IP_RE = re.compile(r"^[0-9.]+$")

SYSTEM_PROTECTED_APPS = {
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "explorer.exe",
    "dwm.exe",
    "taskmgr.exe",
    "kidsteenssafeguard.exe",
    "python.exe",
    "python3.exe",
}

DEFAULT_CACHED_SETTINGS = {
    "profile_name": "",
    "protection_on": False,
    "blocked_sites": [
        "pornhub.com",
        "xvideos.com",
        "xnxx.com",
        "xhamster.com",
        "redtube.com",
        "youporn.com",
        "onlyfans.com",
        "chaturbate.com",
        "stripchat.com",
        "hermajestysamantha.com",
    ],
    "blocked_apps": [],
    "allowed_websites": [],
    "updated_at": "",
    "pin_salt": "",
    "pin_hash": "",
    "uninstall_requested": False,
    "last_seen_at": "",
}

log_lock = threading.Lock()
_log_path = ""


def set_log_dir(data_dir):
    global _log_path
    _log_path = os.path.join(data_dir, "safeguard.log")


def log(*args):
    msg = " ".join(str(a) for a in args)
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    with log_lock:
        if sys.stdout is not None:
            try:
                print(msg, flush=True)
            except Exception:
                pass
        if _log_path:
            try:
                if os.path.exists(_log_path) and os.path.getsize(_log_path) > 262144:
                    os.replace(_log_path, _log_path + ".old")
                with open(_log_path, "a", encoding="utf-8", errors="replace") as f:
                    f.write(line + "\n")
            except OSError:
                pass


def show_message(title, text, is_error=False):
    log(f"[{title}] {text}")
    if os.name == "nt" and ctypes is not None:
        flags = 0x10 if is_error else 0x40  # MB_ICONERROR | MB_ICONINFORMATION
        flags |= 0x00040000  # MB_TOPMOST
        try:
            ctypes.windll.user32.MessageBoxW(0, str(text), str(title), flags)
        except Exception:
            pass


def get_server_url(override=None):
    raw = (override or os.environ.get("SAFEGUARD_SERVER") or DEFAULT_SERVER).strip().rstrip("/")
    return raw or DEFAULT_SERVER


def get_server_host(server_url):
    try:
        parsed = urllib.parse.urlparse(server_url)
        return (parsed.hostname or "").lower().strip(".")
    except Exception:
        return ""


def get_exempt_hosts(server_url):
    hosts = {
        "localhost",
        "127.0.0.1",
        "::1",
        "kidsteens-safeguard.kidsteenssafeguard.workers.dev",
    }
    sh = get_server_host(server_url)
    if sh:
        hosts.add(sh)
    return hosts


def get_windows_username():
    for candidate in (os.environ.get("USERNAME"), os.environ.get("USER")):
        if candidate and candidate.strip():
            name = candidate.strip()
            break
    else:
        try:
            name = getpass.getuser().strip()
        except Exception:
            name = "WindowsUser"
    name = re.sub(r"[\x00-\x1f\x7f]", "", name)[:64].strip()
    return name or "WindowsUser"


def get_data_dir(override=None):
    if override:
        os.makedirs(override, exist_ok=True)
        return override
    if os.name == "nt":
        prog_data = os.environ.get("ProgramData") or r"C:\ProgramData"
        preferred = os.path.join(prog_data, "KidsTeensSafeGuard")
        try:
            os.makedirs(preferred, exist_ok=True)
            probe = os.path.join(preferred, ".write_test")
            with open(probe, "w", encoding="utf-8") as f:
                f.write("ok")
            os.remove(probe)
            return preferred
        except OSError:
            local = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
            fallback = os.path.join(local, "KidsTeensSafeGuard")
            os.makedirs(fallback, exist_ok=True)
            return fallback
    fallback = os.path.join(os.path.expanduser("~"), ".kidsteens-safeguard")
    os.makedirs(fallback, exist_ok=True)
    return fallback


# ---------------- Pairing Overlay (Appended to Downloaded EXE) ----------------

def read_pairing_overlay(exe_path):
    """Read short-lived single-use pairing overlay from the end of the EXE, if present."""
    if not exe_path or not os.path.isfile(exe_path):
        return None, None
    try:
        size = os.path.getsize(exe_path)
        read_len = min(size, 8192)
        with open(exe_path, "rb") as f:
            f.seek(size - read_len)
            tail = f.read(read_len)
        end_idx = tail.rfind(PAIR_MAGIC_END)
        if end_idx == -1:
            return None, None
        start_idx = tail.rfind(PAIR_MAGIC_START, 0, end_idx)
        if start_idx == -1:
            return None, None
        len_pos = start_idx + len(PAIR_MAGIC_START)
        if len_pos + 4 > end_idx:
            return None, None
        payload_len = struct.unpack("!I", tail[len_pos:len_pos + 4])[0]
        payload_start = len_pos + 4
        if payload_start + payload_len != end_idx:
            return None, None
        payload = json.loads(tail[payload_start:end_idx].decode("utf-8"))
        if not isinstance(payload, dict) or not payload.get("token"):
            return None, None
        abs_overlay_offset = (size - read_len) + start_idx
        return payload, abs_overlay_offset
    except Exception:
        return None, None


def copy_exe_without_overlay(src_path, dst_path):
    """Copy EXE to Program Files, stripping any temporary pairing overlay bytes."""
    _, overlay_offset = read_pairing_overlay(src_path)
    os.makedirs(os.path.dirname(dst_path), exist_ok=True)
    tmp_dst = dst_path + ".new"
    with open(src_path, "rb") as src, open(tmp_dst, "wb") as dst:
        remaining = overlay_offset if overlay_offset is not None else os.path.getsize(src_path)
        while remaining > 0:
            chunk = src.read(min(65536, remaining))
            if not chunk:
                break
            dst.write(chunk)
            remaining -= len(chunk)
    os.replace(tmp_dst, dst_path)


# ---------------- Domain & App Validation ----------------

def validate_domain(value):
    if not isinstance(value, str):
        return ""
    text = value.strip().lower()
    if not text or len(text) > 2048 or any(ch.isspace() for ch in text):
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        return ""
    if "://" in text:
        try:
            parsed = urllib.parse.urlparse(text)
            if parsed.scheme not in ("http", "https"):
                return ""
            if parsed.username or parsed.password:
                return ""
            host = (parsed.hostname or "").lower()
        except Exception:
            return ""
    else:
        host = text.split("/", 1)[0].split(":", 1)[0]
    host = host.rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or len(host) > 253:
        return ""
    if host == "localhost" or IP_RE.match(host) or ":" in host:
        return ""
    labels = host.split(".")
    if len(labels) < 2:
        return ""
    if any(not DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
        return ""
    return host


def normalize_app_name(value):
    if not isinstance(value, str):
        return ""
    app = value.strip().lower()
    if not app or len(app) > 128:
        return ""
    if any(ch in app for ch in '\\/:*?"<>|') or any(ord(ch) < 32 or ord(ch) == 127 for ch in app):
        return ""
    if not app.endswith(".exe"):
        app += ".exe"
    if app == ".exe" or app in SYSTEM_PROTECTED_APPS:
        return ""
    return app


def sanitize_site_list(items, exempt_hosts):
    out = []
    seen = set()
    if not isinstance(items, list):
        return out
    for item in items:
        d = validate_domain(item)
        if not d or d in exempt_hosts:
            continue
        if any(d == ex or d.endswith("." + ex) for ex in exempt_hosts):
            continue
        if d not in seen:
            seen.add(d)
            out.append(d)
    return out


def sanitize_app_list(items):
    out = []
    seen = set()
    if not isinstance(items, list):
        return out
    for item in items:
        a = normalize_app_name(item)
        if a and a not in seen:
            seen.add(a)
            out.append(a)
    return out


# ---------------- PBKDF2 PIN Verification ----------------


# ---------------- Adult Keyword Heuristic & TLS SNI ----------------

ADULT_TLDS = frozenset({"xxx", "adult", "porn", "sex"})

SAFE_HEURISTIC_TLDS = (".gov", ".edu", ".mil", ".ac.uk", ".gov.uk", ".edu.au", ".ac.jp")

SAFE_HEURISTIC_DOMAINS = frozenset({
    "sussex.ac.uk", "sussex.edu", "sussex.com", "essex.ac.uk", "essex.gov.uk",
    "middlesex.ac.uk", "middlesex.edu", "wessex.org.uk",
    "therapist.com", "goodtherapy.org", "psychologytoday.com", "betterhelp.com", "talkspace.com",
    "analytics.google.com", "google-analytics.com", "plausible.io", "mixpanel.com",
    "amplitude.com", "segment.com", "datadoghq.com", "newrelic.com",
    "wikipedia.org", "wikimedia.org", "britannica.com", "merriam-webster.com",
    "dictionary.com", "cambridge.org", "oxfordlearnersdictionaries.com",
    "github.com", "githubusercontent.com", "gitlab.com", "stackoverflow.com",
    "python.org", "pypi.org", "npmjs.com", "microsoft.com", "apple.com",
    "google.com", "googleapis.com", "gstatic.com", "cloudflare.com",
    "amazon.com", "youtube.com", "youtu.be", "netflix.com",
    "khanacademy.org", "coursera.org", "edx.org",
    "cdc.gov", "nih.gov", "who.int", "mayoclinic.org", "webmd.com", "healthline.com", "nhs.uk",
    "cockpit-project.org", "peacocktv.com", "hancock.com", "babcock.com", "hitchcock.org",
    "dickssportinggoods.com", "dickies.com", "scunthorpe.gov.uk", "basspro.com",
    "shutterfly.com", "titanic.com", "titan.com", "titans.com", "compass.com", "classic.com",
})

# Unambiguous adult compounds safe for substring matching inside domain labels.
ADULT_SUBSTRING_KEYWORDS = (
    "porn", "xvideos", "xnxx", "xhamster", "redtube", "youporn", "youjizz",
    "spankbang", "eporner", "tnaflix", "drtuber", "txxx", "hclips", "upornia",
    "onlyfans", "chaturbate", "stripchat", "bongacams", "myfreecams", "livejasmin",
    "camsoda", "jerkmate", "brazzers", "bangbros", "naughtyamerica",
    "hentai", "nhentai", "hanime", "fakku", "rule34", "e621",
    "fapello", "coomer", "erome", "motherless", "literotica",
    "blowjob", "handjob", "footjob", "creampie", "gangbang", "bukkake", "bdsm",
    "camgirl", "camboy", "sexcam", "sexchat", "sextube", "sexvideo", "hotsex",
    "freesex", "livesex", "cybersex", "nudeceleb", "nudegirl", "nudevideo", "nudepic",
    "shemale", "ladyboy", "cuckold", "threesome", "dildo", "fleshlight",
    "stripclub", "striptease", "adultcam", "adultvideo", "adulttube",
    "xxxvideo", "xxxtube", "milfhub", "javhd", "javporn", "nsfw",
)

# Ambiguous/short adult words matched ONLY as whole tokens (split on . - _ and digits).
ADULT_EXACT_TOKENS = frozenset({
    "sex", "xxx", "adult", "adults", "nude", "nudes", "naked",
    "erotic", "erotica", "fetish", "milf", "milfs", "escort", "escorts",
    "pussy", "boob", "boobs", "tits", "titties", "cock", "cocks", "dick", "dicks",
    "anal", "cum", "cumshot", "fap", "fapping", "slut", "sluts", "whore", "whores",
    "orgy", "lewd", "cam4", "livecam", "livecams", "beeg", "r34",
    "incest", "hookup", "hookups", "playboy", "penthouse", "hustler",
    "kink", "kinky", "vibrator", "jav", "ecchi", "doujin", "doujinshi",
})


def check_adult_heuristic(host):
    """Return (blocked: bool, rule: str) for unknown adult hostnames/SNI."""
    clean = validate_domain(host)
    if not clean:
        return False, ""
    for safe_tld in SAFE_HEURISTIC_TLDS:
        if clean.endswith(safe_tld):
            return False, ""
    if clean in SAFE_HEURISTIC_DOMAINS or any(clean.endswith("." + d) for d in SAFE_HEURISTIC_DOMAINS):
        return False, ""
    parts = clean.split(".")
    if len(parts) < 2:
        return False, ""
    tld = parts[-1]
    if tld in ADULT_TLDS:
        return True, f"tld:.{tld}"
    labels = parts[:-1]
    for label in labels:
        for sub in re.split(r"[-_]+", label):
            tok = sub.strip("0123456789")
            if tok and tok in ADULT_EXACT_TOKENS:
                return True, f"token:{tok}"
        for kw in ADULT_SUBSTRING_KEYWORDS:
            if kw in label:
                return True, f"keyword:{kw}"
    return False, ""


def extract_tls_sni(data):
    """Extract the TLS ClientHello SNI hostname from raw initial bytes, or '' if unavailable."""
    try:
        if not data or len(data) < 43:
            return ""
        # TLS record header: type=0x16 (Handshake), version=0x03xx, length
        if data[0] != 0x16 or data[1] != 0x03:
            return ""
        rec_len = struct.unpack("!H", data[3:5])[0]
        if len(data) < 5 + min(rec_len, 4):
            return ""
        # Handshake header: type=0x01 (ClientHello)
        pos = 5
        if data[pos] != 0x01:
            return ""
        pos += 4  # type (1) + length (3)
        pos += 2 + 32  # client version (2) + random (32)
        if pos >= len(data):
            return ""
        sid_len = data[pos]
        pos += 1 + sid_len
        if pos + 2 > len(data):
            return ""
        cs_len = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2 + cs_len
        if pos + 1 > len(data):
            return ""
        cm_len = data[pos]
        pos += 1 + cm_len
        if pos + 2 > len(data):
            return ""
        ext_total = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2
        end = min(len(data), pos + ext_total)
        while pos + 4 <= end:
            ext_type, ext_len = struct.unpack("!HH", data[pos:pos + 4])
            pos += 4
            if pos + ext_len > end:
                break
            if ext_type == 0x0000 and ext_len >= 5:  # server_name
                list_len = struct.unpack("!H", data[pos:pos + 2])[0]
                spos = pos + 2
                send = min(pos + ext_len, spos + list_len)
                while spos + 3 <= send:
                    name_type = data[spos]
                    name_len = struct.unpack("!H", data[spos + 1:spos + 3])[0]
                    spos += 3
                    if spos + name_len > send:
                        break
                    if name_type == 0x00:
                        return data[spos:spos + name_len].decode("ascii", "ignore").strip().lower().rstrip(".")
                    spos += name_len
            pos += ext_len
    except Exception:
        return ""
    return ""

def hash_pin_pbkdf2(pin, salt_b64):
    salt = base64.b64decode(salt_b64)
    dk = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, 100_000, dklen=32)
    return base64.b64encode(dk).decode("ascii")


def verify_pin(pin, salt_b64, expected_hash_b64):
    if not pin or not salt_b64 or not expected_hash_b64:
        return False
    try:
        actual = hash_pin_pbkdf2(pin, salt_b64)
        return hmac.compare_digest(actual, expected_hash_b64)
    except Exception:
        return False


# ---------------- DPAPI Token Protection (Windows) ----------------

class DATA_BLOB(ctypes.Structure if ctypes else object):
    if ctypes:
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]


DPAPI_LOCAL_MACHINE = 0x4
DPAPI_UI_FORBIDDEN = 0x1


def dpapi_protect(plaintext_str):
    """Encrypt with DPAPI in LOCAL_MACHINE scope so the SYSTEM service can read it."""
    data = plaintext_str.encode("utf-8")
    if os.name != "nt" or ctypes is None:
        return {"token_plain": plaintext_str}
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(data, len(data))
    in_blob = DATA_BLOB(len(data), buf)
    out_blob = DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob), "KidsTeensSafeGuardToken", None, None, None,
        DPAPI_LOCAL_MACHINE | DPAPI_UI_FORBIDDEN, ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError("Windows DPAPI CryptProtectData (machine scope) failed")
    try:
        encrypted = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return {"token_dpapi": base64.b64encode(encrypted).decode("ascii"), "dpapi_scope": "machine"}
    finally:
        kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(record):
    """Decrypt a saved token. Works for both machine-scope and older user-scope blobs
    (CryptUnprotectData detects the scope itself). Returns "" if it cannot be read."""
    if not isinstance(record, dict):
        return ""
    if "token_dpapi" in record:
        if os.name != "nt" or ctypes is None:
            return ""
        try:
            raw = base64.b64decode(record["token_dpapi"])
        except Exception:
            return ""
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_string_buffer(raw, len(raw))
        in_blob = DATA_BLOB(len(raw), buf)
        out_blob = DATA_BLOB()
        ok = crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, DPAPI_UI_FORBIDDEN, ctypes.byref(out_blob))
        if not ok:
            return ""
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData).decode("utf-8")
        finally:
            kernel32.LocalFree(out_blob.pbData)
    return str(record.get("token_plain") or "")


def migrate_device_file_to_machine_scope(data_dir):
    """If device.json was saved with user-scope DPAPI (or plain text), rewrite it with
    machine scope so the SYSTEM service can decrypt it. Must run as a user that can
    decrypt the old blob (the installer / --repair, run by the logged-in admin).
    Returns a short status string for the log."""
    path = os.path.join(data_dir, "device.json")
    if not os.path.exists(path):
        return "no device.json"
    try:
        with open(path, "r", encoding="utf-8") as f:
            rec = json.load(f)
    except Exception as err:
        return f"device.json unreadable: {err}"
    if not isinstance(rec, dict):
        return "device.json has unexpected format"
    if rec.get("dpapi_scope") == "machine" and "token_dpapi" in rec:
        if dpapi_unprotect(rec):
            return "already machine scope"
    token = dpapi_unprotect(rec)
    if not token:
        return "could not decrypt saved pairing (kept unchanged)"
    if os.name != "nt":
        return "not windows"
    try:
        new_rec = dpapi_protect(token)
        if dpapi_unprotect(new_rec) != token:
            return "machine-scope re-encrypt check failed (kept unchanged)"
        for k, v in rec.items():
            if k not in ("token_dpapi", "token_plain", "dpapi_scope"):
                new_rec[k] = v
        try:
            shutil.copy2(path, path + ".bak")
        except OSError:
            pass
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(new_rec, f, indent=2)
        os.replace(tmp, path)
        return "rewritten with machine scope"
    except Exception as err:
        return f"migration failed: {err}"


# ---------------- Cloudflare Family DNS (1.1.1.3 / 1.0.0.3) ----------------

class FamilyDnsChecker:
    """Fast, cached, fail-open UDP DNS check against Cloudflare 1.1.1.3 / 1.0.0.3."""

    def __init__(self, servers=FAMILY_DNS_SERVERS, dns_port=FAMILY_DNS_PORT, timeout=FAMILY_DNS_TIMEOUT, ttl=FAMILY_DNS_TTL):
        self.servers = servers
        self.dns_port = dns_port
        self.timeout = timeout
        self.ttl = ttl
        self._lock = threading.Lock()
        self._cache = {}

    @staticmethod
    def _build_query(domain):
        txid = os.urandom(2)
        header = txid + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
        qname = b""
        for label in domain.split("."):
            enc = label.encode("ascii")
            qname += bytes([len(enc)]) + enc
        qname += b"\x00"
        question = qname + struct.pack("!HH", 1, 1)
        return txid, header + question

    @staticmethod
    def _parse_a_records(packet, expected_txid):
        if len(packet) < 12 or packet[:2] != expected_txid:
            return []
        qdcount, ancount = struct.unpack("!HH", packet[4:8])
        offset = 12
        for _ in range(qdcount):
            while offset < len(packet):
                length = packet[offset]
                if length == 0:
                    offset += 1
                    break
                if (length & 0xC0) == 0xC0:
                    offset += 2
                    break
                offset += 1 + length
            offset += 4
        ips = []
        for _ in range(ancount):
            if offset >= len(packet):
                break
            if (packet[offset] & 0xC0) == 0xC0:
                offset += 2
            else:
                while offset < len(packet) and packet[offset] != 0:
                    offset += 1 + packet[offset]
                offset += 1
            if offset + 10 > len(packet):
                break
            rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", packet[offset:offset + 10])
            offset += 10
            if offset + rdlen > len(packet):
                break
            if rtype == 1 and rclass == 1 and rdlen == 4:
                ips.append(socket.inet_ntoa(packet[offset:offset + 4]))
            offset += rdlen
        return ips

    def is_blocked(self, domain):
        domain = validate_domain(domain)
        if not domain:
            return False
        now = time.monotonic()
        with self._lock:
            hit = self._cache.get(domain)
            if hit and hit[1] > now:
                return hit[0]
        blocked = None
        for dns_ip in self.servers:
            sock = None
            try:
                txid, query = self._build_query(domain)
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(self.timeout)
                sock.sendto(query, (dns_ip, self.dns_port))
                resp, _ = sock.recvfrom(512)
                ips = self._parse_a_records(resp, txid)
                blocked = bool(ips and all(ip == "0.0.0.0" for ip in ips))
                break
            except Exception:
                continue
            finally:
                if sock:
                    try:
                        sock.close()
                    except OSError:
                        pass
        if blocked is None:
            return False
        with self._lock:
            if len(self._cache) > 2000:
                self._cache.clear()
            self._cache[domain] = (blocked, now + self.ttl)
        return blocked


# ---------------- HTTP API Client ----------------

class ApiError(Exception):
    def __init__(self, message, status=0):
        super().__init__(message)
        self.status = status


class SafeGuardApi:
    def __init__(self, server_url):
        self.server_url = server_url.rstrip("/")
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _request_json(self, method, path, payload=None, token=None, timeout=10):
        url = self.server_url + path
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "X-App-Version": APP_VERSION,
        }
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as err:
            raw = ""
            try:
                raw = err.read().decode("utf-8", "replace")
            except Exception:
                pass
            msg = f"HTTP {err.code}"
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and parsed.get("error"):
                    msg = str(parsed["error"])
            except Exception:
                pass
            raise ApiError(msg, status=err.code)
        except Exception as err:
            raise ApiError(f"Connection error: {err}", status=0)

    def pair(self, pairing_token, profile_name):
        _, body = self._request_json(
            "POST",
            "/api/device/pair",
            payload={
                "pairing_token": pairing_token,
                "profile_name": profile_name,
                "app_version": APP_VERSION,
            },
        )
        return body

    def activate(self, key, device_name):
        _, body = self._request_json(
            "POST",
            "/api/device/activate",
            payload={
                "key": str(key or "").strip(),
                "device_name": str(device_name or "").strip(),
                "platform": "windows",
                "app_version": APP_VERSION,
            },
        )
        return body

    def get_settings(self, token):
        path = "/api/device/settings"
        if getattr(self, "vpn_active", None) is not None:
            path += "?vpn_active=" + ("1" if self.vpn_active else "0")
        _, body = self._request_json("GET", path, token=token)
        return body

    def report_uninstalled(self, token):
        try:
            self._request_json("POST", "/api/device/uninstalled", payload={}, token=token, timeout=8)
        except Exception:
            pass


# ---------------- Windows System Enforcement ----------------

def setup_win_api():
    """Declare 64-bit-safe argument and return types for the Win32 calls we use."""
    if os.name != "nt" or ctypes is None:
        return
    H = ctypes.c_void_p
    UINT = wintypes.UINT
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    shell32 = ctypes.windll.shell32
    LRESULT = ctypes.c_ssize_t
    sigs = [
        (kernel32.GetModuleHandleW, [wintypes.LPCWSTR], H),
        (kernel32.CreateToolhelp32Snapshot, [wintypes.DWORD, wintypes.DWORD], H),
        (kernel32.OpenProcess, [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], H),
        (kernel32.TerminateProcess, [H, UINT], wintypes.BOOL),
        (kernel32.CloseHandle, [H], wintypes.BOOL),
        (kernel32.LocalFree, [H], H),
        (user32.DefWindowProcW, [wintypes.HWND, UINT, wintypes.WPARAM, wintypes.LPARAM], LRESULT),
        (user32.PostMessageW, [wintypes.HWND, UINT, wintypes.WPARAM, wintypes.LPARAM], wintypes.BOOL),
        (user32.CreateWindowExW, [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                  ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                  wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, H], wintypes.HWND),
        (user32.LoadIconW, [wintypes.HINSTANCE, H], wintypes.HICON),
        (user32.CreatePopupMenu, [], wintypes.HMENU),
        (user32.AppendMenuW, [wintypes.HMENU, UINT, ctypes.c_size_t, wintypes.LPCWSTR], wintypes.BOOL),
        (user32.DestroyMenu, [wintypes.HMENU], wintypes.BOOL),
        (user32.TrackPopupMenu, [wintypes.HMENU, UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, H], wintypes.BOOL),
        (user32.SetForegroundWindow, [wintypes.HWND], wintypes.BOOL),
        (user32.GetCursorPos, [H], wintypes.BOOL),
        (user32.GetMessageW, [H, wintypes.HWND, UINT, UINT], wintypes.BOOL),
        (user32.TranslateMessage, [H], wintypes.BOOL),
        (user32.DispatchMessageW, [H], LRESULT),
        (user32.PostQuitMessage, [ctypes.c_int], None),
        (user32.RegisterClassExW, [H], wintypes.ATOM),
        (user32.MessageBoxW, [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, UINT], ctypes.c_int),
        (shell32.Shell_NotifyIconW, [wintypes.DWORD, H], wintypes.BOOL),
        (shell32.IsUserAnAdmin, [], wintypes.BOOL),
    ]
    for func, argtypes, restype in sigs:
        try:
            func.argtypes = argtypes
            func.restype = restype
        except Exception:
            pass


def is_admin():
    if os.name != "nt" or ctypes is None:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def list_processes():
    if os.name != "nt" or ctypes is None:
        return []
    TH32CS_SNAPPROCESS = 0x00000002

    class PROCESSENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", ctypes.c_char * 260),
        ]

    kernel32 = ctypes.windll.kernel32
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return []
    entry = PROCESSENTRY32()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32)
    found = []
    ok = kernel32.Process32First(snap, ctypes.byref(entry))
    while ok:
        name = entry.szExeFile.decode("latin1", "replace").lower()
        found.append((entry.th32ProcessID, entry.th32ParentProcessID, name))
        ok = kernel32.Process32Next(snap, ctypes.byref(entry))
    kernel32.CloseHandle(snap)
    return found


def close_pid(pid):
    if os.name != "nt" or ctypes is None or pid == os.getpid():
        return
    PROCESS_TERMINATE = 0x0001
    handle = ctypes.windll.kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if handle:
        try:
            ctypes.windll.kernel32.TerminateProcess(handle, 1)
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)


def is_safeguard_process_name(name):
    """Match KidsTeensSafeGuard.exe and browser-renamed copies like 'KidsTeensSafeGuard (1).exe'."""
    n = (name or "").strip().lower()
    return n.startswith("kidsteenssafeguard") and n.endswith(".exe")


def own_process_family():
    """Our own PID, our PyInstaller onefile bootloader parent, and our children."""
    me = os.getpid()
    parent = os.getppid()
    family = {me, parent}
    for pid, ppid, _name in list_processes():
        if ppid in (me, parent):
            family.add(pid)
    return family


def stop_other_safeguard_instances(timeout=10.0):
    """Stop any running v2.0 or previous v3 KidsTeensSafeGuard (including renamed copies)."""
    if os.name != "nt":
        return True
    deadline = time.monotonic() + timeout
    while True:
        family = own_process_family()
        others = [pid for pid, _ppid, name in list_processes() if is_safeguard_process_name(name) and pid not in family]
        if not others:
            return True
        for pid in others:
            log("Stopping previous KidsTeensSafeGuard instance PID:", pid)
            close_pid(pid)
        if time.monotonic() >= deadline:
            log("Some previous KidsTeensSafeGuard processes are still running.")
            return False
        time.sleep(0.5)


def wait_until_file_writable(path, timeout=15.0):
    """Wait until an existing file is no longer locked by a running process."""
    if os.name != "nt" or not os.path.exists(path):
        return True
    deadline = time.monotonic() + timeout
    while True:
        try:
            with open(path, "r+b"):
                return True
        except OSError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.5)


def clean_child_env():
    """Environment for launching another copy of this PyInstaller onefile exe.

    Without this, the child reuses the parent's extracted temp folder, which is
    deleted when the parent (installer) exits.
    """
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("_PYI_") or key in ("_MEIPASS2", "_MEIPASS"):
            env.pop(key, None)
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    return env


def launch_detached(args):
    """Start a detached background process with no inherited std handles."""
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    return subprocess.Popen(
        args,
        env=clean_child_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        creationflags=flags,
    )


def flush_dns():
    if os.name != "nt":
        return
    try:
        subprocess.run(["ipconfig", "/flushdns"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except Exception:
        pass


def strip_managed_hosts(lines):
    kept = []
    skipping = False
    for line in lines:
        s = line.strip()
        if s in (HOSTS_START, OLD_HOSTS_START):
            skipping = True
            continue
        if s in (HOSTS_END, OLD_HOSTS_END):
            skipping = False
            continue
        if not skipping:
            kept.append(line)
    return kept


def build_hosts_block(blocked_sites, exempt_hosts):
    clean = sanitize_site_list(list(blocked_sites), exempt_hosts)
    lines = [HOSTS_START]
    for site in sorted(clean):
        lines.append(f"0.0.0.0 {site}")
        lines.append(f":: {site}")
        if not site.startswith("www."):
            lines.append(f"0.0.0.0 www.{site}")
            lines.append(f":: www.{site}")
    lines.append(HOSTS_END)
    return lines


def apply_hosts_block(blocked_sites, exempt_hosts):
    if os.name != "nt" or not is_admin():
        return False
    try:
        try:
            with open(HOSTS_PATH, "r", encoding="utf-8", errors="replace") as f:
                existing = f.read().splitlines()
        except OSError:
            existing = []
        lines = strip_managed_hosts(existing)
        if blocked_sites:
            lines.extend(build_hosts_block(blocked_sites, exempt_hosts))
        text = "\n".join(lines).rstrip() + "\n"
        with open(HOSTS_PATH, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        flush_dns()
        return True
    except OSError as err:
        log("Could not update Windows hosts file:", err)
        return False


def remove_hosts_block():
    if os.name != "nt" or not is_admin():
        return False
    try:
        try:
            with open(HOSTS_PATH, "r", encoding="utf-8", errors="replace") as f:
                existing = f.read().splitlines()
        except OSError:
            return True
        lines = strip_managed_hosts(existing)
        text = "\n".join(lines).rstrip() + "\n"
        with open(HOSTS_PATH, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        flush_dns()
        return True
    except OSError as err:
        log("Could not clean Windows hosts file:", err)
        return False


def read_windows_proxy():
    if os.name != "nt" or winreg is None:
        return None
    try:
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            0,
            winreg.KEY_READ,
        )
    except OSError:
        return None
    try:
        try:
            enable, _ = winreg.QueryValueEx(key, "ProxyEnable")
        except OSError:
            enable = 0
        try:
            server, _ = winreg.QueryValueEx(key, "ProxyServer")
        except OSError:
            server = ""
        try:
            override, _ = winreg.QueryValueEx(key, "ProxyOverride")
        except OSError:
            override = ""
        return {"enable": int(enable), "server": str(server), "override": str(override)}
    finally:
        winreg.CloseKey(key)


def write_windows_proxy(enable, server, override=""):
    if os.name != "nt" or winreg is None:
        return
    try:
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            0,
            winreg.KEY_SET_VALUE,
        )
        try:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, int(enable))
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, str(server))
            if override:
                winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, str(override))
            else:
                try:
                    winreg.DeleteValue(key, "ProxyOverride")
                except OSError:
                    pass
        finally:
            winreg.CloseKey(key)
        _refresh_wininet()
    except OSError as err:
        log("Could not update Windows proxy settings:", err)


PROXY_REG_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def _refresh_wininet():
    if ctypes is None:
        return
    try:
        internet_set = ctypes.windll.wininet.InternetSetOptionW
        internet_set.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
        internet_set.restype = wintypes.BOOL
        internet_set(None, 39, None, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        internet_set(None, 37, None, 0)  # INTERNET_OPTION_REFRESH
    except Exception:
        pass


def _loaded_user_sids():
    """SIDs of user profiles currently loaded under HKEY_USERS (skip _Classes)."""
    sids = []
    if winreg is None:
        return sids
    try:
        with winreg.OpenKey(winreg.HKEY_USERS, "", 0, winreg.KEY_READ) as k:
            i = 0
            while True:
                try:
                    name = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                if name.endswith("_Classes"):
                    continue
                if name.startswith("S-1-5-21-") or name.startswith("S-1-12-1-"):
                    sids.append(name)
    except OSError:
        pass
    return sids


def _read_proxy_key(root, subkey):
    try:
        key = winreg.OpenKey(root, subkey, 0, winreg.KEY_READ)
    except OSError:
        return None
    try:
        vals = {}
        for name, default in (("ProxyEnable", 0), ("ProxyServer", ""), ("ProxyOverride", "")):
            try:
                vals[name], _ = winreg.QueryValueEx(key, name)
            except OSError:
                vals[name] = default
        return {"enable": int(vals["ProxyEnable"] or 0), "server": str(vals["ProxyServer"] or ""), "override": str(vals["ProxyOverride"] or "")}
    finally:
        winreg.CloseKey(key)


def _write_proxy_key(root, subkey, enable, server, override=""):
    try:
        key = winreg.CreateKey(root, subkey)
        try:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, int(enable))
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, str(server))
            if override:
                winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, str(override))
            else:
                try:
                    winreg.DeleteValue(key, "ProxyOverride")
                except OSError:
                    pass
        finally:
            winreg.CloseKey(key)
        return True
    except OSError:
        return False


def apply_user_proxies(enable, server, override, backup_file):
    """When running as SYSTEM, HKCU is SYSTEM's own hive, so also set the proxy in every
    logged-in user's hive (HKEY_USERS\\<SID>). Original values are saved once per SID
    in backup_file so they can be restored when protection is turned off."""
    if os.name != "nt" or winreg is None:
        return
    saved = {}
    if os.path.exists(backup_file):
        try:
            with open(backup_file, "r", encoding="utf-8") as f:
                saved = json.load(f) or {}
        except Exception:
            saved = {}
    changed = False
    for sid in _loaded_user_sids():
        sub = sid + "\\" + PROXY_REG_SUBKEY
        if sid not in saved:
            cur = _read_proxy_key(winreg.HKEY_USERS, sub) or {"enable": 0, "server": "", "override": ""}
            if cur.get("enable") == 1 and cur.get("server") == server:
                cur = {"enable": 0, "server": "", "override": ""}
            saved[sid] = cur
            changed = True
        _write_proxy_key(winreg.HKEY_USERS, sub, enable, server, override)
    if changed:
        try:
            tmp = backup_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(saved, f, indent=2)
            os.replace(tmp, backup_file)
        except OSError:
            pass
    _refresh_wininet()


def restore_user_proxies(backup_file, our_addr):
    if os.name != "nt" or winreg is None:
        return
    saved = {}
    if os.path.exists(backup_file):
        try:
            with open(backup_file, "r", encoding="utf-8") as f:
                saved = json.load(f) or {}
        except Exception:
            saved = {}
    sids = set(_loaded_user_sids()) | set(saved.keys())
    for sid in sids:
        sub = sid + "\\" + PROXY_REG_SUBKEY
        if sid in saved and isinstance(saved[sid], dict):
            b = saved[sid]
            _write_proxy_key(winreg.HKEY_USERS, sub, b.get("enable", 0), b.get("server", ""), b.get("override", ""))
        else:
            cur = _read_proxy_key(winreg.HKEY_USERS, sub)
            if cur and cur.get("enable") == 1 and cur.get("server") == our_addr:
                _write_proxy_key(winreg.HKEY_USERS, sub, 0, "", "")
    try:
        if os.path.exists(backup_file):
            os.remove(backup_file)
    except OSError:
        pass
    _refresh_wininet()


def _delete_reg_tree(root, subkey):
    if winreg is None:
        return
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_ALL_ACCESS) as k:
            while True:
                try:
                    child = winreg.EnumKey(k, 0)
                    _delete_reg_tree(root, subkey + "\\" + child)
                except OSError:
                    break
        winreg.DeleteKey(root, subkey)
    except OSError:
        pass


def set_browser_policies(enable_block, server_host, proxy_addr):
    """Apply or remove website-filtering proxy + DoH-off policies for Chrome, Edge, and Firefox."""
    if os.name != "nt" or winreg is None:
        return
    bypass_semi = f"localhost;127.0.0.1;<local>;{server_host}" if server_host else "localhost;127.0.0.1;<local>"
    bypass_comma = f"localhost, 127.0.0.1, {server_host}" if server_host else "localhost, 127.0.0.1"

    # Chrome & Edge (HKCU + HKLM for full coverage)
    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for path in (r"Software\Policies\Microsoft\Edge", r"Software\Policies\Google\Chrome"):
            try:
                key = winreg.CreateKey(root, path)
                try:
                    if enable_block:
                        winreg.SetValueEx(key, "ProxyMode", 0, winreg.REG_SZ, "fixed_servers")
                        winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, proxy_addr)
                        winreg.SetValueEx(key, "ProxyBypassList", 0, winreg.REG_SZ, bypass_semi)
                        winreg.SetValueEx(key, "DnsOverHttpsMode", 0, winreg.REG_SZ, "off")
                        winreg.SetValueEx(key, "QuicAllowed", 0, winreg.REG_DWORD, 0)
                    else:
                        for item in ("ProxyMode", "ProxyServer", "ProxyBypassList", "DnsOverHttpsMode", "QuicAllowed"):
                            try:
                                winreg.DeleteValue(key, item)
                            except OSError:
                                pass
                finally:
                    winreg.CloseKey(key)
            except OSError:
                pass

    # Firefox (HKLM\SOFTWARE\Policies\Mozilla\Firefox)
    ff_base = r"SOFTWARE\Policies\Mozilla\Firefox"
    try:
        if enable_block:
            with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, ff_base + r"\Proxy") as pk:
                winreg.SetValueEx(pk, "Mode", 0, winreg.REG_SZ, "manual")
                winreg.SetValueEx(pk, "HTTPProxy", 0, winreg.REG_SZ, proxy_addr)
                winreg.SetValueEx(pk, "UseHTTPProxyForAllProtocols", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(pk, "Passthrough", 0, winreg.REG_SZ, bypass_comma)
                winreg.SetValueEx(pk, "Locked", 0, winreg.REG_DWORD, 1)
            with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, ff_base + r"\DNSOverHTTPS") as dk:
                winreg.SetValueEx(dk, "Enabled", 0, winreg.REG_DWORD, 0)
                winreg.SetValueEx(dk, "Locked", 0, winreg.REG_DWORD, 1)
        else:
            _delete_reg_tree(winreg.HKEY_LOCAL_MACHINE, ff_base + r"\Proxy")
            _delete_reg_tree(winreg.HKEY_LOCAL_MACHINE, ff_base + r"\DNSOverHTTPS")
    except OSError:
        pass


def _xml_escape(v):
    return (str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;"))


def build_service_task_xml(exe_path):
    """SYSTEM task: at boot, at any logon, and every 5 minutes (watchdog)."""
    x = _xml_escape
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        '  <RegistrationInfo>\n'
        '    <Description>Kids/Teens SafeGuard parental control service (runs as SYSTEM). Starts at boot and sign-in, and is checked every 5 minutes.</Description>\n'
        '  </RegistrationInfo>\n'
        '  <Triggers>\n'
        '    <BootTrigger>\n'
        '      <Enabled>true</Enabled>\n'
        '    </BootTrigger>\n'
        '    <LogonTrigger>\n'
        '      <Enabled>true</Enabled>\n'
        '    </LogonTrigger>\n'
        '    <TimeTrigger>\n'
        '      <StartBoundary>2026-01-01T00:00:00</StartBoundary>\n'
        '      <Enabled>true</Enabled>\n'
        '      <Repetition>\n'
        '        <Interval>PT5M</Interval>\n'
        '        <StopAtDurationEnd>false</StopAtDurationEnd>\n'
        '      </Repetition>\n'
        '    </TimeTrigger>\n'
        '  </Triggers>\n'
        '  <Principals>\n'
        '    <Principal id="Author">\n'
        '      <UserId>S-1-5-18</UserId>\n'
        '      <RunLevel>HighestAvailable</RunLevel>\n'
        '    </Principal>\n'
        '  </Principals>\n'
        '  <Settings>\n'
        '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n'
        '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n'
        '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n'
        '    <AllowHardTerminate>true</AllowHardTerminate>\n'
        '    <StartWhenAvailable>true</StartWhenAvailable>\n'
        '    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n'
        '    <AllowStartOnDemand>true</AllowStartOnDemand>\n'
        '    <Enabled>true</Enabled>\n'
        '    <Hidden>false</Hidden>\n'
        '    <RunOnlyIfIdle>false</RunOnlyIfIdle>\n'
        '    <WakeToRun>false</WakeToRun>\n'
        '    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n'
        '    <Priority>5</Priority>\n'
        '    <RestartOnFailure>\n'
        '      <Interval>PT1M</Interval>\n'
        '      <Count>255</Count>\n'
        '    </RestartOnFailure>\n'
        '  </Settings>\n'
        '  <Actions Context="Author">\n'
        '    <Exec>\n'
        '      <Command>' + x(exe_path) + '</Command>\n'
        '      <Arguments>--service</Arguments>\n'
        '      <WorkingDirectory>' + x(ntpath.dirname(exe_path)) + '</WorkingDirectory>\n'
        '    </Exec>\n'
        '  </Actions>\n'
        '</Task>\n'
    )


def build_tray_task_xml(exe_path):
    """Per-user tray icon at logon (runs as the signed-in user, not SYSTEM). Cosmetic only."""
    x = _xml_escape
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        '  <RegistrationInfo>\n'
        '    <Description>Kids/Teens SafeGuard tray icon (shown to the signed-in user). Protection itself runs as the SYSTEM service.</Description>\n'
        '  </RegistrationInfo>\n'
        '  <Triggers>\n'
        '    <LogonTrigger>\n'
        '      <Enabled>true</Enabled>\n'
        '    </LogonTrigger>\n'
        '  </Triggers>\n'
        '  <Principals>\n'
        '    <Principal id="Author">\n'
        '      <GroupId>S-1-5-32-545</GroupId>\n'
        '      <RunLevel>LeastPrivilege</RunLevel>\n'
        '    </Principal>\n'
        '  </Principals>\n'
        '  <Settings>\n'
        '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n'
        '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n'
        '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n'
        '    <AllowHardTerminate>true</AllowHardTerminate>\n'
        '    <StartWhenAvailable>true</StartWhenAvailable>\n'
        '    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n'
        '    <AllowStartOnDemand>true</AllowStartOnDemand>\n'
        '    <Enabled>true</Enabled>\n'
        '    <Hidden>false</Hidden>\n'
        '    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n'
        '    <Priority>7</Priority>\n'
        '  </Settings>\n'
        '  <Actions Context="Author">\n'
        '    <Exec>\n'
        '      <Command>' + x(exe_path) + '</Command>\n'
        '      <Arguments>--tray</Arguments>\n'
        '      <WorkingDirectory>' + x(ntpath.dirname(exe_path)) + '</WorkingDirectory>\n'
        '    </Exec>\n'
        '  </Actions>\n'
        '</Task>\n'
    )


def _schtasks_create(task_name, xml_text, data_dir):
    xml_path = os.path.join(data_dir, task_name + ".xml")
    try:
        with open(xml_path, "wb") as f:
            f.write(b"\xff\xfe" + xml_text.encode("utf-16-le"))
        res = subprocess.run(
            ["schtasks", "/Create", "/TN", task_name, "/XML", xml_path, "/F"],
            capture_output=True,
            text=True,
            timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        detail = " | ".join(t.strip() for t in ((res.stderr or ""), (res.stdout or "")) if t and t.strip())
        return (res.returncode == 0), detail
    except Exception as err:
        return False, str(err)
    finally:
        try:
            os.remove(xml_path)
        except OSError:
            pass


def query_task_xml(task_name):
    """Return the registered task XML (as text) or "" if the task does not exist."""
    if os.name != "nt":
        return ""
    try:
        res = subprocess.run(
            ["schtasks", "/Query", "/TN", task_name, "/XML"],
            capture_output=True,
            timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if res.returncode != 0:
            return ""
        raw = res.stdout or b""
        for enc in ("utf-16", "utf-8", "mbcs"):
            try:
                text = raw.decode(enc)
                if "<Task" in text:
                    return text
            except Exception:
                continue
        return raw.decode("latin1", "replace")
    except Exception:
        return ""


def verify_service_task():
    """Check the service task exists and is the SYSTEM/boot version. Returns (ok, detail)."""
    xml = query_task_xml(TASK_NAME)
    if not xml or "<Task" not in xml:
        return False, "task not found"
    problems = []
    principal = re.search(r"<Principals>(.*?)</Principals>", xml, re.S | re.I)
    user = re.search(r"<UserId>\s*(.*?)\s*</UserId>", principal.group(1), re.S | re.I) if principal else None
    if not user or user.group(1).strip().upper() not in ("S-1-5-18", "SYSTEM", "NT AUTHORITY\\SYSTEM"):
        problems.append("not running as SYSTEM")
    if "BootTrigger" not in xml:
        problems.append("no boot trigger")
    if "--service" not in xml:
        problems.append("does not run --service")
    if problems:
        return False, "; ".join(problems)
    return True, "task exists (SYSTEM, boot trigger)"


def build_powershell_task_script(exe_path):
    """Register the SYSTEM task with native PowerShell cmdlets if XML import fails."""
    def q(v):
        return "'" + str(v).replace("'", "''") + "'"
    script = "$ErrorActionPreference = 'Stop'\ntry {\n    Import-Module ScheduledTasks -ErrorAction Stop\n    $exe = __EXE__\n    $work = __DIR__\n    $action = New-ScheduledTaskAction -Execute $exe -Argument '--service' -WorkingDirectory $work\n    $boot = New-ScheduledTaskTrigger -AtStartup\n    $logon = New-ScheduledTaskTrigger -AtLogOn\n    $watch = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)\n    $watch.Repetition.Interval = 'PT5M'\n        $watch.Repetition.StopAtDurationEnd = $false\n    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\\SYSTEM' -LogonType ServiceAccount -RunLevel Highest\n    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 255 -RestartInterval (New-TimeSpan -Minutes 1)\n    $settings.RunOnlyIfNetworkAvailable = $false\n    $settings.RunOnlyIfIdle = $false\n    $settings.Hidden = $false\n    Register-ScheduledTask -TaskName 'KidsTeensSafeGuard' -Action $action -Trigger @($boot, $logon, $watch) -Principal $principal -Settings $settings -Description 'Kids/Teens SafeGuard parental control service (runs as SYSTEM). Starts at boot and sign-in, and is checked every 5 minutes.' -Force -ErrorAction Stop | Out-Null\n    Write-Output 'PowerShell registered Kids/Teens SafeGuard SYSTEM task.'\n    exit 0\n} catch {\n    Write-Output ('PowerShell task registration failed: ' + $_.Exception.Message)\n    exit 1\n}\n"
    return script.replace("__EXE__", q(exe_path)).replace("__DIR__", q(ntpath.dirname(exe_path)))


def register_startup_task_powershell(exe_path):
    try:
        system_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        powershell = os.path.join(system_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        if not os.path.exists(powershell):
            powershell = "powershell.exe"
        script = build_powershell_task_script(exe_path)
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        env = clean_child_env()
        # Avoid Windows PowerShell inheriting an incompatible PowerShell 7 module path.
        env["PSModulePath"] = ";".join([
            os.path.join(system_root, "System32", "WindowsPowerShell", "v1.0", "Modules"),
            os.path.join(os.environ.get("ProgramFiles") or r"C:\Program Files", "WindowsPowerShell", "Modules"),
        ])
        res = subprocess.run(
            [powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=60,
            env=env,
            stdin=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        detail = " | ".join(t.strip() for t in ((res.stdout or ""), (res.stderr or "")) if t and t.strip())
        return res.returncode == 0, detail
    except Exception as err:
        return False, str(err)


def install_startup_task(exe_path, data_dir=None):
    """Create/replace the SYSTEM service task and the per-user tray task, then verify
    the service task really exists. Retries creation up to 3 times."""
    if os.name != "nt" or not is_admin():
        return False, "Administrator permission required."
    data_dir = data_dir or get_data_dir()
    ok, msg = False, ""
    for attempt in range(1, 4):
        ok, msg = _schtasks_create(TASK_NAME, build_service_task_xml(exe_path), data_dir)
        if not ok:
            log(f"schtasks /Create /XML attempt {attempt} failed:", msg)
        verified, detail = verify_service_task()
        if ok and verified:
            log(f"Startup task '{TASK_NAME}' verified:", detail)
            break
        log(f"ERROR: startup task '{TASK_NAME}' not verified after attempt {attempt}:", detail, "|", msg)
        if attempt == 1:
            log("Trying PowerShell Register-ScheduledTask fallback.")
            ps_ok, ps_msg = register_startup_task_powershell(exe_path)
            ps_verified, ps_detail = verify_service_task()
            if ps_ok and ps_verified:
                ok, msg = True, ps_msg
                log(f"Startup task '{TASK_NAME}' registered through PowerShell and verified:", ps_detail)
                break
            log("ERROR: PowerShell Register-ScheduledTask fallback failed:", ps_msg, "|", ps_detail)
            msg = f"{msg} | PowerShell fallback: {ps_msg}"
        time.sleep(1.5)
    else:
        ok = False
        msg = (msg + " | ") if msg else ""
        msg += "task could not be verified: " + verify_service_task()[1]
    if ok:
        verified, detail = verify_service_task()
        if not verified:
            ok, msg = False, detail
    ok_tray, msg_tray = _schtasks_create(TRAY_TASK_NAME, build_tray_task_xml(exe_path), data_dir)
    if not ok_tray:
        log("Warning: could not register tray icon task (protection is not affected):", msg_tray)
    return ok, msg


def start_scheduled_task(task_name):
    if os.name != "nt":
        return False, "not windows"
    try:
        res = subprocess.run(
            ["schtasks", "/Run", "/TN", task_name],
            capture_output=True,
            text=True,
            timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return (res.returncode == 0), (res.stdout or res.stderr or "").strip()
    except Exception as err:
        return False, str(err)


def end_scheduled_task(task_name):
    if os.name != "nt":
        return
    try:
        subprocess.run(
            ["schtasks", "/End", "/TN", task_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        pass


def remove_startup_task():
    if os.name != "nt":
        return False
    for tn in (TASK_NAME, TRAY_TASK_NAME):
        try:
            subprocess.run(
                ["schtasks", "/End", "/TN", tn],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            subprocess.run(
                ["schtasks", "/Delete", "/TN", tn, "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception:
            pass
    try:
        subprocess.run(
            ["schtasks", "/Delete", "/TN", TASK_NAME, "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return True
    except Exception:
        return False


def write_uninstall_registry(exe_path):
    if os.name != "nt" or winreg is None:
        return
    try:
        with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_REG_PATH) as k:
            winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ, APP_NAME)
            winreg.SetValueEx(k, "DisplayVersion", 0, winreg.REG_SZ, APP_VERSION)
            winreg.SetValueEx(k, "Publisher", 0, winreg.REG_SZ, APP_NAME)
            winreg.SetValueEx(k, "InstallLocation", 0, winreg.REG_SZ, os.path.dirname(exe_path))
            winreg.SetValueEx(k, "DisplayIcon", 0, winreg.REG_SZ, exe_path)
            winreg.SetValueEx(k, "UninstallString", 0, winreg.REG_SZ, f'"{exe_path}" --uninstall')
            winreg.SetValueEx(k, "NoModify", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "NoRepair", 0, winreg.REG_DWORD, 1)
    except OSError:
        pass


def remove_uninstall_registry():
    if os.name != "nt" or winreg is None:
        return
    _delete_reg_tree(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_REG_PATH)


# ---------------- VPN / tunnel adapter detection ----------------

VPN_NAME_HINTS = (
    "protun", "proton", "vpn", "tap-windows", "tap-", "wireguard", "wintun", "openvpn",
    "nordlynx", "expressvpn", "surfshark", "tailscale", "zerotier", "anyconnect", "globalprotect",
    "fortinet", "checkpoint", "sonicwall", "hamachi", "cloudflare warp", "warp",
)



def get_start_menu_shortcut_path():
    base = os.environ.get("ProgramData") or r"C:\ProgramData"
    return os.path.join(base, "Microsoft", "Windows", "Start Menu", "Programs", START_MENU_SHORTCUT_NAME)


def create_start_menu_shortcut(exe_path):
    if os.name != "nt":
        return False
    lnk = get_start_menu_shortcut_path()
    try:
        os.makedirs(os.path.dirname(lnk), exist_ok=True)
        ps = (
            "$s=(New-Object -ComObject WScript.Shell).CreateShortcut("
            + json.dumps(lnk) + ");"
            "$s.TargetPath=" + json.dumps(exe_path) + ";"
            "$s.Arguments='--menu';"
            "$s.WorkingDirectory=" + json.dumps(ntpath.dirname(exe_path)) + ";"
            "$s.Description='Open Kids/Teens SafeGuard Menu';"
            "$s.Save()"
        )
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps],
            capture_output=True,
            text=True,
            timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if res.returncode == 0 and os.path.exists(lnk):
            log("Created Start Menu shortcut:", lnk)
            return True
        log("Could not create Start Menu shortcut:", (res.stderr or res.stdout or "").strip())
    except Exception as err:
        log("Start Menu shortcut error:", err)
    return False


def remove_start_menu_shortcut():
    if os.name != "nt":
        return
    lnk = get_start_menu_shortcut_path()
    try:
        if os.path.exists(lnk):
            os.remove(lnk)
            log("Removed Start Menu shortcut:", lnk)
    except OSError:
        pass


def restrict_file_to_admins_and_system(path):
    """Restrict a ProgramData file ACL to SYSTEM and Administrators only."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return
    try:
        subprocess.run(
            [
                "icacls",
                path,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(F)",
                "*S-1-5-32-544:(F)",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception as err:
        log("icacls restriction warning:", err)


def ensure_console(title=None, force=False):
    """Ensure usable stdin/stdout/stderr for console menu/prompts even when built with console=False."""
    if os.name != "nt" or ctypes is None:
        return
    if force:
        try:
            k32f = ctypes.WinDLL("kernel32", use_last_error=True)
            if not k32f.GetConsoleWindow():
                if not k32f.AttachConsole(ctypes.c_uint32(-1).value):
                    k32f.AllocConsole()
            sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="replace")
            sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1)
            sys.stderr = sys.stdout
            if title:
                k32f.SetConsoleTitleW(title)
            try:
                hwnd = k32f.GetConsoleWindow()
                if hwnd:
                    ctypes.windll.user32.ShowWindow(hwnd, 5)
                    ctypes.windll.user32.SetForegroundWindow(hwnd)
            except Exception:
                pass
            return
        except Exception:
            pass
    try:
        import msvcrt
    except ImportError:
        msvcrt = None
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    if sys.stdin is not None and sys.stdout is not None:
        if title:
            try:
                k32.SetConsoleTitleW(title)
            except Exception:
                pass
        return
    # Check if parent process provided redirected std handles (e.g., piped stdin/stdout)
    h_in = k32.GetStdHandle(-10)   # STD_INPUT_HANDLE
    h_out = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
    INVALID = ctypes.c_void_p(-1).value
    has_pipe = bool(h_in and h_in != INVALID and h_out and h_out != INVALID)
    if has_pipe and msvcrt is not None:
        try:
            ft_in = k32.GetFileType(h_in)
            ft_out = k32.GetFileType(h_out)
            if ft_in != 0 and ft_out != 0:
                if sys.stdin is None:
                    fd_in = msvcrt.open_osfhandle(h_in, os.O_RDONLY)
                    sys.stdin = os.fdopen(fd_in, "r", encoding="utf-8", errors="replace")
                if sys.stdout is None:
                    fd_out = msvcrt.open_osfhandle(h_out, os.O_WRONLY)
                    sys.stdout = os.fdopen(fd_out, "w", encoding="utf-8", errors="replace", buffering=1)
                if sys.stderr is None:
                    sys.stderr = sys.stdout
                return
        except Exception:
            pass
    # Otherwise attach to parent console or allocate a new console window
    try:
        if not k32.AttachConsole(ctypes.c_uint32(-1).value):
            k32.AllocConsole()
        sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="replace")
        sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1)
        sys.stderr = sys.stdout
        if title:
            k32.SetConsoleTitleW(title)
    except Exception:
        pass

def detect_vpn_adapters():
    """Return a list of active VPN/tunnel adapter descriptions (Windows). Empty list if none."""
    if os.name != "nt":
        return []
    found = []
    try:
        res = subprocess.run(
            ["ipconfig", "/all"],
            capture_output=True,
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        text = (res.stdout or b"").decode("mbcs", "replace") if os.name == "nt" else ""
    except Exception:
        return []
    current = None
    disconnected = False
    dns = []

    def flush():
        if current and not disconnected:
            low = current.lower()
            if any(h in low for h in VPN_NAME_HINTS) or "10.2.0.1" in dns:
                found.append(current + (" (DNS " + ", ".join(dns) + ")" if dns else ""))

    in_dns = False
    for line in text.splitlines():
        if line and not line[0].isspace():
            flush()
            current = line.strip().rstrip(":")
            disconnected = False
            dns = []
            in_dns = False
            continue
        low = line.lower()
        if "media disconnected" in low:
            disconnected = True
        if "dns servers" in low:
            in_dns = True
            val = line.split(":", 1)[1].strip() if ":" in line else ""
            if val:
                dns.append(val)
            continue
        if in_dns:
            val = line.strip()
            if val and re.match(r"^[0-9a-fA-F:.]+", val) and ":" not in line:
                dns.append(val)
            else:
                in_dns = False
    flush()
    return found


# ---------------- v3.0.4: Windows proxy state used by WinINet/WinHTTP ----------------

_proxy_notify_counter = 0


def _points_to_our_proxy(value, our_addr=None):
    value = str(value or "").strip().lower()
    if not value:
        return False
    port = str(PROXY_PORT)
    if our_addr and ":" in str(our_addr):
        port = str(our_addr).rsplit(":", 1)[-1]
    for part in re.split(r"[;,\s]+", value):
        part = part.split("=", 1)[-1]
        part = re.sub(r"^https?://", "", part).rstrip("/")
        if part in (f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"):
            return True
    return False


def _parse_connection_blob(blob):
    try:
        b = bytes(blob)
        version, counter, flags = struct.unpack_from("<III", b, 0)
        pos = 12
        items = []
        for _ in range(3):
            n = struct.unpack_from("<I", b, pos)[0]
            pos += 4
            if n > len(b) - pos:
                return None
            items.append(b[pos:pos + n])
            pos += n
        return {"version": version, "counter": counter, "flags": flags,
                "server": items[0].decode("latin1"), "override": items[1].decode("latin1"),
                "pac": items[2], "tail": b[pos:]}
    except Exception:
        return None


def _read_connection_blob(root, subkey):
    try:
        with winreg.OpenKey(root, subkey + "\\" + "Connections", 0, winreg.KEY_READ) as k:
            value, typ = winreg.QueryValueEx(k, "DefaultConnectionSettings")
            if typ == winreg.REG_BINARY:
                return bytes(value)
    except OSError:
        pass
    return None


def _write_connection_blob(root, subkey, blob):
    with winreg.CreateKey(root, subkey + "\\" + "Connections") as k:
        if blob is None:
            try:
                winreg.DeleteValue(k, "DefaultConnectionSettings")
            except OSError:
                pass
        else:
            winreg.SetValueEx(k, "DefaultConnectionSettings", 0, winreg.REG_BINARY, bytes(blob))


def _make_connection_blob(old, enable, server, override, use_our_proxy=False):
    parsed = _parse_connection_blob(old) if old else None
    if parsed:
        flags = parsed["flags"] | 0x1
        counter = (parsed["counter"] + 1) & 0xFFFFFFFF
        version = parsed["version"]
        pac = parsed["pac"]
        tail = parsed["tail"]
    else:
        flags, counter, version, pac, tail = 0x1, 1, 0x46, b"", b"\x00" * 32
    if use_our_proxy:
        # A PAC or autodetect script must not send traffic around the local proxy.
        flags = 0x1 | 0x2
    elif enable:
        flags |= 0x2
    else:
        flags &= ~0x2
    sv = str(server or "").encode("latin1", "replace")
    ov = str(override or "").encode("latin1", "replace")
    return (struct.pack("<III", version, counter, flags)
            + struct.pack("<I", len(sv)) + sv
            + struct.pack("<I", len(ov)) + ov
            + struct.pack("<I", len(pac)) + pac + tail)


def _notify_tray(data_dir):
    global _proxy_notify_counter
    if not data_dir:
        return
    _proxy_notify_counter += 1
    try:
        path = os.path.join(data_dir, "proxy-notify.json")
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"token": f"{os.getpid()}-{time.time_ns()}-{_proxy_notify_counter}"}, f)
        # ProgramData may contain a root-owned file; grant users read access to this
        # non-secret notification file only if needed (default ProgramData ACLs do).
        os.replace(tmp, path)
    except OSError:
        pass


def _refresh_user_sessions():
    """Run WinINet refresh inside each active user's context, when running as SYSTEM."""
    if os.name != "nt" or ctypes is None:
        return False
    changed = False
    try:
        wts = ctypes.WinDLL("wtsapi32", use_last_error=True)
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class WTS_SESSION_INFOW(ctypes.Structure):
            _fields_ = [("SessionId", wintypes.DWORD), ("pWinStationName", wintypes.LPWSTR), ("State", ctypes.c_int)]

        wts.WTSEnumerateSessionsW.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                              ctypes.POINTER(ctypes.POINTER(WTS_SESSION_INFOW)), ctypes.POINTER(wintypes.DWORD)]
        wts.WTSEnumerateSessionsW.restype = wintypes.BOOL
        wts.WTSFreeMemory.argtypes = [ctypes.c_void_p]
        wts.WTSQueryUserToken.argtypes = [wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
        wts.WTSQueryUserToken.restype = wintypes.BOOL
        adv.ImpersonateLoggedOnUser.argtypes = [ctypes.c_void_p]
        adv.ImpersonateLoggedOnUser.restype = wintypes.BOOL
        adv.RevertToSelf.argtypes = []
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        sessions = ctypes.POINTER(WTS_SESSION_INFOW)()
        count = wintypes.DWORD()
        if not wts.WTSEnumerateSessionsW(None, 0, 1, ctypes.byref(sessions), ctypes.byref(count)):
            return False
        try:
            for i in range(count.value):
                if sessions[i].SessionId == 0 or sessions[i].State != 0:  # WTSActive
                    continue
                token = ctypes.c_void_p()
                if wts.WTSQueryUserToken(sessions[i].SessionId, ctypes.byref(token)):
                    try:
                        if adv.ImpersonateLoggedOnUser(token):
                            try:
                                _refresh_wininet()
                                changed = True
                            finally:
                                adv.RevertToSelf()
                    finally:
                        k32.CloseHandle(token)
        finally:
            wts.WTSFreeMemory(sessions)
    except Exception as err:
        log("Could not refresh proxy settings in user sessions:", err)
    return changed


def _publish_proxy_change(data_dir=None):
    if os.name != "nt":
        return
    _refresh_wininet()
    _refresh_user_sessions()
    _notify_tray(data_dir)


def _read_json_dict(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
            return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _save_json_dict(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def _snapshot_proxy(root, subkey, our_addr):
    cur = _read_proxy_key(root, subkey) or {"enable": 0, "server": "", "override": ""}
    blob = _read_connection_blob(root, subkey)
    parsed = _parse_connection_blob(blob) if blob else None
    leftover = _points_to_our_proxy(cur.get("server"), our_addr) or bool(parsed and _points_to_our_proxy(parsed["server"], our_addr))
    if leftover:
        # Left over from an older version; never restore a pointer to our own proxy.
        if parsed:
            blob = _make_connection_blob(blob, 0, "", "")
            # Restore normal automatic detection only for the leftover legacy state.
            fixed = bytearray(blob)
            flags = struct.unpack_from("<I", fixed, 8)[0]
            # Keep flags conservative: direct connection.
            struct.pack_into("<I", fixed, 8, (flags & ~0x2) | 1)
            blob = bytes(fixed)
        cur = {"enable": 0, "server": "", "override": ""}
    cur = dict(cur)
    cur["connection_saved"] = True
    cur["connection_blob"] = base64.b64encode(blob).decode("ascii") if blob is not None else None
    return cur


def _registry_proxy_is(root, subkey, server, override):
    cur = _read_proxy_key(root, subkey)
    parsed = _parse_connection_blob(_read_connection_blob(root, subkey) or b"")
    return bool(cur and cur.get("enable") == 1 and cur.get("server") == server
                and cur.get("override") == override
                and parsed and (parsed["flags"] & 0x2) and not (parsed["flags"] & 0xC)
                and parsed["server"] == server and parsed["override"] == override)


def _set_proxy_all(root, subkey, enable, server, override="", our=False):
    ok = _write_proxy_key(root, subkey, enable, server, override)
    try:
        old = _read_connection_blob(root, subkey)
        _write_connection_blob(root, subkey, _make_connection_blob(old, enable, server, override, use_our_proxy=our))
    except OSError as err:
        log("Could not update Windows connection proxy settings:", err)
        ok = False
    return ok


def _restore_proxy_all(root, subkey, saved, our_addr):
    cur = _read_proxy_key(root, subkey)
    blob = _read_connection_blob(root, subkey)
    parsed = _parse_connection_blob(blob) if blob else None
    current_ours = _points_to_our_proxy((cur or {}).get("server"), our_addr) or bool(
        parsed and _points_to_our_proxy(parsed.get("server"), our_addr))
    if saved is None or not isinstance(saved, dict):
        if not current_ours:
            return True
        return _set_proxy_all(root, subkey, 0, "", "")
    enable = int(saved.get("enable", 0) or 0)
    server = str(saved.get("server", "") or "")
    override = str(saved.get("override", "") or "")
    if _points_to_our_proxy(server, our_addr):
        enable, server, override = 0, "", ""
    ok = _write_proxy_key(root, subkey, enable, server, override)
    try:
        original_blob = None
        if saved.get("connection_saved") and saved.get("connection_blob"):
            try:
                original_blob = base64.b64decode(saved.get("connection_blob"))
            except Exception:
                original_blob = None
        original_parsed = _parse_connection_blob(original_blob) if original_blob else None
        if original_blob and not (original_parsed and _points_to_our_proxy(original_parsed.get("server"), our_addr)):
            _write_connection_blob(root, subkey, original_blob)
        else:
            _write_connection_blob(root, subkey, _make_connection_blob(blob, enable, server, override))
    except OSError as err:
        log("Could not restore Windows connection proxy settings:", err)
        ok = False
    return ok


def _enable_registry_privileges():
    if ctypes is None or os.name != "nt":
        return
    try:
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class LUID(ctypes.Structure):
            _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

        class LA(ctypes.Structure):
            _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]

        class TP(ctypes.Structure):
            _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", LA * 1)]

        k32.GetCurrentProcess.restype = ctypes.c_void_p
        adv.OpenProcessToken.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
        adv.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(LUID)]
        adv.AdjustTokenPrivileges.argtypes = [ctypes.c_void_p, wintypes.BOOL, ctypes.POINTER(TP), wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        token = ctypes.c_void_p()
        if adv.OpenProcessToken(k32.GetCurrentProcess(), 0x20 | 0x08, ctypes.byref(token)):
            try:
                for name in ("SeBackupPrivilege", "SeRestorePrivilege"):
                    tp = TP()
                    tp.PrivilegeCount = 1
                    if adv.LookupPrivilegeValueW(None, name, ctypes.byref(tp.Privileges[0].Luid)):
                        tp.Privileges[0].Attributes = 2
                        adv.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)
            finally:
                k32.CloseHandle(token)
    except Exception as err:
        log("Could not enable registry restore privileges:", err)


def _user_profiles():
    profiles = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", 0, winreg.KEY_READ) as k:
            i = 0
            while True:
                try:
                    sid = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                if sid.startswith("S-1-5-21-") or sid.startswith("S-1-12-1-"):
                    try:
                        with winreg.OpenKey(k, sid, 0, winreg.KEY_READ) as p:
                            path, _ = winreg.QueryValueEx(p, "ProfileImagePath")
                            profiles[sid] = os.path.expandvars(str(path))
                    except OSError:
                        pass
    except OSError:
        pass
    return profiles


def _clear_legacy_browser_policies(root, our_addr):
    """Remove only browser settings previously created by SafeGuard."""
    changed = False
    for path in (r"Software\Policies\Microsoft\Edge", r"Software\Policies\Google\Chrome"):
        try:
            with winreg.OpenKey(root if root is not None else winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
                try:
                    server, _ = winreg.QueryValueEx(key, "ProxyServer")
                except OSError:
                    server = ""
                if _points_to_our_proxy(server, our_addr):
                    for item in ("ProxyMode", "ProxyServer", "ProxyBypassList", "DnsOverHttpsMode", "QuicAllowed"):
                        try:
                            winreg.DeleteValue(key, item)
                            changed = True
                        except OSError:
                            pass
        except OSError:
            pass
    return changed


def _clear_all_legacy_settings(our_addr):
    if os.name != "nt" or winreg is None:
        return
    changed = _clear_legacy_browser_policies(winreg.HKEY_LOCAL_MACHINE, our_addr)
    changed = _clear_legacy_browser_policies(winreg.HKEY_CURRENT_USER, our_addr) or changed
    for sid in _loaded_user_sids():
        for path in (r"Software\Policies\Microsoft\Edge", r"Software\Policies\Google\Chrome"):
            try:
                with winreg.OpenKey(winreg.HKEY_USERS, sid + "\\" + path, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
                    try:
                        server, _ = winreg.QueryValueEx(key, "ProxyServer")
                    except OSError:
                        server = ""
                    if _points_to_our_proxy(server, our_addr):
                        for item in ("ProxyMode", "ProxyServer", "ProxyBypassList", "DnsOverHttpsMode", "QuicAllowed"):
                            try:
                                winreg.DeleteValue(key, item)
                                changed = True
                            except OSError:
                                pass
            except OSError:
                pass
    ff = r"SOFTWARE\Policies\Mozilla\Firefox"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ff + r"\Proxy", 0, winreg.KEY_READ) as k:
            server, _ = winreg.QueryValueEx(k, "HTTPProxy")
        if _points_to_our_proxy(server, our_addr):
            _delete_reg_tree(winreg.HKEY_LOCAL_MACHINE, ff + r"\Proxy")
            _delete_reg_tree(winreg.HKEY_LOCAL_MACHINE, ff + r"\DNSOverHTTPS")
            changed = True
    except OSError:
        pass
    try:
        with open(HOSTS_PATH, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        if any(line.strip() in (HOSTS_START, OLD_HOSTS_START) for line in lines):
            remove_hosts_block()
            changed = True
    except OSError:
        pass
    return changed


def _persistent_apply_user_proxies(server, override, backup_file):
    changed = False
    saved = _read_json_dict(backup_file)
    new_backup = False
    loaded = set(_loaded_user_sids())
    # Restore nothing from a stale backup here: retain its original saved values.
    for sid in loaded:
        sub = sid + "\\" + PROXY_REG_SUBKEY
        if sid not in saved:
            saved[sid] = _snapshot_proxy(winreg.HKEY_USERS, sub, server)
            new_backup = True
    if new_backup:
        # Never change a user's settings unless the original values were saved.
        _save_json_dict(backup_file, saved)
    for sid in loaded:
        sub = sid + "\\" + PROXY_REG_SUBKEY
        if not _registry_proxy_is(winreg.HKEY_USERS, sub, server, override):
            if _set_proxy_all(winreg.HKEY_USERS, sub, 1, server, override, our=True):
                changed = True
    return changed


def _persistent_restore_user_proxies(backup_file, our_addr):
    saved = _read_json_dict(backup_file)
    loaded = set(_loaded_user_sids())
    profiles = _user_profiles()
    remaining = {}
    changed = False
    for sid in sorted(loaded | set(saved) | set(profiles)):
        mounted = None
        hive = sid
        try:
            if sid not in loaded:
                if sid not in profiles or not is_admin():
                    if sid in saved:
                        remaining[sid] = saved[sid]
                    continue
                ntuser = os.path.join(profiles[sid], "NTUSER.DAT")
                if not os.path.isfile(ntuser):
                    if sid in saved:
                        remaining[sid] = saved[sid]
                    continue
                _enable_registry_privileges()
                mounted = "KidsTeensSafeGuardRestore" + str(os.getpid())
                res = subprocess.run(["reg.exe", "load", "HKU\\" + mounted, ntuser],
                                     capture_output=True, timeout=15,
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                if res.returncode != 0:
                    mounted = None
                    if sid in saved:
                        remaining[sid] = saved[sid]
                    log("Could not load signed-out user profile to restore proxy:", sid)
                    continue
                hive = mounted
            sub = hive + "\\" + PROXY_REG_SUBKEY
            before = (_read_proxy_key(winreg.HKEY_USERS, sub), _read_connection_blob(winreg.HKEY_USERS, sub))
            if sid in saved:
                ok = _restore_proxy_all(winreg.HKEY_USERS, sub, saved[sid], our_addr)
            else:
                ok = _restore_proxy_all(winreg.HKEY_USERS, sub, None, our_addr)
            after = (_read_proxy_key(winreg.HKEY_USERS, sub), _read_connection_blob(winreg.HKEY_USERS, sub))
            changed = changed or before != after
            if not ok and sid in saved:
                remaining[sid] = saved[sid]
            if mounted:
                for policy in (r"Software\Policies\Microsoft\Edge", r"Software\Policies\Google\Chrome"):
                    try:
                        with winreg.OpenKey(winreg.HKEY_USERS, hive + "\\" + policy, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
                            server, _ = winreg.QueryValueEx(k, "ProxyServer")
                            if _points_to_our_proxy(server, our_addr):
                                for item in ("ProxyMode", "ProxyServer", "ProxyBypassList", "DnsOverHttpsMode", "QuicAllowed"):
                                    try:
                                        winreg.DeleteValue(k, item)
                                    except OSError:
                                        pass
                    except OSError:
                        pass
        except Exception as err:
            log("Could not restore proxy for user", sid, ":", err)
            if sid in saved:
                remaining[sid] = saved[sid]
        finally:
            if mounted:
                try:
                    import gc
                    gc.collect()
                    subprocess.run(["reg.exe", "unload", "HKU\\" + mounted], capture_output=True, timeout=15,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                except Exception as err:
                    log("Could not unload user profile:", err)
    try:
        if remaining:
            _save_json_dict(backup_file, remaining)
        elif os.path.exists(backup_file):
            os.remove(backup_file)
    except OSError:
        pass
    return changed


def _proxy_state_is_ours(root, subkey, our_addr):
    cur = _read_proxy_key(root, subkey)
    blob = _read_connection_blob(root, subkey)
    parsed = _parse_connection_blob(blob) if blob else None
    if cur and _points_to_our_proxy(cur.get("server"), our_addr):
        return True
    if parsed and _points_to_our_proxy(parsed.get("server"), our_addr):
        return True
    return False


def _force_direct_if_ours(root, subkey, our_addr):
    """If this hive still points at 127.0.0.1:8080, turn the proxy off and delete ProxyServer."""
    if not _proxy_state_is_ours(root, subkey, our_addr):
        return False
    try:
        key = winreg.CreateKey(root, subkey)
        try:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            try:
                server, _ = winreg.QueryValueEx(key, "ProxyServer")
            except OSError:
                server = ""
            if _points_to_our_proxy(server, our_addr):
                try:
                    winreg.DeleteValue(key, "ProxyServer")
                except OSError:
                    pass
        finally:
            winreg.CloseKey(key)
    except OSError as err:
        log("Could not clear proxy values:", err)
    try:
        blob = _read_connection_blob(root, subkey)
        parsed = _parse_connection_blob(blob) if blob else None
        if parsed and _points_to_our_proxy(parsed.get("server"), our_addr):
            fixed = _make_connection_blob(blob, 0, "", parsed.get("override") or "")
            _write_connection_blob(root, subkey, fixed)
        elif blob is None and _proxy_state_is_ours(root, subkey, our_addr):
            pass
    except OSError as err:
        log("Could not clear connection proxy settings:", err)
    return True


def _iter_user_hives():
    """Yield (sid, hive_name, mounted_name_or_None) for loaded and offline user hives."""
    loaded = set(_loaded_user_sids())
    profiles = _user_profiles()
    for sid in sorted(loaded | set(profiles)):
        if sid in loaded:
            yield sid, sid, None
            continue
        path = profiles.get(sid)
        ntuser = os.path.join(path, "NTUSER.DAT") if path else ""
        if not ntuser or not os.path.isfile(ntuser) or not is_admin():
            continue
        _enable_registry_privileges()
        mounted = "KidsTeensSafeGuardUninstall" + str(os.getpid())
        res = subprocess.run(["reg.exe", "load", "HKU\\" + mounted, ntuser],
                             capture_output=True, timeout=20,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if res.returncode != 0:
            log("Could not load offline user profile for uninstall proxy restore:", sid)
            continue
        try:
            yield sid, mounted, mounted
        finally:
            try:
                import gc
                gc.collect()
                subprocess.run(["reg.exe", "unload", "HKU\\" + mounted], capture_output=True, timeout=20,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except Exception as err:
                log("Could not unload user profile:", err)


def uninstall_restore_all_proxies(backup_file, our_addr, data_dir=None):
    """Restore every user's proxy before ProgramData is deleted. Returns (ok, details)."""
    if os.name != "nt" or winreg is None:
        return True, "not windows"
    saved = _read_json_dict(backup_file) if backup_file and os.path.exists(backup_file) else {}
    saved = json.loads(json.dumps(saved)) if isinstance(saved, dict) else {}
    try:
        _persistent_restore_user_proxies(backup_file, our_addr)
    except Exception as err:
        log("Persistent proxy restore failed during uninstall:", err)
    problems = []
    checked = 0
    for sid, hive, mounted in _iter_user_hives():
        sub = hive + "\\" + PROXY_REG_SUBKEY
        checked += 1
        try:
            if sid in saved and isinstance(saved.get(sid), dict):
                entry = saved[sid]
                if _points_to_our_proxy(entry.get("server"), our_addr):
                    _force_direct_if_ours(winreg.HKEY_USERS, sub, our_addr)
                    if not _proxy_state_is_ours(winreg.HKEY_USERS, sub, our_addr):
                        # backup itself pointed at our proxy: make sure it is off
                        pass
                else:
                    _restore_proxy_all(winreg.HKEY_USERS, sub, entry, our_addr)
            _force_direct_if_ours(winreg.HKEY_USERS, sub, our_addr)
            if _proxy_state_is_ours(winreg.HKEY_USERS, sub, our_addr):
                problems.append(sid)
        except Exception as err:
            problems.append(f"{sid}: {err}")
    # Also the current process HKCU, in case it is not listed under HKEY_USERS enumeration.
    try:
        _force_direct_if_ours(winreg.HKEY_CURRENT_USER, PROXY_REG_SUBKEY, our_addr)
        if _proxy_state_is_ours(winreg.HKEY_CURRENT_USER, PROXY_REG_SUBKEY, our_addr):
            problems.append("HKCU")
    except Exception as err:
        problems.append("HKCU: " + str(err))
    try:
        _clear_all_legacy_settings(our_addr)
    except Exception as err:
        log("Legacy browser policy cleanup failed:", err)
    _publish_proxy_change(data_dir)
    try:
        flush_dns()
    except Exception:
        pass
    ok = not problems
    detail = f"checked {checked} user hive(s); " + ("all clear of " + our_addr if ok else "still pointing at our proxy: " + ", ".join(problems))
    log("Uninstall proxy restore:", detail)
    return ok, detail


# ---------------- Lightweight Windows System Tray Icon ----------------

class TrayIconThread(threading.Thread):
    """Visible system tray icon so Kids/Teens SafeGuard is clearly identifiable."""

    WM_APP_TRAY = 0x8000 + 20
    WM_COMMAND = 0x0111
    WM_DESTROY = 0x0002
    WM_RBUTTONUP = 0x0205
    WM_LBUTTONDBLCLK = 0x0203
    NIM_ADD = 0x00000000
    NIM_MODIFY = 0x00000001
    NIM_DELETE = 0x00000002
    NIF_MESSAGE = 0x00000001
    NIF_ICON = 0x00000002
    NIF_TIP = 0x00000004
    ID_OPEN_SITE = 1001
    ID_OPEN_MENU = 1002

    def __init__(self, app):
        super().__init__(daemon=True)
        self.app = app
        self.hwnd = None
        self._stop_requested = False

    def stop(self):
        self._stop_requested = True
        if os.name == "nt" and ctypes is not None and self.hwnd:
            try:
                ctypes.windll.user32.PostMessageW(self.hwnd, 0x0010, 0, 0)  # WM_CLOSE
            except Exception:
                pass

    def run(self):
        if os.name != "nt" or ctypes is None:
            return
        try:
            self._run_win32()
        except Exception as err:
            log("Tray icon unavailable:", err)

    def _run_win32(self):
        user32 = ctypes.windll.user32
        shell32 = ctypes.windll.shell32
        kernel32 = ctypes.windll.kernel32

        LRESULT = ctypes.c_ssize_t
        WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

        class WNDCLASSEXW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.UINT),
                ("style", wintypes.UINT),
                ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE),
                ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HICON),
                ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR),
                ("hIconSm", wintypes.HICON),
            ]

        class NOTIFYICONDATAW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("hWnd", wintypes.HWND),
                ("uID", wintypes.UINT),
                ("uFlags", wintypes.UINT),
                ("uCallbackMessage", wintypes.UINT),
                ("hIcon", wintypes.HICON),
                ("szTip", wintypes.WCHAR * 128),
            ]

        class POINT(ctypes.Structure):
            _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

        def wnd_proc(hwnd, msg, wparam, lparam):
            if msg == self.WM_APP_TRAY:
                if lparam == self.WM_LBUTTONDBLCLK:
                    webbrowser.open(self.app.server_url)
                    return 0
                if lparam == self.WM_RBUTTONUP:
                    hmenu = user32.CreatePopupMenu()
                    status = "ON" if self.app.protection_running else "OFF"
                    conn = "Online" if self.app.last_sync_ok else "Offline"
                    user32.AppendMenuW(hmenu, 0x00000001, 0, f"{APP_NAME} ({self.app.profile_name})")
                    user32.AppendMenuW(hmenu, 0x00000001, 0, f"Protection: {status} | {conn}")
                    user32.AppendMenuW(hmenu, 0x00000800, 0, None)
                    user32.AppendMenuW(hmenu, 0x00000000, self.ID_OPEN_MENU, "Open menu")
                    user32.AppendMenuW(hmenu, 0x00000000, self.ID_OPEN_SITE, "Open Parent Website")
                    pt = POINT()
                    user32.GetCursorPos(ctypes.byref(pt))
                    user32.SetForegroundWindow(hwnd)
                    user32.TrackPopupMenu(hmenu, 0x0000, pt.x, pt.y, 0, hwnd, None)
                    user32.DestroyMenu(hmenu)
                    return 0
            elif msg == self.WM_COMMAND:
                cmd = wparam & 0xFFFF
                if cmd == self.ID_OPEN_MENU:
                    try:
                        target = INSTALL_EXE if os.path.exists(INSTALL_EXE) else _current_exe_path()
                        subprocess.Popen(
                            [target, "--menu"],
                            creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0x00000010),
                            env=clean_child_env(),
                        )
                    except Exception as err:
                        log("Could not open menu from tray:", err)
                    return 0
                if cmd == self.ID_OPEN_SITE:
                    webbrowser.open(self.app.server_url)
                    return 0
            elif msg == self.WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        proc = WNDPROC(wnd_proc)
        hinst = kernel32.GetModuleHandleW(None)
        cls_name = "KidsTeensSafeGuardTrayClass"
        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.lpfnWndProc = proc
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        user32.RegisterClassExW(ctypes.byref(wc))

        hwnd = user32.CreateWindowExW(0, cls_name, APP_NAME, 0, 0, 0, 0, 0, 0, 0, hinst, None)
        if not hwnd:
            return
        self.hwnd = hwnd

        # IDI_SHIELD = 32518, fallback IDI_APPLICATION = 32512
        hicon = user32.LoadIconW(None, ctypes.c_void_p(32518)) or user32.LoadIconW(None, ctypes.c_void_p(32512))
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = hwnd
        nid.uID = 1
        nid.uFlags = self.NIF_MESSAGE | self.NIF_ICON | self.NIF_TIP
        nid.uCallbackMessage = self.WM_APP_TRAY
        nid.hIcon = hicon
        nid.szTip = f"{APP_NAME} — Active"[:127]
        shell32.Shell_NotifyIconW(self.NIM_ADD, ctypes.byref(nid))

        msg = wintypes.MSG()
        while not self._stop_requested and user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

        shell32.Shell_NotifyIconW(self.NIM_DELETE, ctypes.byref(nid))
        self.hwnd = None


# ---------------- Core SafeGuard Controller ----------------

class SafeGuardApp:
    def __init__(self, server_url=None, data_dir=None, dry_run=False, enable_family_dns=True, proxy_port=PROXY_PORT):
        self.server_url = get_server_url(server_url)
        self.server_host = get_server_host(self.server_url)
        self.exempt_hosts = get_exempt_hosts(self.server_url)
        self.data_dir = get_data_dir(data_dir)
        set_log_dir(self.data_dir)
        self.dry_run = dry_run
        self.enable_family_dns = enable_family_dns
        self.proxy_port = proxy_port

        self.device_file = os.path.join(self.data_dir, "device.json")
        self.cache_file = os.path.join(self.data_dir, "cached_settings.json")
        self.state_backup_file = os.path.join(self.data_dir, "state_backup.json")
        self.user_proxy_backup_file = os.path.join(self.data_dir, "user_proxy_backup.json")
        self.device_load_error = ""

        self.api = SafeGuardApi(self.server_url)
        self.family_dns = FamilyDnsChecker() if enable_family_dns else None

        self._lock = threading.Lock()
        self.device_token = ""
        self.profile_name = get_windows_username()
        self.settings = json.loads(json.dumps(DEFAULT_CACHED_SETTINGS))
        self.blocked_site_set = set()
        self.allowed_site_set = set()
        self.blocked_app_set = set()
        self.pause_until = 0.0
        self.last_sync_at = 0.0
        self.vpn_adapters = []
        self._ipc_server = None
        self._ipc_thread = None
        self._ipc_port = 0
        self._ipc_secret = ""
        self._ipc_activate_times = []

        self.protection_running = False
        self.prot_stop_event = threading.Event()
        self.app_shutdown_event = threading.Event()
        self._network_lock = threading.RLock()
        self.proxy_stop_event = threading.Event()
        self.proxy_thread = None
        self.proxy_generation = None
        self.watchdog_stop = threading.Event()
        self.watchdog_thread = None
        self._connections = {}
        self._connections_lock = threading.Lock()
        self._owns_service = False
        self._network_closed = False
        self._last_legacy_check = 0.0
        self._loaded_sids = set()
        self.server_sock = None
        self.actual_proxy_port = proxy_port
        self.last_sync_ok = False
        self.last_sync_error = ""
        self._offline_announced = False
        self.uninstall_triggered = False
        self.tray = None

        self._load_device()
        self._load_cached_settings()

    def _atomic_write_json(self, path, data):
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, path)

    def _load_device(self):
        self.device_load_error = ""
        if not os.path.exists(self.device_file):
            self.device_load_error = "device.json not found"
            return
        try:
            with open(self.device_file, "r", encoding="utf-8") as f:
                rec = json.load(f)
            token = dpapi_unprotect(rec)
            if token:
                self.device_token = token
                if os.name == "nt" and isinstance(rec, dict) and "token_dpapi" in rec and rec.get("dpapi_scope") != "machine":
                    # Old user-scope (or unmarked) blob that we could read: rewrite as machine scope
                    # so the SYSTEM service can always read it.
                    try:
                        new_rec = dpapi_protect(token)
                        if dpapi_unprotect(new_rec) == token:
                            for k, v in rec.items():
                                if k not in ("token_dpapi", "token_plain", "dpapi_scope"):
                                    new_rec[k] = v
                            self._atomic_write_json(self.device_file, new_rec)
                            log("Saved pairing re-protected with machine-scope DPAPI.")
                    except Exception as err:
                        log("Could not re-protect pairing with machine scope:", err)
            else:
                self.device_load_error = "saved pairing could not be decrypted by this account"
            if rec.get("profile_name"):
                self.profile_name = str(rec["profile_name"])
            if rec.get("server_url"):
                self.server_url = get_server_url(rec["server_url"])
                self.server_host = get_server_host(self.server_url)
                self.exempt_hosts = get_exempt_hosts(self.server_url)
                self.api = SafeGuardApi(self.server_url)
        except Exception as err:
            log("Could not read saved device token:", err)

    def _save_device(self, token, profile_name):
        rec = dpapi_protect(token)
        rec["profile_name"] = profile_name
        rec["server_url"] = self.server_url
        self._atomic_write_json(self.device_file, rec)
        self.device_token = token
        self.profile_name = profile_name

    def _load_cached_settings(self):
        data = json.loads(json.dumps(DEFAULT_CACHED_SETTINGS))
        if os.path.exists(self.cache_file):
            try:
                with open(self.cache_file, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    data.update(loaded)
            except Exception:
                pass
        self._apply_settings_dict(data, persist=False)

    def _apply_settings_dict(self, data, persist=True):
        sites = sanitize_site_list(data.get("blocked_sites", []), self.exempt_hosts)
        allowed = sanitize_site_list(data.get("allowed_websites", []), set())
        apps = sanitize_app_list(data.get("blocked_apps", []))
        with self._lock:
            old_sites = set(self.blocked_site_set)
            old_allowed = set(self.allowed_site_set)
            self.settings = {
                "profile_name": str(data.get("profile_name") or self.profile_name),
                "protection_on": bool(data.get("protection_on", False)),
                "blocked_sites": sites,
                "allowed_websites": allowed,
                "blocked_apps": apps,
                "updated_at": str(data.get("updated_at") or ""),
                "pin_salt": str(data.get("pin_salt") or self.settings.get("pin_salt") or ""),
                "pin_hash": str(data.get("pin_hash") or self.settings.get("pin_hash") or ""),
                "uninstall_requested": bool(data.get("uninstall_requested", False)),
                "last_seen_at": str(data.get("last_seen_at") or self.settings.get("last_seen_at") or ""),
            }
            self.profile_name = self.settings["profile_name"]
            self.blocked_site_set = set(sites)
            self.allowed_site_set = set(allowed)
            self.blocked_app_set = set(apps)
            sites_changed = (old_sites != self.blocked_site_set) or (old_allowed != self.allowed_site_set)
        if persist:
            try:
                self._atomic_write_json(self.cache_file, self.settings)
            except OSError:
                pass
        return sites_changed

    # -- Crash-Safe Network State Backup & Restore --

    def _save_proxy_backup_if_needed(self):
        if self.dry_run or os.name != "nt":
            return
        if os.path.exists(self.state_backup_file):
            return
        current = read_windows_proxy()
        if current is None:
            return
        our_addr = f"{PROXY_HOST}:{self.proxy_port}"
        if current.get("enable") == 1 and current.get("server") == our_addr:
            backup = {"enable": 0, "server": "", "override": ""}
        else:
            backup = current
        try:
            self._atomic_write_json(self.state_backup_file, backup)
        except OSError:
            pass

    def _old_restore_network_state(self, quiet=False):
        if self.dry_run or os.name != "nt":
            return
        backup = None
        if os.path.exists(self.state_backup_file):
            try:
                with open(self.state_backup_file, "r", encoding="utf-8") as f:
                    backup = json.load(f)
            except Exception:
                backup = None
        if backup is not None:
            write_windows_proxy(
                backup.get("enable", 0),
                backup.get("server", ""),
                backup.get("override", ""),
            )
            try:
                os.remove(self.state_backup_file)
            except OSError:
                pass
        else:
            cur = read_windows_proxy()
            our_addr = f"{PROXY_HOST}:{self.proxy_port}"
            if cur and cur.get("enable") == 1 and cur.get("server") == our_addr:
                write_windows_proxy(0, "", "")
        restore_user_proxies(self.user_proxy_backup_file, f"{PROXY_HOST}:{self.proxy_port}")
        set_browser_policies(False, self.server_host, "")
        remove_hosts_block()
        if not quiet:
            log("Windows network settings restored cleanly.")

    def restore_network_state(self, quiet=False):
        if self.dry_run or os.name != "nt":
            return False
        with self._network_lock:
            our_addr = f"{PROXY_HOST}:{self.proxy_port or self.actual_proxy_port}"
            users_changed = _persistent_restore_user_proxies(self.user_proxy_backup_file, our_addr)
            root, sub = winreg.HKEY_CURRENT_USER, PROXY_REG_SUBKEY
            backup = _read_json_dict(self.state_backup_file)
            cur = _read_proxy_key(root, sub)
            parsed = _parse_connection_blob(_read_connection_blob(root, sub) or b"")
            current_ours = _points_to_our_proxy((cur or {}).get("server"), our_addr) or bool(
                parsed and _points_to_our_proxy(parsed.get("server"), our_addr))
            changed = users_changed or bool(backup) or current_ours
            if backup:
                # The current account may already have been restored through its user hive.
                already = False
                if not current_ours and cur is not None:
                    already = (int(cur.get("enable", 0)) == int(backup.get("enable", 0) or 0)
                               and str(cur.get("server", "")) == str(backup.get("server", "")))
                ok = True if already else _restore_proxy_all(root, sub, backup, our_addr)
                if ok:
                    try:
                        os.remove(self.state_backup_file)
                    except OSError:
                        pass
            elif current_ours:
                _restore_proxy_all(root, sub, None, our_addr)
            legacy = _clear_all_legacy_settings(our_addr)
            if changed or legacy:
                _publish_proxy_change(self.data_dir)
            flush_dns()
            if not quiet:
                log("Windows network settings restored cleanly.")
            return True

    # -- Filtering Logic --

    def is_paused(self):
        return self.pause_until > time.monotonic()

    def pause_remaining_sec(self):
        return max(0, int(self.pause_until - time.monotonic()))

    def pause_protection(self, minutes):
        mins = max(0, min(int(minutes), 1440))
        if mins == 0:
            self.pause_until = 0.0
            log("Parent resumed protection early.")
            self._enforce_cached_state()
        else:
            self.pause_until = time.monotonic() + mins * 60.0
            log(f"Parent paused protection for {mins} minute(s).")
            if self.protection_running:
                self.stop_protection()
        return self.pause_remaining_sec()

    def host_check(self, host):
        """Return (allowed: bool, reason: str). allowed_websites beats blocked_sites, heuristics, and Family DNS."""
        if not self.protection_running:
            return True, "off"
        raw = (host or "").strip().lower().rstrip(".")
        if not raw:
            return True, "empty"
        if raw in self.exempt_hosts or IP_RE.match(raw) or ":" in raw:
            return True, "exempt"
        if any(raw == ex or raw.endswith("." + ex) for ex in self.exempt_hosts):
            return True, "exempt"
        clean = validate_domain(raw)
        if not clean:
            return True, "invalid"
        with self._lock:
            allowed = set(self.allowed_site_set)
            sites = set(self.blocked_site_set)
        for ok_site in allowed:
            if clean == ok_site or clean.endswith("." + ok_site):
                return True, "allowed_list"
        for bad in sites:
            if clean == bad or clean.endswith("." + bad):
                return False, "blocked_list"
        h_blocked, h_rule = check_adult_heuristic(clean)
        if h_blocked:
            return False, f"heuristic:{h_rule}"
        if self.protection_running and self.family_dns is not None and self.family_dns.is_blocked(clean):
            if self.protection_running:
                return False, "family_dns"
        return True, "ok"

    def host_allowed(self, host):
        allowed, _ = self.host_check(host)
        return allowed

    # -- Local HTTP/CONNECT Proxy --

    def _read_headers(self, conn):
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 65536:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        return data

    def _send_blocked(self, conn, host):
        body = (
            "<html><head><title>Blocked by Kids/Teens SafeGuard</title></head>"
            "<body style='font-family:sans-serif;text-align:center;padding:40px;'>"
            "<h1>Website Blocked</h1>"
            f"<p><strong>{host}</strong> is blocked by Kids/Teens SafeGuard.</p>"
            "</body></html>"
        ).encode("utf-8")
        header = (
            "HTTP/1.1 403 Forbidden\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("utf-8")
        try:
            conn.sendall(header + body)
        except OSError:
            pass

    def _pipe(self, src, dst):
        try:
            while not self.proxy_stop_event.is_set():
                data = src.recv(8192)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _handle_client(self, conn):
        remote = None
        try:
            conn.settimeout(8)
            data = self._read_headers(conn)
            if not data:
                return
            first = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
            parts = first.split()
            if len(parts) < 2:
                return
            method = parts[0].upper()
            target = parts[1]
            host = ""
            port = 80
            if method == "CONNECT":
                host = target.split(":", 1)[0]
                port = 443
                if ":" in target:
                    try:
                        port = int(target.split(":", 1)[1])
                    except ValueError:
                        port = 443
            else:
                if target.startswith("http://"):
                    hostport = target[7:].split("/", 1)[0]
                    host = hostport.split(":", 1)[0]
                    if ":" in hostport:
                        try:
                            port = int(hostport.split(":", 1)[1])
                        except ValueError:
                            port = 80
                else:
                    for line in data.split(b"\r\n"):
                        if line.lower().startswith(b"host:"):
                            hostport = line.split(b":", 1)[1].strip().decode("latin1", "replace")
                            host = hostport.split(":", 1)[0]
                            if ":" in hostport:
                                try:
                                    port = int(hostport.split(":", 1)[1])
                                except ValueError:
                                    port = 80
                            break
            ok_host, block_reason = self.host_check(host)
            if not ok_host:
                log(f"BLOCKED SITE ({block_reason}):", host)
                self._send_blocked(conn, host)
                return
            if not host:
                return
            remote = socket.create_connection((host, port), timeout=8)
            with self._connections_lock:
                self._connections[id(conn)] = (host, conn, remote)
            # Protection may have changed while the connection was being opened.
            if self.protection_running:
                ok_again, again_reason = self.host_check(host)
                if not ok_again:
                    log(f"BLOCKED SITE ({again_reason}):", host)
                    self._send_blocked(conn, host)
                    return
            if method == "CONNECT":
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if self.protection_running:
                    conn.settimeout(5.0)
                    try:
                        first_chunk = conn.recv(4096)
                    except socket.timeout:
                        first_chunk = b""
                    if first_chunk:
                        sni = extract_tls_sni(first_chunk)
                        if sni and sni != host.lower():
                            sni_ok, sni_reason = self.host_check(sni)
                            if not sni_ok:
                                log(f"BLOCKED SITE (SNI {sni_reason}): {sni} (tunnel {host})")
                                return
                        remote.sendall(first_chunk)
                conn.settimeout(None)
                remote.settimeout(None)
                t1 = threading.Thread(target=self._pipe, args=(conn, remote), daemon=True)
                t2 = threading.Thread(target=self._pipe, args=(remote, conn), daemon=True)
                t1.start()
                t2.start()
                t1.join()
                t2.join()
            else:
                remote.sendall(data)
                conn.settimeout(None)
                remote.settimeout(None)
                self._pipe(remote, conn)
        except OSError:
            pass
        finally:
            with self._connections_lock:
                self._connections.pop(id(conn), None)
            for s in (remote, conn):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    def _proxy_loop(self, bound_sock, stop_event=None):
        stop_event = stop_event or threading.Event()
        try:
            bound_sock.settimeout(0.5)
            while not stop_event.is_set():
                try:
                    conn, _ = bound_sock.accept()
                except socket.timeout:
                    continue
                except OSError as err:
                    if not stop_event.is_set():
                        log("Proxy listener stopped unexpectedly:", err)
                    break
                try:
                    threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()
                except Exception as err:
                    try:
                        conn.close()
                    except OSError:
                        pass
                    log("Could not start proxy connection:", err)
        except Exception as err:
            log("Proxy loop error:", repr(err))
        finally:
            try:
                bound_sock.close()
            except OSError:
                pass

    def _app_blocker_loop(self, stop_event=None):
        stop_event = stop_event or self.prot_stop_event
        announced = set()
        while not stop_event.is_set():
            try:
                with self._lock:
                    apps = set(self.blocked_app_set)
                if apps and not self.dry_run:
                    for pid, _ppid, name in list_processes():
                        if name in apps and name not in SYSTEM_PROTECTED_APPS:
                            close_pid(pid)
                            if name not in announced:
                                log("BLOCKED APP:", name)
                                announced.add(name)
            except Exception as err:
                log("App blocker error (continuing):", repr(err))
            stop_event.wait(0.6)

    # -- Persistent Proxy & Protection Lifecycle --

    def _proxy_healthy(self):
        if not self.proxy_thread or not self.proxy_thread.is_alive() or self.server_sock is None:
            return False
        try:
            with socket.create_connection((PROXY_HOST, self.actual_proxy_port), timeout=1):
                return True
        except OSError:
            return False

    def _close_listener(self):
        if self.proxy_generation is not None:
            self.proxy_generation.set()
        sock = self.server_sock
        self.server_sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        t = self.proxy_thread
        if t is not None and t is not threading.current_thread():
            t.join(timeout=2)
        self.proxy_thread = None

    def ensure_proxy(self, quiet=True):
        with self._network_lock:
            if self._proxy_healthy():
                return True
            restarting = self.server_sock is not None or self.proxy_thread is not None
            self._close_listener()
            self.proxy_stop_event.clear()
            port = self.actual_proxy_port if self.proxy_port == 0 and self.actual_proxy_port else self.proxy_port
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                elif os.name != "nt":
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((PROXY_HOST, port))
                sock.listen(128)
                self.server_sock = sock
                self.actual_proxy_port = sock.getsockname()[1]
                self.proxy_generation = threading.Event()
                self.proxy_thread = threading.Thread(
                    target=self._proxy_loop, args=(sock, self.proxy_generation),
                    name="SafeGuardProxy", daemon=True)
                self.proxy_thread.start()
            except Exception as err:
                try:
                    sock.close()
                except OSError:
                    pass
                self.server_sock = None
                self.proxy_thread = None
                now = time.monotonic()
                if not quiet or now - getattr(self, "_last_proxy_error", 0) > 30:
                    self._last_proxy_error = now
                    log(f"Could not start local proxy on {PROXY_HOST}:{port}:", err)
                return False
            log(("Proxy restarted" if restarting else "Proxy started") +
                f" on {PROXY_HOST}:{self.actual_proxy_port} | filtering {'ON' if self.protection_running else 'OFF (pass-through)'}")
            return True

    def _apply_persistent_proxy(self):
        if self.dry_run or os.name != "nt":
            return
        proxy_addr = f"{PROXY_HOST}:{self.actual_proxy_port}"
        bypass = f"localhost;127.0.0.1;<local>;{self.server_host}"
        if not os.path.exists(self.state_backup_file):
            snapshot = _snapshot_proxy(winreg.HKEY_CURRENT_USER, PROXY_REG_SUBKEY, proxy_addr)
            self._atomic_write_json(self.state_backup_file, snapshot)
        changed = _persistent_apply_user_proxies(proxy_addr, bypass, self.user_proxy_backup_file)
        # HKCU is SYSTEM's own hive for the service; still keep the current account consistent.
        if not _registry_proxy_is(winreg.HKEY_CURRENT_USER, PROXY_REG_SUBKEY, proxy_addr, bypass):
            changed = _set_proxy_all(winreg.HKEY_CURRENT_USER, PROXY_REG_SUBKEY, 1, proxy_addr, bypass, our=True) or changed
        if changed:
            _publish_proxy_change(self.data_dir)
            log("User proxy settings updated and browsers notified.")

    def _fail_open_if_needed(self):
        """Remove any SafeGuard proxy setting when the local proxy is unavailable."""
        if self.dry_run or os.name != "nt":
            return
        our_addr = f"{PROXY_HOST}:{self.actual_proxy_port or self.proxy_port}"
        needed = False
        locations = [(winreg.HKEY_CURRENT_USER, PROXY_REG_SUBKEY)]
        locations += [(winreg.HKEY_USERS, sid + "\\" + PROXY_REG_SUBKEY) for sid in _loaded_user_sids()]
        for root, sub in locations:
            cur = _read_proxy_key(root, sub) or {}
            parsed = _parse_connection_blob(_read_connection_blob(root, sub) or b"")
            if (cur.get("enable") and _points_to_our_proxy(cur.get("server"), our_addr)) or (
                parsed and (parsed["flags"] & 2) and _points_to_our_proxy(parsed["server"], our_addr)):
                needed = True
        legacy = _clear_all_legacy_settings(our_addr)
        if needed:
            log("WARNING: local proxy is unavailable; restoring user proxy settings so browsing continues.")
            self.restore_network_state(quiet=True)
        elif legacy:
            _publish_proxy_change(self.data_dir)

    def _maintain_proxy(self):
        with self._network_lock:
            if self._network_closed or self.uninstall_triggered:
                return
            if self.ensure_proxy():
                if not self.dry_run and os.name == "nt":
                    now = time.monotonic()
                    loaded = set(_loaded_user_sids())
                    if now - self._last_legacy_check >= 30 or not loaded.issubset(self._loaded_sids):
                        self._last_legacy_check = now
                        self._loaded_sids = set(loaded)
                        if _clear_all_legacy_settings(f"{PROXY_HOST}:{self.actual_proxy_port}"):
                            flush_dns()
                            _publish_proxy_change(self.data_dir)
                    self._apply_persistent_proxy()
                if self.protection_running:
                    t = getattr(self, "_app_thread", None)
                    if t is None or not t.is_alive():
                        self._start_app_blocker()
            else:
                self._fail_open_if_needed()

    def _watchdog_loop(self):
        while not self.watchdog_stop.wait(1.5):
            try:
                self._maintain_proxy()
            except Exception as err:
                log("Proxy watchdog error (continuing):", repr(err))

    def _start_app_blocker(self):
        self.prot_stop_event.set()
        self.prot_stop_event = threading.Event()
        self._app_thread = threading.Thread(target=self._app_blocker_loop, args=(self.prot_stop_event,), daemon=True)
        self._app_thread.start()

    def _clear_filter_dns(self):
        if self.family_dns is not None:
            with self.family_dns._lock:
                self.family_dns._cache.clear()
        if not self.dry_run and os.name == "nt":
            flush_dns()

    def _close_now_blocked_connections(self):
        with self._connections_lock:
            connections = list(self._connections.values())

        def close_blocked():
            for host, conn, remote in connections:
                try:
                    if self.protection_running and not self.host_allowed(host):
                        for sock in (conn, remote):
                            try:
                                sock.shutdown(socket.SHUT_RDWR)
                            except OSError:
                                pass
                except Exception:
                    pass
        if connections:
            threading.Thread(target=close_blocked, daemon=True).start()

    def _after_filter_change(self):
        # Publish the filtering decision immediately; DNS cleanup should not delay it.
        self._notify_filter_change()
        if self.protection_running:
            self._close_now_blocked_connections()

    def _notify_filter_change(self):
        if self.dry_run or os.name != "nt":
            if self.family_dns is not None:
                with self.family_dns._lock:
                    self.family_dns._cache.clear()
            return
        # Clear the family DNS cache before returning; flushing Windows DNS can run separately.
        with self.family_dns._lock if self.family_dns is not None else threading.Lock():
            if self.family_dns is not None:
                self.family_dns._cache.clear()
        def refresh():
            try:
                flush_dns()
                _publish_proxy_change(self.data_dir)
            except Exception as err:
                log("Could not refresh DNS/proxy settings:", err)
        threading.Thread(target=refresh, daemon=True).start()

    def start_protection(self, quiet=False):
        with self._network_lock:
            if not self.ensure_proxy(quiet=quiet):
                self._fail_open_if_needed()
                # Remember the requested filtering state so a recovered proxy filters immediately.
            with self._lock:
                was_running = self.protection_running
                self.protection_running = True
                sites = list(self.blocked_site_set)
                apps = list(self.blocked_app_set)
            if not was_running:
                self._start_app_blocker()
                self._after_filter_change()
            self._maintain_proxy()
        if not was_running and not quiet:
            log(f"Protection ON | Proxy {PROXY_HOST}:{self.actual_proxy_port} | Sites: {len(sites)} | Apps: {len(apps)}")
        return self._proxy_healthy()

    def stop_protection(self, quiet=False):
        with self._network_lock:
            with self._lock:
                was_running = self.protection_running
                self.protection_running = False
                self.prot_stop_event.set()
            if was_running:
                self._after_filter_change()
            # The proxy deliberately remains listening and passes traffic through.
            if not self._network_closed and not self.uninstall_triggered:
                self.ensure_proxy()
        if was_running and not quiet:
            log("Protection OFF | Local proxy remains running and passes all traffic through.")

    def _stop_all_proxy(self):
        with self._network_lock:
            self._network_closed = True
            self.watchdog_stop.set()
            with self._lock:
                self.protection_running = False
                self.prot_stop_event.set()
            # Restore direct browsing before closing the listener.
            try:
                if not self.dry_run and os.name == "nt":
                    self.restore_network_state(quiet=True)
            finally:
                self.proxy_stop_event.set()
                self._close_listener()
                with self._connections_lock:
                    connections = list(self._connections.values())
                for _host, conn, remote in connections:
                    for sock in (conn, remote):
                        try:
                            sock.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass

    # -- Remote & Local Uninstall --

    def perform_uninstall(self, notify_server=True):
        log("Starting full uninstall of Kids/Teens SafeGuard...")
        self.uninstall_triggered = True
        token = self.device_token
        self._stop_all_proxy()
        if not self.dry_run and os.name == "nt":
            self.restore_network_state(quiet=True)
            # Restore every user's proxy BEFORE ProgramData (and user_proxy_backup.json) is deleted.
            our_addr = f"{PROXY_HOST}:{self.proxy_port or self.actual_proxy_port or PROXY_PORT}"
            ok, detail = uninstall_restore_all_proxies(self.user_proxy_backup_file, our_addr, self.data_dir)
            if not ok:
                log("Proxy still set after first uninstall restore, retrying:", detail)
                ok, detail = uninstall_restore_all_proxies(self.user_proxy_backup_file, our_addr, self.data_dir)
            self.uninstall_proxy_ok = ok
            self.uninstall_proxy_detail = detail
            remove_startup_task()
            remove_uninstall_registry()
            remove_start_menu_shortcut()
        if notify_server and token:
            self.api.report_uninstalled(token)
        # Clear saved data dir
        for fname in ("device.json", "device.json.bak", "cached_settings.json", "state_backup.json", "user_proxy_backup.json", IPC_PORT_FILE, IPC_SECRET_FILE):
            fpath = os.path.join(self.data_dir, fname)
            try:
                if os.path.exists(fpath):
                    os.remove(fpath)
            except OSError:
                pass
        if not self.dry_run and os.name == "nt":
            try:
                shutil.rmtree(self.data_dir, ignore_errors=True)
            except Exception:
                pass
            # Schedule cleanup of C:\Program Files\KidsTeensSafeGuard after exit
            if os.path.isdir(INSTALL_DIR):
                try:
                    launch_detached(["cmd.exe", "/c", f'ping 127.0.0.1 -n 6 >nul & rmdir /s /q "{INSTALL_DIR}"'])
                except Exception:
                    pass
        self.app_shutdown_event.set()
        if self.tray:
            self.tray.stop()

    # -- Website Sync --

    def sync_once(self):
        if not self.device_token:
            return False
        try:
            remote = self.api.get_settings(self.device_token)
            sites_changed = self._apply_settings_dict(remote, persist=True)
            self.last_sync_ok = True
            self.last_sync_at = time.time()
            self.last_sync_error = ""
            self._unauthorized_count = 0
            if self._offline_announced:
                log("Reconnected to website.")
                self._offline_announced = False
            if self.settings.get("uninstall_requested"):
                log("Website requested remote removal from this computer.")
                self.perform_uninstall(notify_server=True)
                return True
            if self.pause_until > 0 and time.monotonic() >= self.pause_until:
                self.pause_until = 0.0
                log("Protection pause expired; resuming normal state.")
            want_on = bool(self.settings.get("protection_on", False)) and not self.is_paused()
            if want_on and not self.protection_running:
                log("Website turned Protection ON.")
                self.start_protection()
            elif not want_on and self.protection_running:
                log("Website turned Protection OFF." if not self.is_paused() else "Protection paused.")
                self.stop_protection()
            elif sites_changed:
                self._after_filter_change()
                log(f"Updated site rules ({len(self.settings['blocked_sites'])} blocked, {len(self.settings.get('allowed_websites', []))} allowed).")
            return True
        except ApiError as err:
            self.last_sync_ok = False
            self.last_sync_error = str(err)
            if err.status == 401:
                self._unauthorized_count = getattr(self, "_unauthorized_count", 0) + 1
                if self._unauthorized_count >= 3:
                    if self.protection_running:
                        log("This computer was removed from the website account. Turning protection off and restoring network settings.")
                        self.stop_protection(quiet=True)
                    self.settings["protection_on"] = False
                if not self._offline_announced:
                    log("Device token no longer valid on website.")
                    self._offline_announced = True
            else:
                if not self._offline_announced:
                    log("Offline or website unreachable — keeping cached settings active.")
                    self._offline_announced = True
            return False

    def _enforce_cached_state(self):
        """Keep the proxy running and make filtering match the cached setting."""
        if self.pause_until > 0 and time.monotonic() >= self.pause_until:
            self.pause_until = 0.0
            log("Protection pause expired; resuming normal state.")
        want_on = bool(self.settings.get("protection_on", False)) and not self.is_paused()
        if want_on and not self.protection_running:
            self.start_protection(quiet=True)
        elif not want_on and self.protection_running:
            self.stop_protection(quiet=True)
        self._maintain_proxy()

    # -- Local IPC Server (localhost-only HTTP) --

    def get_ipc_status(self):
        with self._lock:
            blocked = list(self.settings.get("blocked_sites", []))
            allowed = list(self.settings.get("allowed_websites", []))
            apps = list(self.settings.get("blocked_apps", []))
            has_pin = bool(self.settings.get("pin_hash"))
            setting_on = bool(self.settings.get("protection_on", False))
        return {
            "version": APP_VERSION,
            "profile_name": self.profile_name,
            "activated": bool(self.device_token),
            "protection_on": bool(self.protection_running),
            "setting_protection_on": setting_on,
            "paused": self.is_paused(),
            "pause_remaining_sec": self.pause_remaining_sec(),
            "online": bool(self.last_sync_ok),
            "last_sync_at": self.last_sync_at,
            "last_sync_error": self.last_sync_error,
            "vpn_active": bool(self.vpn_adapters),
            "vpn_adapters": list(self.vpn_adapters),
            "blocked_sites": blocked,
            "allowed_websites": allowed,
            "blocked_apps": apps,
            "has_parent_code": has_pin,
            "server_url": self.server_url,
        }

    def activate_with_key(self, key, device_name=None):
        name = (device_name or self.profile_name or get_windows_username() or "WindowsPC").strip()
        resp = self.api.activate(key, name)
        token = str(resp.get("device_token") or "")
        if not token:
            raise ApiError("Server did not return a device token.", status=502)
        prof = str(resp.get("profile_name") or name)
        self._save_device(token, prof)
        self._apply_settings_dict(resp, persist=True)
        self.pause_until = 0.0
        self.last_sync_ok = True
        self.last_sync_at = time.time()
        self.last_sync_error = ""
        self._enforce_cached_state()
        log("Activated via key as", prof)
        return resp

    def _ipc_authorized(self, headers, body):
        hdr_secret = (headers.get("X-SafeGuard-Secret") or "").strip()
        secret_ok = bool(hdr_secret and self._ipc_secret and hmac.compare_digest(hdr_secret, self._ipc_secret))
        with self._lock:
            pin_salt = str(self.settings.get("pin_salt") or "")
            pin_hash = str(self.settings.get("pin_hash") or "")
        if pin_hash:
            code = str((body or {}).get("parent_code") or "")
            return verify_pin(code, pin_salt, pin_hash)
        return secret_ok

    def start_ipc_server(self, port=IPC_DEFAULT_PORT):
        if self._ipc_server is not None:
            return self._ipc_port
        self._ipc_secret = secrets.token_hex(32)
        secret_path = os.path.join(self.data_dir, IPC_SECRET_FILE)
        port_path = os.path.join(self.data_dir, IPC_PORT_FILE)
        try:
            with open(secret_path, "w", encoding="utf-8") as f:
                f.write(self._ipc_secret)
            if not self.dry_run:
                restrict_file_to_admins_and_system(secret_path)
        except OSError as err:
            log("Could not write IPC secret:", err)

        app_ref = self

        class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send_json(self, status, payload):
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def _read_json(self):
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    length = 0
                if length <= 0 or length > 65536:
                    return {}
                raw = self.rfile.read(length)
                try:
                    parsed = json.loads(raw.decode("utf-8", "replace"))
                    return parsed if isinstance(parsed, dict) else {}
                except Exception:
                    return {}

            def do_GET(self):
                if self.path == "/status":
                    self._send_json(200, app_ref.get_ipc_status())
                    return
                self._send_json(404, {"ok": False, "error": "Not found"})

            def do_POST(self):
                body = self._read_json()
                if self.path == "/activate":
                    # Any local user may enter an activation key without admin rights.
                    now = time.monotonic()
                    app_ref._ipc_activate_times = [t for t in app_ref._ipc_activate_times if now - t < 60.0]
                    if len(app_ref._ipc_activate_times) >= 10:
                        self._send_json(429, {"ok": False, "error": "Too many activation attempts. Wait a minute."})
                        return
                    app_ref._ipc_activate_times.append(now)
                    key = str(body.get("key") or "").strip()
                    dev_name = str(body.get("device_name") or "").strip() or None
                    if not key:
                        self._send_json(400, {"ok": False, "error": "An activation key is required."})
                        return
                    try:
                        app_ref.activate_with_key(key, dev_name)
                        self._send_json(200, {"ok": True, "status": app_ref.get_ipc_status()})
                    except ApiError as err:
                        st = err.status if err.status in (400, 401, 409, 429) else 502
                        self._send_json(st, {"ok": False, "error": str(err)})
                    except Exception as err:
                        self._send_json(500, {"ok": False, "error": str(err)})
                    return

                if not app_ref._ipc_authorized(self.headers, body):
                    self._send_json(403, {"ok": False, "error": "Parent code or administrator authorization is required."})
                    return

                if self.path == "/pause":
                    try:
                        mins = int(body.get("minutes", 0))
                    except (TypeError, ValueError):
                        self._send_json(400, {"ok": False, "error": "Invalid minutes."})
                        return
                    rem = app_ref.pause_protection(mins)
                    self._send_json(200, {"ok": True, "pause_remaining_sec": rem, "status": app_ref.get_ipc_status()})
                    return

                if self.path == "/sync":
                    ok = app_ref.sync_once()
                    self._send_json(200, {"ok": ok, "status": app_ref.get_ipc_status()})
                    return

                if self.path == "/repair":
                    target = INSTALL_EXE if os.path.exists(INSTALL_EXE) else _current_exe_path()
                    ok_task, task_msg = install_startup_task(target, app_ref.data_dir)
                    write_uninstall_registry(target)
                    create_start_menu_shortcut(target)
                    self._send_json(200, {"ok": ok_task, "detail": task_msg})
                    return

                if self.path == "/uninstall":
                    self._send_json(200, {"ok": True})
                    def _do_uninstall():
                        time.sleep(0.3)
                        app_ref.perform_uninstall(notify_server=True)
                    threading.Thread(target=_do_uninstall, daemon=True).start()
                    return

                self._send_json(404, {"ok": False, "error": "Not found"})

        srv = None
        for try_port in (port, 0):
            try:
                srv = _ThreadingHTTPServer((IPC_HOST, try_port), _Handler)
                break
            except OSError:
                srv = None
        if srv is None:
            log("WARNING: could not bind local IPC server.")
            return 0
        self._ipc_server = srv
        self._ipc_port = srv.server_address[1]
        try:
            self._atomic_write_json(port_path, {"port": self._ipc_port, "pid": os.getpid()})
        except OSError:
            pass
        self._ipc_thread = threading.Thread(target=srv.serve_forever, name="SafeGuardIPC", daemon=True)
        self._ipc_thread.start()
        log(f"Local IPC server listening on {IPC_HOST}:{self._ipc_port}")
        return self._ipc_port

    def stop_ipc_server(self):
        srv = self._ipc_server
        self._ipc_server = None
        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass

    def run_service(self, reason="--service"):
        # Single-instance mutex on Windows (watchdog restarts are harmless)
        mutex_handle = None
        if os.name == "nt" and ctypes is not None:
            try:
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
                k32.CreateMutexW.restype = ctypes.c_void_p
                mutex_handle = k32.CreateMutexW(None, False, SERVICE_MUTEX_NAME)
                err = ctypes.get_last_error()
                if mutex_handle and err == 183:  # ERROR_ALREADY_EXISTS
                    log(f"SafeGuard v{APP_VERSION} service start ({reason}): another instance is already running; exiting.")
                    return
                if not mutex_handle and err == 5:  # ERROR_ACCESS_DENIED: mutex exists but owned by SYSTEM
                    log(f"SafeGuard v{APP_VERSION} service start ({reason}): SYSTEM instance already running; exiting.")
                    return
            except Exception as err:
                log("Mutex check failed (continuing):", err)

        self._owns_service = True
        try:
            account = os.environ.get("USERNAME") or "?"
            log(f"=== SafeGuard v{APP_VERSION} service starting | reason: {reason} | account: {account} | pid: {os.getpid()} ===")
            self.start_ipc_server()
            try:
                # Start listening before changing any saved settings. Keep original backups
                # across restarts so uninstall can restore the user's actual settings.
                self._enforce_cached_state()
                self.watchdog_thread = threading.Thread(target=self._watchdog_loop, name="SafeGuardProxyWatchdog", daemon=True)
                self.watchdog_thread.start()
                if not self.dry_run and os.name == "nt":
                    flush_dns()
            except Exception as err:
                log("Startup proxy setup failed (continuing):", err)
                try:
                    if not self._proxy_healthy():
                        self._fail_open_if_needed()
                except Exception:
                    pass
                if self.watchdog_thread is None:
                    self.watchdog_thread = threading.Thread(target=self._watchdog_loop, name="SafeGuardProxyWatchdog", daemon=True)
                    self.watchdog_thread.start()

            if not self.device_token:
                log("No readable device pairing yet:", self.device_load_error or "unknown", "- staying alive and retrying.")

            try:
                self._enforce_cached_state()
            except Exception as err:
                log("Initial enforcement error (continuing):", err)

            delay = POLL_INTERVAL
            last_reload = 0.0
            last_vpn_check = 0.0
            last_task_check = time.monotonic()
            vpn_state = None
            while not self.app_shutdown_event.is_set():
                try:
                    if not self.device_token and time.monotonic() - last_reload > 30:
                        last_reload = time.monotonic()
                        self._load_device()
                        if self.device_token:
                            log("Device pairing loaded.")
                    if os.name == "nt" and time.monotonic() - last_vpn_check > 60:
                        last_vpn_check = time.monotonic()
                        vpns = detect_vpn_adapters()
                        self.vpn_adapters = list(vpns)
                        self.api.vpn_active = bool(vpns)
                        if bool(vpns) != vpn_state:
                            vpn_state = bool(vpns)
                            if vpns:
                                log("WARNING: VPN/tunnel adapter active:", "; ".join(vpns), "- a VPN can bypass DNS filtering. Website blocking still uses the local proxy while protection is on.")
                            else:
                                log("No VPN/tunnel adapter active.")
                    if self.device_token:
                        ok = self.sync_once()
                        if ok:
                            delay = POLL_INTERVAL
                        else:
                            delay = min(max(delay * 2, POLL_INTERVAL * 2), 60.0)
                    else:
                        delay = 30.0
                    self._enforce_cached_state()
                    if os.name == "nt" and is_admin() and time.monotonic() - last_task_check > 600:
                        last_task_check = time.monotonic()
                        verified, detail = verify_service_task()
                        if not verified:
                            log("WARNING: startup task missing or changed (", detail, ") - re-creating it.")
                            target = INSTALL_EXE if os.path.exists(INSTALL_EXE) else _current_exe_path()
                            install_startup_task(target, self.data_dir)
                except Exception as err:
                    log("Service loop error (continuing):", repr(err))
                    delay = min(max(delay * 2, POLL_INTERVAL * 2), 60.0)
                if self.uninstall_triggered:
                    break
                self.app_shutdown_event.wait(delay)
            log(f"SafeGuard v{APP_VERSION} service loop ended.")
        except Exception as err:
            log("Service fatal error:", repr(err))
            raise
        finally:
            try:
                self.shutdown()
            except Exception:
                pass
            if mutex_handle and os.name == "nt" and ctypes is not None:
                try:
                    ctypes.windll.kernel32.CloseHandle(mutex_handle)
                except Exception:
                    pass

    def shutdown(self):
        self.app_shutdown_event.set()
        # A duplicate service instance (watchdog launch) must not change the active service.
        if not self._owns_service and not self.dry_run and self.server_sock is None:
            return
        self.stop_ipc_server()
        if not self._network_closed:
            self._stop_all_proxy()
        if self.tray:
            self.tray.stop()


# ---------------- One-Click Installer & Auto-Pairing Flow ----------------

def ensure_admin_or_relaunch(args_for_relaunch):
    """If not elevated, relaunch ourselves elevated (UAC prompt) and return False in this copy."""
    if os.name != "nt" or is_admin() or ctypes is None:
        return True
    try:
        exe = sys.executable if getattr(sys, "frozen", False) else sys.executable
        params = " ".join(args_for_relaunch)
        if not getattr(sys, "frozen", False):
            params = f'"{os.path.abspath(__file__)}" ' + params
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params.strip(), None, 1)
        if int(rc) > 32:
            return False
    except Exception:
        pass
    show_message(
        APP_NAME,
        "Administrator permission is required to install Kids/Teens SafeGuard.\n\n"
        "Right-click KidsTeensSafeGuard.exe and choose 'Run as administrator'.",
        is_error=True,
    )
    return False


def _current_exe_path():
    return sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__)


def install_and_start_tasks(target_exe, data_dir):
    ok_task, task_msg = install_startup_task(target_exe, data_dir)
    if not ok_task:
        log("Warning: could not register startup task:", task_msg)
    ok_run, run_msg = start_scheduled_task(TASK_NAME) if ok_task else (False, "task not registered")
    if ok_run:
        log("SafeGuard SYSTEM service task started.")
    elif getattr(sys, "frozen", False):
        log("Could not start service via scheduled task:", run_msg, "- launching directly.")
        try:
            launch_detached([target_exe, "--service"])
        except Exception as err:
            log("Direct launch failed:", err)
    # Tray icon for the currently signed-in user (cosmetic; ignore failures)
    if getattr(sys, "frozen", False):
        try:
            launch_detached([target_exe, "--tray"])
        except Exception:
            pass
    return ok_task, task_msg


def _cleanup_cancelled_setup(data_dir, existed_before):
    """If setup was cancelled before activation and we created an empty data folder, remove it."""
    if existed_before or not data_dir or not os.path.isdir(data_dir):
        return
    try:
        if os.path.exists(os.path.join(data_dir, "device.json")):
            return
        for name in os.listdir(data_dir):
            if name not in ("safeguard.log",):
                return
        shutil.rmtree(data_dir, ignore_errors=True)
    except OSError:
        pass


def run_installer(server_override=None, data_dir_override=None):
    exe_path = _current_exe_path()
    overlay, _ = read_pairing_overlay(exe_path)
    if overlay:
        log("Ignoring old pairing data inside this download; the activation key is required.")
    overlay = None
    srv_url = server_override or DEFAULT_SERVER

    if os.name == "nt" and not is_admin():
        if not ensure_admin_or_relaunch([]):
            return 1 if not is_admin() else 0

    data_dir_existed_before = os.path.isdir(data_dir_override or os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData", "KidsTeensSafeGuard"))
    data_dir = get_data_dir(data_dir_override)
    set_log_dir(data_dir)
    log(f"=== SafeGuard v{APP_VERSION} installer started ===")
    mig = migrate_device_file_to_machine_scope(data_dir)
    log("Pairing file check:", mig)
    app = SafeGuardApp(server_url=srv_url, data_dir=data_dir_override)

    # Step 1: Pair via embedded single-use token (or reuse existing token if upgrading without overlay)
    if overlay and overlay.get("token"):
        try:
            resp = app.api.pair(overlay["token"], get_windows_username())
            token = str(resp.get("device_token") or "")
            if not token:
                raise ApiError("Server did not return a device token.")
            prof = str(resp.get("profile_name") or get_windows_username())
            app._save_device(token, prof)
            app._apply_settings_dict(resp, persist=True)
            log("Paired with website as", prof)
        except ApiError as err:
            if app.device_token:
                log("Pairing token not accepted (", err, ") - keeping existing pairing.")
            else:
                show_message(
                    APP_NAME,
                    f"Could not connect this computer automatically:\n{err}\n\n"
                    "Please log in to your Kids/Teens SafeGuard website or app and download the Windows file again.",
                    is_error=True,
                )
                return 1
    elif not app.device_token:
        ensure_console(f"{APP_NAME} v{APP_VERSION} Setup", force=True)
        activated = False
        print("=" * 56)
        print(f"  {APP_NAME} v{APP_VERSION} - Activation")
        print("=" * 56)
        print("Sign up on your parent control website. Your activation")
        print("key is sent to your email (looks like KTSG-XXXX-XXXX-XXXX).")
        print("Enter 0 to cancel setup. Nothing is installed until the key is accepted.")
        print("-" * 56)
        while not activated:
            try:
                key_in = input("Enter activation key: ").strip()
            except (EOFError, KeyboardInterrupt):
                print("Setup cancelled. Nothing was installed.")
                _cleanup_cancelled_setup(data_dir, data_dir_existed_before)
                return 1
            if not key_in or key_in == "0":
                print("Setup cancelled. Nothing was installed.")
                _cleanup_cancelled_setup(data_dir, data_dir_existed_before)
                return 1
            try:
                resp = app.api.activate(key_in, get_windows_username())
                token = str(resp.get("device_token") or "")
                if not token:
                    raise ApiError("Server did not return a device token.")
                prof = str(resp.get("profile_name") or get_windows_username())
                app._save_device(token, prof)
                app._apply_settings_dict(resp, persist=True)
                log("Activated during install as", prof)
                print(f"Activated! Connected as: {prof}")
                activated = True
            except ApiError as err:
                print(f"Activation failed: {err}")
                if err.status in (409, 429):
                    show_message(APP_NAME, f"Activation failed:\n{err}", is_error=True)
                    return 1
    else:
        log("Keeping existing pairing for", app.profile_name)

    # Step 2: Stop any running older instance cleanly and restore leftover proxy state
    end_scheduled_task(TASK_NAME)
    end_scheduled_task(TRAY_TASK_NAME)
    stop_other_safeguard_instances()
    if os.name == "nt":
        app.restore_network_state(quiet=True)

    # Step 3: Install clean binary (without pairing overlay) to Program Files
    if getattr(sys, "frozen", False):
        try:
            if os.path.abspath(exe_path).lower() != os.path.abspath(INSTALL_EXE).lower():
                if not wait_until_file_writable(INSTALL_EXE):
                    stop_other_safeguard_instances()
                if not wait_until_file_writable(INSTALL_EXE):
                    raise OSError("The installed Kids/Teens SafeGuard file is still in use. Please restart the computer and run this file again.")
                copy_exe_without_overlay(exe_path, INSTALL_EXE)
                log("Installed program file to", INSTALL_EXE)
        except Exception as err:
            show_message(APP_NAME, f"Could not install to Program Files:\n{err}", is_error=True)
            return 1
        target_exe = INSTALL_EXE
    else:
        target_exe = exe_path

    # Step 4: Register SYSTEM start task (boot + logon + 5-minute watchdog), tray task, Installed Apps entry, Start Menu shortcut
    ok_task, task_msg = install_and_start_tasks(target_exe, data_dir)
    write_uninstall_registry(target_exe)
    create_start_menu_shortcut(target_exe)
    if not ok_task:
        log("INSTALL FAILED: startup task could not be created:", task_msg)
        show_message(
            APP_NAME,
            "Kids/Teens SafeGuard was copied to this computer, but Windows did not keep its "
            "automatic start task, so it would stop after a restart.\n\n"
            f"Details: {task_msg}\n\n"
            "Please restart the computer and run the downloaded file again as administrator, "
            "or run fix-safeguard.ps1 as administrator.",
            is_error=True,
        )
        return 1

    show_message(
        APP_NAME,
        f"Kids/Teens SafeGuard {APP_VERSION} is installed and connected!\n\n"
        f"Computer: {app.profile_name}\n\n"
        "It now runs automatically in the background (look for the shield icon near the clock) "
        "and starts with Windows. Manage protection ON/OFF, blocked websites, blocked apps, or "
        "remove SafeGuard remotely from your Kids/Teens SafeGuard website or phone app.",
        is_error=False,
    )
    return 0


def run_repair(data_dir_override=None, quiet=False):
    """Re-create the scheduled tasks, migrate pairing to machine scope, and start the service.
    Does not need a pairing overlay and never deletes the existing pairing."""
    if os.name == "nt" and not is_admin():
        if not ensure_admin_or_relaunch(["--repair"]):
            return 1
    data_dir = get_data_dir(data_dir_override)
    set_log_dir(data_dir)
    log(f"=== SafeGuard v{APP_VERSION} --repair started ===")
    log("Pairing file check:", migrate_device_file_to_machine_scope(data_dir))

    exe_path = _current_exe_path()
    target_exe = INSTALL_EXE if os.path.exists(INSTALL_EXE) else exe_path
    if getattr(sys, "frozen", False) and os.path.abspath(exe_path).lower() != os.path.abspath(INSTALL_EXE).lower():
        end_scheduled_task(TASK_NAME)
        stop_other_safeguard_instances()
        try:
            if wait_until_file_writable(INSTALL_EXE):
                copy_exe_without_overlay(exe_path, INSTALL_EXE)
                target_exe = INSTALL_EXE
                log("Copied program file to", INSTALL_EXE)
        except Exception as err:
            log("Could not copy program file to Program Files:", err)
    else:
        end_scheduled_task(TASK_NAME)
        stop_other_safeguard_instances()

    ok_task, task_msg = install_startup_task(target_exe, data_dir)
    log("Service task registered:" if ok_task else "Service task registration FAILED:", task_msg)
    write_uninstall_registry(target_exe)
    create_start_menu_shortcut(target_exe)
    ok_run, run_msg = start_scheduled_task(TASK_NAME) if ok_task else (False, "task not registered")
    log("Service task start:" if ok_run else "Service task start FAILED:", run_msg)
    if getattr(sys, "frozen", False):
        try:
            launch_detached([target_exe, "--tray"])
        except Exception:
            pass
    if not quiet and not ok_task:
        show_message(APP_NAME, f"Repair could not register the startup task:\n{task_msg}", is_error=True)
    return 0 if (ok_task and ok_run) else 1


# ---------------- Per-user tray icon (separate from the SYSTEM service) ----------------

class TrayStatus:
    """Read-only view of cached state for the tray menu."""

    def __init__(self, data_dir):
        self.data_dir = data_dir
        self.server_url = DEFAULT_SERVER

    @property
    def profile_name(self):
        try:
            with open(os.path.join(self.data_dir, "device.json"), "r", encoding="utf-8") as f:
                return str(json.load(f).get("profile_name") or "")
        except Exception:
            return ""

    @property
    def protection_running(self):
        try:
            with open(os.path.join(self.data_dir, "cached_settings.json"), "r", encoding="utf-8") as f:
                return bool(json.load(f).get("protection_on", False))
        except Exception:
            return False

    @property
    def last_sync_ok(self):
        try:
            age = time.time() - os.path.getmtime(os.path.join(self.data_dir, "cached_settings.json"))
            return age < 180
        except Exception:
            return False


def run_tray(data_dir_override=None):
    if os.name != "nt" or ctypes is None:
        return 0
    shared = os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData", "KidsTeensSafeGuard")
    if not data_dir_override and os.path.isdir(shared):
        data_dir = shared
    else:
        data_dir = get_data_dir(data_dir_override)
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateMutexW.restype = ctypes.c_void_p
        h = k32.CreateMutexW(None, False, TRAY_MUTEX_NAME)
        if h and ctypes.get_last_error() == 183:
            return 0
    except Exception:
        pass
    status = TrayStatus(data_dir)
    tray = TrayIconThread(status)
    stop = threading.Event()

    def notify_loop():
        # Runs in the signed-in user's session, including immediately at logon.
        previous = object()
        previous_proxy = object()
        while not stop.is_set():
            try:
                path = os.path.join(data_dir, "proxy-notify.json")
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        token = f.read()
                except OSError:
                    token = ""
                current = read_windows_proxy()
                our_addr = f"{PROXY_HOST}:{PROXY_PORT}"
                if current and current.get("enable") == 1 and _points_to_our_proxy(current.get("server"), our_addr):
                    try:
                        with socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=0.7):
                            listening = True
                    except OSError:
                        listening = False
                    if not listening:
                        # Give the service one short chance to restart its listener.
                        time.sleep(1.0)
                        try:
                            with socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=0.7):
                                listening = True
                        except OSError:
                            listening = False
                    if not listening:
                        _set_proxy_all(winreg.HKEY_CURRENT_USER, PROXY_REG_SUBKEY, 0, "", "")
                        current = read_windows_proxy()
                        _refresh_wininet()
                if token != previous or current != previous_proxy:
                    _refresh_wininet()
                    previous, previous_proxy = token, current
            except Exception:
                pass
            stop.wait(1.0)

    threading.Thread(target=notify_loop, name="SafeGuardTrayNotify", daemon=True).start()
    try:
        tray.run()
    finally:
        stop.set()
        _refresh_wininet()
    return 0



# ---------------- Local IPC Client & Numbered Console Menu ----------------

class SafeGuardIpcClient:
    """Talks to the running SYSTEM service over localhost HTTP."""

    def __init__(self, data_dir):
        self.data_dir = data_dir
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _get_port(self):
        path = os.path.join(self.data_dir, IPC_PORT_FILE)
        try:
            with open(path, "r", encoding="utf-8") as f:
                port = int(json.load(f).get("port") or 0)
                if 1 <= port <= 65535:
                    return port
        except Exception:
            pass
        return IPC_DEFAULT_PORT

    def _get_secret(self):
        path = os.path.join(self.data_dir, IPC_SECRET_FILE)
        try:
            with open(path, "r", encoding="utf-8") as f:
                return f.read().strip()
        except Exception:
            return ""

    def request(self, method, path, payload=None, include_secret=False, timeout=15):
        port = self._get_port()
        url = f"http://{IPC_HOST}:{port}{path}"
        headers = {"Accept": "application/json"}
        if include_secret:
            sec = self._get_secret()
            if sec:
                headers["X-SafeGuard-Secret"] = sec
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as err:
            raw = ""
            try:
                raw = err.read().decode("utf-8", "replace")
            except Exception:
                pass
            try:
                parsed = json.loads(raw) if raw else {}
            except Exception:
                parsed = {"ok": False, "error": f"HTTP {err.code}"}
            return err.code, parsed
        except Exception as err:
            return 0, {"ok": False, "error": f"Service unreachable: {err}"}


def _read_cached_fallback_status(data_dir):
    prof = ""
    activated = False
    try:
        with open(os.path.join(data_dir, "device.json"), "r", encoding="utf-8") as f:
            rec = json.load(f)
            prof = str(rec.get("profile_name") or "")
            activated = bool(rec.get("token_dpapi") or rec.get("token_plain"))
    except Exception:
        pass
    cached = {}
    try:
        with open(os.path.join(data_dir, "cached_settings.json"), "r", encoding="utf-8") as f:
            cached = json.load(f)
    except Exception:
        pass
    return {
        "version": APP_VERSION,
        "profile_name": prof or str(cached.get("profile_name") or ""),
        "activated": activated,
        "protection_on": bool(cached.get("protection_on", False)),
        "paused": False,
        "pause_remaining_sec": 0,
        "online": False,
        "last_sync_at": 0.0,
        "last_sync_error": "Background service is not running",
        "vpn_active": False,
        "vpn_adapters": [],
        "blocked_sites": list(cached.get("blocked_sites", [])),
        "allowed_websites": list(cached.get("allowed_websites", [])),
        "blocked_apps": list(cached.get("blocked_apps", [])),
        "has_parent_code": bool(cached.get("pin_hash")),
        "pin_salt": str(cached.get("pin_salt") or ""),
        "pin_hash": str(cached.get("pin_hash") or ""),
        "service_running": False,
    }


def _load_cached_pin(data_dir):
    try:
        with open(os.path.join(data_dir, "cached_settings.json"), "r", encoding="utf-8") as f:
            cached = json.load(f)
        return str(cached.get("pin_salt") or ""), str(cached.get("pin_hash") or "")
    except Exception:
        return "", ""


def _fmt_sync_time(ts):
    if not ts:
        return "Never"
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
    except Exception:
        return "Unknown"


def _menu_input(prompt):
    try:
        return input(prompt)
    except EOFError:
        return None


def run_menu(data_dir_override=None):
    """Numbered console menu (1, 2, 3, 4, 0) talking to the SYSTEM service."""
    ensure_console(f"{APP_NAME} v{APP_VERSION} - Menu")
    shared = os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData", "KidsTeensSafeGuard")
    if data_dir_override:
        data_dir = get_data_dir(data_dir_override)
    elif os.path.isdir(shared):
        data_dir = shared
    else:
        data_dir = get_data_dir(None)
    ipc = SafeGuardIpcClient(data_dir)

    def fetch_status():
        code, body = ipc.request("GET", "/status", timeout=4)
        if code == 200 and isinstance(body, dict):
            body["service_running"] = True
            return body
        return _read_cached_fallback_status(data_dir)

    while True:
        print("")
        print("=" * 52)
        print(f"  {APP_NAME} v{APP_VERSION} - Main Menu")
        print("=" * 52)
        print("  1. Show status")
        print("  2. Enter or change activation key")
        print("  3. Show blocked and allowed websites")
        print("  4. Parent options (needs parent code)")
        print("  0. Exit")
        print("-" * 52)
        choice = _menu_input("Select an option (0-4): ")
        if choice is None:
            return 0
        choice = choice.strip()

        if choice == "0":
            print("Goodbye.")
            return 0

        elif choice == "1":
            st = fetch_status()
            svc = "Running" if st.get("service_running") else "NOT RUNNING"
            if st.get("paused"):
                rem_m = max(1, (int(st.get("pause_remaining_sec") or 0) + 59) // 60)
                prot = f"PAUSED ({rem_m} min remaining)"
            else:
                prot = "ON" if st.get("protection_on") else "OFF"
            online = "Online" if st.get("online") else "Offline"
            print("")
            print("--- SafeGuard Status ---")
            print(f"  Version     : {st.get('version', APP_VERSION)}")
            print(f"  Service     : {svc}")
            print(f"  Computer    : {st.get('profile_name') or '(not activated)'}")
            print(f"  Protection  : {prot}")
            print(f"  Connection  : {online}")
            print(f"  Last sync   : {_fmt_sync_time(st.get('last_sync_at'))}")
            if st.get("last_sync_error") and not st.get("online"):
                print(f"  Sync note   : {st.get('last_sync_error')}")
            if st.get("vpn_active"):
                adapters = ", ".join(st.get("vpn_adapters") or ["VPN detected"])
                print(f"  VPN warning : ACTIVE ({adapters}) - a VPN can bypass DNS filtering!")
            else:
                print("  VPN warning : None detected")

        elif choice == "2":
            st = fetch_status()
            print("")
            print("--- Enter or Change Activation Key ---")
            if st.get("activated"):
                print(f"  Currently activated as: {st.get('profile_name')}")
            print("  Format: KTSG-XXXX-XXXX-XXXX (enter 0 to cancel)")
            key_in = _menu_input("  Activation key: ")
            if key_in is None:
                return 0
            key_in = key_in.strip()
            if not key_in or key_in == "0":
                print("  Cancelled.")
                continue
            default_name = st.get("profile_name") or get_windows_username()
            name_in = _menu_input(f"  Computer name [{default_name}]: ")
            if name_in is None:
                return 0
            dev_name = name_in.strip() or default_name
            code, resp = ipc.request("POST", "/activate", payload={"key": key_in, "device_name": dev_name}, timeout=15)
            if code == 200 and resp.get("ok"):
                new_st = resp.get("status") or {}
                print(f"  Success! Activated as '{new_st.get('profile_name', dev_name)}'.")
                print(f"  Protection is now: {'ON' if new_st.get('protection_on') else 'OFF'}")
            elif code == 0:
                print("  Background service is not running. Use Parent options -> Repair startup task, or run the installer as administrator.")
            else:
                print(f"  Activation failed: {resp.get('error', f'HTTP {code}')}")

        elif choice == "3":
            st = fetch_status()
            blocked = st.get("blocked_sites") or []
            allowed = st.get("allowed_websites") or []
            print("")
            print(f"--- Allowed Websites ({len(allowed)}) [always permitted] ---")
            if allowed:
                for i, site in enumerate(allowed, 1):
                    print(f"  {i}. {site}")
            else:
                print("  (none)")
            print(f"--- Blocked Websites ({len(blocked)}) ---")
            if blocked:
                for i, site in enumerate(blocked, 1):
                    print(f"  {i}. {site}")
            else:
                print("  (none)")

        elif choice == "4":
            pin_salt, pin_hash = _load_cached_pin(data_dir)
            parent_code = ""
            print("")
            print("--- Parent Options ---")
            if pin_hash:
                entered = _menu_input("  Enter parent code (or 0 to cancel): ")
                if entered is None:
                    return 0
                entered = entered.strip()
                if not entered or entered == "0":
                    print("  Cancelled.")
                    continue
                if not verify_pin(entered, pin_salt, pin_hash):
                    print("  Wrong parent code.")
                    continue
                parent_code = entered
            else:
                print("  Note: no parent code cached yet (administrator secret required).")

            while True:
                print("")
                print("  1. Pause protection for X minutes")
                print("  2. Sync now")
                print("  3. Repair startup task")
                print("  4. Uninstall Kids/Teens SafeGuard")
                print("  0. Back to main menu")
                sub = _menu_input("  Choose parent option (0-4): ")
                if sub is None:
                    return 0
                sub = sub.strip()
                if sub == "0":
                    break
                elif sub == "1":
                    mins_str = _menu_input("  Pause for how many minutes? (1-180, or 0 to resume): ")
                    if mins_str is None:
                        return 0
                    try:
                        mins = int(mins_str.strip())
                        if mins < 0 or mins > 1440:
                            raise ValueError()
                    except ValueError:
                        print("  Please enter a valid number of minutes (0-180).")
                        continue
                    code, resp = ipc.request(
                        "POST",
                        "/pause",
                        payload={"minutes": mins, "parent_code": parent_code},
                        include_secret=True,
                        timeout=10,
                    )
                    if code == 200 and resp.get("ok"):
                        if mins == 0:
                            print("  Protection resumed.")
                        else:
                            print(f"  Protection paused for {mins} minute(s).")
                    else:
                        print(f"  Could not pause protection: {resp.get('error', f'HTTP {code}')}")
                elif sub == "2":
                    code, resp = ipc.request(
                        "POST",
                        "/sync",
                        payload={"parent_code": parent_code},
                        include_secret=True,
                        timeout=15,
                    )
                    if code == 200 and resp.get("ok"):
                        st2 = resp.get("status") or {}
                        print(f"  Synced! Protection: {'ON' if st2.get('protection_on') else 'OFF'} | Online: {st2.get('online')}")
                    else:
                        print(f"  Sync failed: {resp.get('error', f'HTTP {code}')}")
                elif sub == "3":
                    code, resp = ipc.request(
                        "POST",
                        "/repair",
                        payload={"parent_code": parent_code},
                        include_secret=True,
                        timeout=30,
                    )
                    if code == 200 and resp.get("ok"):
                        print(f"  Startup task repaired: {resp.get('detail', 'OK')}")
                    elif code == 0:
                        print("  Service not running; attempting local repair...")
                        rc = run_repair(data_dir_override=data_dir_override, quiet=True)
                        print("  Repair succeeded." if rc == 0 else "  Repair failed (run as Administrator).")
                    else:
                        print(f"  Repair failed: {resp.get('error') or resp.get('detail') or f'HTTP {code}'}")
                elif sub == "4":
                    confirm = _menu_input("  Type YES to permanently uninstall SafeGuard: ")
                    if confirm is None:
                        return 0
                    if confirm.strip() != "YES":
                        print("  Uninstall cancelled.")
                        continue
                    code, resp = ipc.request(
                        "POST",
                        "/uninstall",
                        payload={"parent_code": parent_code},
                        include_secret=True,
                        timeout=15,
                    )
                    if code == 200 and resp.get("ok"):
                        print("  Uninstall started. SafeGuard will restore your network settings and remove itself.")
                        return 0
                    else:
                        print(f"  Uninstall failed: {resp.get('error', f'HTTP {code}')}")
                else:
                    print("  Invalid choice. Enter 0, 1, 2, 3, or 4.")
        else:
            print("  Invalid choice. Enter 0, 1, 2, 3, or 4.")

# ---------------- Non-Disruptive Self-Test ----------------

def run_self_test(server_url=None):
    import tempfile

    url = get_server_url(server_url)
    log(f"=== {APP_NAME} v{APP_VERSION} Self-Test (Non-Disruptive Dry Run) ===")
    failures = []

    def check(name, cond, detail=""):
        if cond:
            log(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
        else:
            log(f"  [FAIL] {name}" + (f" ({detail})" if detail else ""))
            failures.append(name)

    # 1. Username & DPAPI
    uname = get_windows_username()
    check("Windows username detection", bool(uname), uname)
    try:
        enc = dpapi_protect("v3-test-token")
        dec = dpapi_unprotect(enc)
        check("Token protection round-trip", dec == "v3-test-token", "DPAPI" if "token_dpapi" in enc else "fallback")
    except Exception as err:
        check("Token protection round-trip", False, str(err))

    # 2. Overlay reader & stripper
    with tempfile.TemporaryDirectory(prefix="sg_v3_test_") as tmp:
        fake_exe = os.path.join(tmp, "sample (1).exe")
        stripped_exe = os.path.join(tmp, "installed.exe")
        base_bytes = b"MZFAKEEXE" * 100
        payload = json.dumps({"token": "pair_abc123", "server": url}).encode("utf-8")
        with open(fake_exe, "wb") as f:
            f.write(base_bytes + PAIR_MAGIC_START + struct.pack("!I", len(payload)) + payload + PAIR_MAGIC_END)
        parsed, off = read_pairing_overlay(fake_exe)
        copy_exe_without_overlay(fake_exe, stripped_exe)
        stripped_bytes = open(stripped_exe, "rb").read()
        check(
            "Pairing overlay read & strip",
            parsed is not None and parsed.get("token") == "pair_abc123" and stripped_bytes == base_bytes,
            f"offset={off}",
        )

    # 3. Domain validation & exempt hosts
    exempt = get_exempt_hosts(url)
    check("Domain validation", validate_domain("https://www.Example.COM/a") == "example.com" and validate_domain("evil.com\n0.0.0.0 bank.com") == "")
    check("SafeGuard site exempt", sanitize_site_list(["pornhub.com", "kidsteens-safeguard.kidsteenssafeguard.workers.dev"], exempt) == ["pornhub.com"])

    # 4. Live Worker API reachability
    api = SafeGuardApi(url)
    try:
        api.get_settings("invalid-selftest-token")
        check("Live Worker API reachable", False, "unexpected 200")
    except ApiError as err:
        check("Live Worker API reachable", err.status == 401, f"HTTP {err.status}")

    # 5. Family DNS
    dns = FamilyDnsChecker()
    check("Family DNS allows example.com", not dns.is_blocked("example.com"))
    log(f"  [INFO] Family DNS on pornhub.com: {'blocked (0.0.0.0)' if dns.is_blocked('pornhub.com') else 'not blocked / UDP 53 filtered'}")

    # 6. Local proxy dry-run test
    with tempfile.TemporaryDirectory(prefix="sg_v3_proxy_") as tmp:
        app = SafeGuardApp(server_url=url, data_dir=tmp, dry_run=True, enable_family_dns=False, proxy_port=0)
        app._apply_settings_dict({"protection_on": True, "blocked_sites": ["blocked-test.example"], "blocked_apps": []}, persist=True)
        started = app.start_protection(quiet=True)
        port = app.actual_proxy_port
        blocked_ok = False
        if started and port > 0:
            try:
                s = socket.create_connection((PROXY_HOST, port), timeout=3)
                s.sendall(b"CONNECT blocked-test.example:443 HTTP/1.1\r\nHost: blocked-test.example:443\r\n\r\n")
                resp = s.recv(512).decode("latin1", "replace")
                s.close()
                blocked_ok = "403 Forbidden" in resp
            except Exception:
                blocked_ok = False
        app.shutdown()
        check("Local proxy blocks listed site (dry-run)", started and blocked_ok, f"port {port}")

    # 7. Check if running frozen EXE itself carries a test overlay (if invoked on a paired copy)
    if getattr(sys, "frozen", False):
        ov, _ = read_pairing_overlay(sys.executable)
        log(f"  [INFO] Running EXE overlay present: {bool(ov)}")

    # 7. Adult heuristic, false-positive guard, and allowed_websites override
    h_pos_ok = all(check_adult_heuristic(d)[0] for d in ("freeporntube.com", "live-sex-chat.net", "randomsite.xxx", "nsfw-leaks.io"))
    h_neg_ok = all(not check_adult_heuristic(d)[0] for d in ("sussex.ac.uk", "essex.gov.uk", "therapist.com", "analytics.google.com", "scunthorpe.gov.uk", "peacocktv.com"))
    check("Adult heuristic true positives", h_pos_ok)
    check("Adult heuristic false-positive guard", h_neg_ok)
    with tempfile.TemporaryDirectory(prefix="sg_v4_allow_") as tmp:
        app2 = SafeGuardApp(server_url=url, data_dir=tmp, dry_run=True, enable_family_dns=False, proxy_port=0)
        app2._apply_settings_dict({
            "protection_on": True,
            "blocked_sites": ["onlyfans.com"],
            "allowed_websites": ["onlyfans.com", "freeporntube.com"],
            "blocked_apps": [],
        }, persist=True)
        app2.protection_running = True
        check("allowed_websites overrides blocked & heuristic", app2.host_allowed("onlyfans.com") and app2.host_allowed("freeporntube.com") and not app2.host_allowed("xvideos.com"))

    if failures:
        log(f"SELF-TEST FAILED: {', '.join(failures)}")
        return 1
    log("ALL V4 SELF-TESTS PASSED!")
    return 0


def install_exit_handlers(app):
    atexit.register(app.shutdown)

    def _sig_handler(_signum, _frame):
        app.shutdown()
        sys.exit(0)

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _sig_handler)
            except Exception:
                pass


def main():
    setup_win_api()
    args = sys.argv[1:]
    server_override = None
    data_dir_override = None
    i = 0
    while i < len(args):
        if args[i] == "--server" and i + 1 < len(args):
            server_override = args[i + 1]
            i += 2
            continue
        if args[i] == "--data-dir" and i + 1 < len(args):
            data_dir_override = args[i + 1]
            i += 2
            continue
        i += 1

    if "--self-test" in args:
        sys.exit(run_self_test(server_url=server_override))

    if "--restore-network" in args:
        if os.name == "nt" and not is_admin():
            ensure_admin_or_relaunch(["--restore-network"])
            sys.exit(0)
        app = SafeGuardApp(server_url=server_override, data_dir=data_dir_override)
        if os.name == "nt":
            # Prevent the running service from immediately reapplying the proxy.
            end_scheduled_task(TASK_NAME)
            stop_other_safeguard_instances()
            try:
                app.settings["protection_on"] = False
                app._atomic_write_json(app.cache_file, app.settings)
            except OSError:
                pass
        app.restore_network_state()
        sys.exit(0)

    if "--uninstall" in args:
        if os.name == "nt" and not is_admin():
            ensure_admin_or_relaunch(["--uninstall"])
            sys.exit(0)
        end_scheduled_task(TASK_NAME)
        end_scheduled_task(TRAY_TASK_NAME)
        app = SafeGuardApp(server_url=server_override, data_dir=data_dir_override)
        stop_other_safeguard_instances()
        wait_until_file_writable(INSTALL_EXE)
        app.perform_uninstall(notify_server=True)
        if getattr(app, "uninstall_proxy_ok", True):
            show_message(APP_NAME, "Kids/Teens SafeGuard has been uninstalled and network settings were restored.")
        else:
            show_message(APP_NAME, "Kids/Teens SafeGuard was removed, but a proxy setting may still point at 127.0.0.1:8080.\n\n"
                         + str(getattr(app, "uninstall_proxy_detail", "")) +
                         "\n\nOpen Windows Settings, go to Network & internet, then Proxy, and turn off 'Use a proxy server'.", is_error=True)
        sys.exit(0)

    if "--service" in args:
        data_dir = get_data_dir(data_dir_override)
        set_log_dir(data_dir)
        # Never let the service die silently: log, wait, and start over.
        while True:
            try:
                app = SafeGuardApp(server_url=server_override, data_dir=data_dir_override)
                install_exit_handlers(app)
                app.run_service(reason="scheduled task / --service")
                if app.uninstall_triggered or app.app_shutdown_event.is_set():
                    sys.exit(0)
                # run_service returned without uninstall: duplicate instance -> exit quietly
                sys.exit(0)
            except SystemExit:
                raise
            except Exception as err:
                log(f"SafeGuard v{APP_VERSION} service crashed, restarting in 30 s:", repr(err))
                time.sleep(30)

    if "--tray" in args:
        sys.exit(run_tray(data_dir_override=data_dir_override))

    if "--repair" in args:
        sys.exit(run_repair(data_dir_override=data_dir_override))

    if "--menu" in args:
        sys.exit(run_menu(data_dir_override=data_dir_override))

    if "--install" in args:
        sys.exit(run_installer(server_override=server_override, data_dir_override=data_dir_override))

    # Default with no flags:
    # - If running the installed EXE from Program Files (with no pairing overlay) -> open numbered menu.
    # - Otherwise (downloaded EXE) -> run one-click installer (pairing overlay or activation key prompt).
    cur_exe = _current_exe_path()
    overlay, _ = read_pairing_overlay(cur_exe)
    if (
        not overlay
        and os.path.abspath(cur_exe).lower() == os.path.abspath(INSTALL_EXE).lower()
    ):
        sys.exit(run_menu(data_dir_override=data_dir_override))

    sys.exit(run_installer(server_override=server_override, data_dir_override=data_dir_override))


if __name__ == "__main__":
    main()
