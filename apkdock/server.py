"""
apkdock - a tiny self-hosted update server for your own Android apps.

Serves APKs by package name. New versions arrive from
  1) GitHub Releases of the repositories you follow, or
  2) a browser upload on the password-protected admin page.

Devices ask GET /api/latest?package=<name> and download the file from the returned url.
The first APK of each package pins its signing certificate; APKs signed with another key are rejected.

Standard library only. MIT License.
"""
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
import socket
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import apk

__version__ = "1.2.0"

DATA = os.environ.get("DATA_DIR", "/data")
PORT = int(os.environ.get("PORT", "8080"))
PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
if PASSWORD in ("change-me", "changeme", "password", "admin"):
    # the example value from compose.yaml must never open the admin page
    print("apkdock: ADMIN_PASSWORD is still the example value - the admin page stays disabled", flush=True)
    # empty means "admin page disabled"
    PASSWORD = ""  # nosec B105
elif PASSWORD and len(PASSWORD) < 10:
    print("apkdock: warning - ADMIN_PASSWORD is short; use at least 10 characters", flush=True)
TOKEN = os.environ.get("GITHUB_TOKEN", "")
POLL_MINUTES = max(5, int(os.environ.get("POLL_MINUTES", "60")))
KEEP = max(1, int(os.environ.get("KEEP_VERSIONS", "5")))
MAX_UPLOAD = int(os.environ.get("MAX_UPLOAD_MB", "200")) * 1024 * 1024
DEFAULT_LANG = os.environ.get("DEFAULT_LANG", "en")
SESSION_DAYS = 30
MAX_DEVICES = 500
LOGIN_MAX_FAILS = 5            # per address ...
LOGIN_WINDOW = 15 * 60         # ... within this many seconds, then wait until the window has passed

PKG_RE = re.compile(r"^[A-Za-z][\w]*(\.[A-Za-z][\w]*)+$")
REPO_RE = re.compile(r"^[\w.-]+/[\w.-]+$")

APPS = os.path.join(DATA, "apps")
CONFIG = os.path.join(DATA, "config.json")
DEVICES = os.path.join(DATA, "devices.json")
SECRET_PATH = os.path.join(DATA, ".secret")

lock = threading.RLock()
status = {}                     # repo -> (status key, params)
wake = threading.Event()

# ---------------------------------------------------------------- translations

I18N_DIR = os.path.join(os.path.dirname(__file__), "i18n")
LANGS = {}
for _f in sorted(os.listdir(I18N_DIR)):
    if _f.endswith(".json"):
        with open(os.path.join(I18N_DIR, _f), encoding="utf-8") as _fh:
            LANGS[_f[:-5]] = json.load(_fh)


class _Keep(dict):
    def __missing__(self, k):
        return "{" + k + "}"


def tr(lang, key, **kw):
    """Translated text; missing keys fall back to English, missing parameters stay visible."""
    text = LANGS.get(lang, {}).get(key) or LANGS["en"].get(key) or key
    return text.format_map(_Keep(kw)) if kw else text


def pick_lang(handler, query):
    if query.get("lang") in LANGS:
        return query["lang"]
    c = SimpleCookie(handler.headers.get("Cookie", ""))
    if "lang" in c and c["lang"].value in LANGS:
        return c["lang"].value
    for part in handler.headers.get("Accept-Language", "").split(","):
        code = part.split(";")[0].strip().lower()[:2]
        if code in LANGS:
            return code
    return DEFAULT_LANG if DEFAULT_LANG in LANGS else "en"


# ---------------------------------------------------------------- storage

def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.flush()
        os.fsync(f.fileno())
    if path == CONFIG and os.path.exists(path):
        shutil.copyfile(path, path + ".bak")   # last good copy: the pins must survive a damaged file
    os.replace(tmp, path)


class ConfigError(RuntimeError):
    pass


def config():
    cfg = load_json(CONFIG, None)
    if cfg is None and os.path.exists(CONFIG):
        # Never start over silently: that would forget the signing key pins.
        cfg = load_json(CONFIG + ".bak", None)
        if cfg is None:
            raise ConfigError("%s is damaged and no backup could be read; fix or remove it" % CONFIG)
        print("apkdock: config.json was damaged, restored from config.json.bak", flush=True)
        save_json(CONFIG, cfg)
    if cfg is None:
        env = [r.strip() for r in os.environ.get("GITHUB_REPOS", "").split(",") if r.strip()]
        cfg = {"repos": env}
        save_json(CONFIG, cfg)
    cfg.setdefault("repos", [])
    cfg.setdefault("seen", {})      # "owner/repo#assetId" -> versionCode or "rejected"
    cfg.setdefault("pins", {})      # package -> SHA-256 of signing certificate
    return cfg


def known_package(name):
    """The stored package folder with this exact name, taken from the directory listing (never from the request)."""
    if not isinstance(name, str) or not PKG_RE.match(name) or not os.path.isdir(APPS):
        return None
    for entry in os.listdir(APPS):
        if entry == name:
            return entry
    return None


def versions(pkg):
    """All stored versions of a package, newest first."""
    pkg = known_package(pkg)
    if pkg is None:
        return []
    d = os.path.join(APPS, pkg)
    out = []
    if os.path.isdir(d):
        for n in os.listdir(d):
            if n.endswith(".json"):
                meta = load_json(os.path.join(d, n), None)
                if meta and os.path.exists(os.path.join(d, meta["file"])):
                    out.append(meta)
    return sorted(out, key=lambda m: m["versionCode"], reverse=True)


def packages():
    if not os.path.isdir(APPS):
        return []
    return sorted(p for p in os.listdir(APPS) if os.path.isdir(os.path.join(APPS, p)))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


class SignerMismatch(ValueError):
    def __init__(self, pkg, got, pinned):
        super().__init__("%s is signed with a different key (%s...) than the pinned one (%s...)" % (pkg, got[:12], pinned[:12]))
        self.pkg, self.got, self.pinned = pkg, got, pinned


def store(tmp_path, source, notes=""):
    """Add an APK to the store. Returns (meta, is_new).

    The first stored APK of a package pins its signing certificate. APKs signed with another key are
    rejected, because Android would refuse to install them as an update anyway."""
    m = apk.read_manifest(tmp_path)
    pkg, code = m.get("package", ""), m.get("versionCode")
    if not PKG_RE.match(pkg) or not isinstance(code, int):
        raise ValueError("no valid package name or versionCode in the APK")
    signer = apk.signer_sha256(tmp_path)
    with lock:
        cfg = config()
        pinned = cfg["pins"].get(pkg)
        if pinned and pinned != signer:
            raise SignerMismatch(pkg, signer, pinned)
        d = os.path.join(APPS, pkg)
        meta_path = os.path.join(d, "%d.json" % code)
        if os.path.exists(meta_path):
            os.remove(tmp_path)
            return load_json(meta_path, {}), False
        if not pinned:
            cfg["pins"][pkg] = signer
            save_json(CONFIG, cfg)
        os.makedirs(d, exist_ok=True)
        vname = str(m.get("versionName", code))
        name = "%s-%s-%d.apk" % (pkg.split(".")[-1], re.sub(r"[^\w.-]", "_", vname), code)
        dest = os.path.join(d, name)
        shutil.move(tmp_path, dest)
        meta = {"package": pkg, "versionCode": code, "versionName": vname, "file": name,
                "size": os.path.getsize(dest), "sha256": sha256_file(dest), "signer": signer,
                "source": source, "notes": (notes or "").strip()[:4000],
                "added": datetime.now().isoformat(timespec="seconds")}
        save_json(meta_path, meta)
        for old in versions(pkg)[KEEP:]:
            delete(pkg, old["versionCode"])
        return meta, True


def delete(pkg, code):
    with lock:
        d = os.path.join(APPS, pkg)
        meta = load_json(os.path.join(d, "%d.json" % code), None)
        if meta:
            for n in (meta["file"], "%d.json" % code):
                try:
                    os.remove(os.path.join(d, n))
                except OSError:
                    pass
        if os.path.isdir(d) and not os.listdir(d):
            os.rmdir(d)


def _num(q, key, hi):
    """Optional non-negative integer from the device report, capped; None when missing or invalid."""
    try:
        v = int(q.get(key, ""))
    except ValueError:
        return None
    return max(0, min(v, hi))


def report_device(q, pkg, ip, latest):
    """Devices describe themselves while checking: ?device=<id>&name=<name>&version=<code>&versionName=<name>

    Optional health fields: free=<MB free storage>, uptime=<s since boot>, appUptime=<s since the app started>,
    crash=<time of the last crash, "yyyy-MM-dd HH:mm:ss">, info=<short app-specific text>."""
    dev = re.sub(r"[^\w.-]", "", q.get("device", ""))[:64]
    if not dev:
        return
    try:
        code = int(q.get("version", "0"))
    except ValueError:
        code = 0
    with lock:
        d = load_json(DEVICES, {})
        if dev not in d and len(d) >= MAX_DEVICES:   # anyone on the network can report: keep the list bounded
            del d[min(d, key=lambda k: d[k].get("lastSeen", ""))]
        name = re.sub(r"[\x00-\x1f\x7f]", "", q.get("name", dev))[:60]
        crash = q.get("crash", "")
        d[dev] = {"name": name, "package": pkg, "versionCode": code,
                  "versionName": q.get("versionName", "")[:30], "ip": ip,
                  "lastSeen": datetime.now().isoformat(timespec="seconds"),
                  "latest": latest["versionCode"] if latest else None,
                  "free": _num(q, "free", 10 ** 9), "uptime": _num(q, "uptime", 10 ** 9),
                  "appUptime": _num(q, "appUptime", 10 ** 9),
                  "crash": crash[:19] if re.match(r"^\d{4}-\d\d-\d\d[ T]\d\d:\d\d(:\d\d)?$", crash) else None,
                  "info": re.sub(r"[\x00-\x1f\x7f]", "", q.get("info", ""))[:80]}
        save_json(DEVICES, d)


# ---------------------------------------------------------------- GitHub

def gh(url, accept="application/vnd.github+json"):
    if not url.startswith("https://api.github.com/"):   # only ever talk to the GitHub API over HTTPS
        raise ValueError("unexpected URL " + url[:80])
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "apkdock/" + __version__})
    if TOKEN:
        # not forwarded when GitHub redirects the download to its storage host
        req.add_unredirected_header("Authorization", "Bearer " + TOKEN)
    # https://api.github.com only (checked above)
    return urllib.request.urlopen(req, timeout=60)  # nosec B310


def download(resp, out, limit):
    """Copy a response to a file, at most `limit` bytes."""
    total = 0
    while True:
        chunk = resp.read(1 << 20)
        if not chunk:
            return total
        total += len(chunk)
        if total > limit:
            raise ValueError("download larger than MAX_UPLOAD_MB")
        out.write(chunk)


def stamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M")


def poll_repo(repo):
    with gh("https://api.github.com/repos/%s/releases?per_page=10" % repo) as r:
        releases = json.load(r)
    rel = next((x for x in releases if not x.get("draft") and not x.get("prerelease")), None)
    if rel is None:
        status[repo] = ("st_no_releases", {"time": stamp()})
        return
    tag, got = rel.get("tag_name", "?"), 0
    for a in rel.get("assets", []):
        if not a["name"].lower().endswith(".apk"):
            continue
        key = "%s#%s" % (repo, a["id"])
        if config()["seen"].get(key):
            continue
        if a.get("size", 0) > MAX_UPLOAD:
            continue
        fd, tmp = tempfile.mkstemp(suffix=".apk", dir=DATA)
        try:
            with os.fdopen(fd, "wb") as out, gh(a["url"], "application/octet-stream") as r:
                download(r, out, MAX_UPLOAD)
            meta, new = store(tmp, "GitHub %s %s" % (repo, tag), rel.get("body") or "")
            seen = meta.get("versionCode", True)
        except SignerMismatch as e:
            seen = "rejected"
            status[repo] = ("st_rejected", {"time": stamp(), "tag": tag, "got": e.got[:12], "pinned": e.pinned[:12]})
        else:
            got += int(new)
        finally:
            if os.path.exists(tmp):   # failed or rejected downloads never stay on the disk
                os.remove(tmp)
        with lock:
            cfg = config()
            cfg["seen"][key] = seen
            save_json(CONFIG, cfg)
        if seen == "rejected":
            return
    status[repo] = ("st_new", {"time": stamp(), "tag": tag, "n": got}) if got else ("st_uptodate", {"time": stamp(), "tag": tag})


ERROR_STATUSES = {"st_error", "st_dns", "st_timeout", "st_not_found", "st_rate_limit", "st_rejected"}


def error_status(e):
    """Turn a network/API exception into a status key the admin page can explain."""
    t = stamp()
    if isinstance(e, urllib.error.HTTPError):
        if e.code == 404:
            return ("st_not_found", {"time": t})
        if e.code in (401, 403, 429):
            return ("st_rate_limit", {"time": t, "code": e.code})
    reason = e.reason if isinstance(e, urllib.error.URLError) else e
    if isinstance(reason, socket.gaierror):
        return ("st_dns", {"time": t, "host": "api.github.com"})
    if isinstance(reason, (socket.timeout, TimeoutError)):
        return ("st_timeout", {"time": t})
    return ("st_error", {"time": t, "error": str(e)[:200]})


def poller():
    while True:
        for repo in list(config()["repos"]):
            try:
                poll_repo(repo)
            except Exception as e:  # network or API error: try again next round
                status[repo] = error_status(e)
        wake.wait(POLL_MINUTES * 60)
        wake.clear()


# ---------------------------------------------------------------- HTTP

def secret():
    if not os.path.exists(SECRET_PATH):
        with open(SECRET_PATH, "w") as f:
            f.write(secrets.token_hex(32))
    with open(SECRET_PATH) as f:
        return f.read().strip()


_pw_key = None


def password_key():
    """Key derived from ADMIN_PASSWORD with a slow KDF (computed once). The password itself never goes into a hash."""
    global _pw_key
    if _pw_key is None:
        _pw_key = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), secret().encode(), 200_000)
    return _pw_key


def session_token(issued=None):
    """Signed session cookie "<issued>.<mac>". Changing ADMIN_PASSWORD or the secret ends all sessions."""
    issued = int(time.time()) if issued is None else int(issued)
    mac = hmac.new(password_key(), ("admin:%d" % issued).encode(), hashlib.sha256).hexdigest()
    return "%d.%s" % (issued, mac)


def session_valid(value):
    try:
        issued = int(value.split(".", 1)[0])
    except ValueError:
        return False
    if not 0 <= time.time() - issued <= SESSION_DAYS * 86400:
        return False
    return hmac.compare_digest(value, session_token(issued))


_fails = {}   # address -> [timestamps of failed logins]


def login_blocked(ip):
    now = time.time()
    with lock:
        recent = [t for t in _fails.get(ip, []) if now - t < LOGIN_WINDOW]
        _fails[ip] = recent
        if len(_fails) > 10000:   # bounded memory
            _fails.clear()
        return len(recent) >= LOGIN_MAX_FAILS


def login_failed(ip):
    with lock:
        _fails.setdefault(ip, []).append(time.time())


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # "same-origin", not "no-referrer": with no-referrer browsers send "Origin: null" on form posts (CSRF check)
    "Referrer-Policy": "same-origin",
}


def header_value(v):
    """No line breaks in header values (response splitting), whatever the caller passed."""
    return re.sub(r"[\r\n\x00]", "", str(v))


def stored_apk(pkg, name):
    """Path of a stored APK, only if it is a file apkdock itself recorded for that package (no path tricks)."""
    pkg = known_package(pkg)
    if pkg is None:
        return None
    for v in versions(pkg):
        if v["file"] == name:
            path = os.path.realpath(os.path.join(APPS, pkg, v["file"]))
            if path.startswith(os.path.realpath(APPS) + os.sep) and os.path.isfile(path):
                return path, v["file"]
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "apkdock/" + __version__
    timeout = 60   # seconds per socket operation: slow or stuck clients cannot hold threads forever

    def log_message(self, fmt, *args):
        if self.path.startswith(("/api/", "/apk/")) or self.command == "POST":
            super().log_message(fmt, *args)

    # -------- helpers
    def send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        b = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        for k, v in (headers or {}).items():
            self.send_header(k, header_value(v))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)

    def json(self, obj, code=200):
        self.send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    def redirect(self, to, headers=None):
        h = {"Location": to}
        h.update(headers or {})
        self.send(303, "", headers=h)

    def back(self, msg_key, **kw):
        return self.redirect("/?m=" + urllib.parse.quote(msg_key) + "".join(
            "&%s=%s" % (k, urllib.parse.quote(str(v))) for k, v in kw.items()))

    def authed(self):
        if not PASSWORD:
            return False
        try:
            c = SimpleCookie(self.headers.get("Cookie", ""))
        except Exception:
            return False
        return "sess" in c and session_valid(c["sess"].value)

    def length(self):
        try:
            n = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            return -1
        return n

    def form(self):
        n = self.length()
        if n < 0 or n > 65536:
            return {}
        raw = self.rfile.read(n).decode("utf-8", "replace")
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

    def client_ip(self):
        """The device's address. Behind a reverse proxy on the same host (or Docker's gateway) the proxy's
        X-Real-IP / X-Forwarded-For tells the real one. Shown in the device list only, never used for access."""
        peer = self.client_address[0]
        if peer.startswith(("127.", "172.", "::1")):
            fwd = self.headers.get("X-Real-IP") or (self.headers.get("X-Forwarded-For") or "").split(",")[0]
            fwd = fwd.strip()
            if re.match(r"^[0-9a-fA-F:.]{3,45}$", fwd):
                return fwd
        return peer

    def same_origin(self):
        """Browsers send Origin with POSTs: refuse forms posted from other sites (CSRF), on top of SameSite cookies."""
        origin = self.headers.get("Origin")
        if not origin or origin == "null":
            return origin is None
        return urllib.parse.urlparse(origin).netloc == self.headers.get("Host", "")

    # -------- GET
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path == "/healthz":
            return self.send(200, "ok", "text/plain")
        if u.path == "/api/latest":
            pkg = q.get("package", "")
            vs = versions(pkg) if PKG_RE.match(pkg) else []
            report_device(q, pkg, self.client_ip(), vs[0] if vs else None)
            if not vs:
                return self.json({"error": "unknown package"}, 404)
            v = vs[0]
            return self.json({"package": pkg, "versionCode": v["versionCode"], "versionName": v["versionName"],
                              "sha256": v["sha256"], "size": v["size"], "signer": v.get("signer", ""),
                              "notes": v.get("notes", ""), "url": "/apk/%s/%s" % (pkg, v["file"])})
        if u.path == "/api/apps":
            return self.json({p: [{k: v.get(k) for k in ("versionCode", "versionName", "sha256", "size", "signer", "source", "notes", "added")}
                                  for v in versions(p)] for p in packages()})
        if u.path == "/api/devices":   # names and addresses: admins only
            if not self.authed():
                return self.json({"error": "login required"}, 401)
            return self.json(load_json(DEVICES, {}))
        m = re.match(r"^/apk/([\w.]+)/([\w.-]+\.apk)$", u.path)
        if m:
            found = stored_apk(m.group(1), m.group(2))
            if found:
                path, fname = found
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.android.package-archive")
                self.send_header("Content-Length", str(os.path.getsize(path)))
                self.send_header("Content-Disposition", 'attachment; filename="%s"' % header_value(fname))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                if self.command != "HEAD":
                    with open(path, "rb") as f:
                        shutil.copyfileobj(f, self.wfile)
                return
            return self.send(404, "not found", "text/plain")
        if u.path == "/logout":
            return self.redirect("/", {"Set-Cookie": "sess=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict"})
        if u.path == "/":
            lang = pick_lang(self, q)
            nonce = secrets.token_urlsafe(16)
            headers = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-%s'; "
                                                  "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'" % nonce}
            if "lang" in q:
                headers["Set-Cookie"] = "lang=%s; Path=/; Max-Age=31536000; SameSite=Lax" % lang
            return self.send(200, page(lang, self.authed(), q, nonce), headers=headers)
        self.send(404, "not found", "text/plain")

    # -------- POST
    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        if not self.same_origin():
            return self.send(403, "cross-site request refused", "text/plain")
        if u.path == "/login":
            ip = self.client_address[0]
            if login_blocked(ip):
                return self.back("msg_login_blocked", n=LOGIN_WINDOW // 60)
            f = self.form()
            if PASSWORD and hmac.compare_digest(f.get("password", "").encode(), PASSWORD.encode()):
                _fails.pop(ip, None)
                return self.redirect("/", {"Set-Cookie": "sess=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d"
                                                         % (session_token(), SESSION_DAYS * 86400)})
            login_failed(ip)
            time.sleep(1)
            return self.back("msg_bad_password")
        if not self.authed():
            return self.send(401, "login required", "text/plain")

        if u.path == "/admin/upload":
            n = self.length()
            if n <= 0 or n > MAX_UPLOAD:
                return self.json({"error": "missing or too large"}, 400)
            fd, tmp = tempfile.mkstemp(suffix=".apk", dir=DATA)
            with os.fdopen(fd, "wb") as out:
                left = n
                while left > 0:
                    chunk = self.rfile.read(min(left, 1 << 20))
                    if not chunk:
                        break
                    out.write(chunk)
                    left -= len(chunk)
            if left > 0:   # the browser went away in the middle of the upload
                os.remove(tmp)
                return self.json({"error": "upload incomplete"}, 400)
            try:
                name = urllib.parse.unquote(self.headers.get("X-Filename", "upload"))
                notes = urllib.parse.unquote(self.headers.get("X-Notes", ""))
                meta, new = store(tmp, "Upload (%s)" % name[:80], notes)
            except Exception as e:
                if os.path.exists(tmp):
                    os.remove(tmp)
                return self.json({"error": str(e)}, 400)
            return self.json({"ok": True, "new": new, "package": meta["package"], "versionName": meta["versionName"]})

        f = self.form()
        if u.path == "/admin/delete":
            if PKG_RE.match(f.get("package", "")) and f.get("code", "").isdigit():
                delete(f["package"], int(f["code"]))
            return self.back("msg_deleted")
        if u.path == "/admin/unpin":
            with lock:
                cfg = config()
                cfg["pins"].pop(f.get("package", ""), None)
                save_json(CONFIG, cfg)
            return self.back("msg_unpinned")
        if u.path == "/admin/forget":
            with lock:
                d = load_json(DEVICES, {})
                d.pop(f.get("device", ""), None)
                save_json(DEVICES, d)
            return self.back("msg_forgotten")
        if u.path == "/admin/poll":
            wake.set()
            return self.back("msg_polling")
        if u.path == "/admin/repos":
            repo = f.get("repo", "").strip().removeprefix("https://github.com/").strip("/")
            with lock:
                cfg = config()
                if f.get("action") == "add" and REPO_RE.match(repo) and repo not in cfg["repos"]:
                    cfg["repos"].append(repo)
                    save_json(CONFIG, cfg)
                    wake.set()
                    return self.back("msg_repo_added", repo=repo)
                if f.get("action") == "remove" and repo in cfg["repos"]:
                    cfg["repos"].remove(repo)
                    status.pop(repo, None)
                    save_json(CONFIG, cfg)
                    return self.back("msg_repo_removed", repo=repo)
            return self.back("msg_repo_invalid")
        self.send(404, "not found", "text/plain")


# ---------------------------------------------------------------- page

CSS = """
:root{--blue:#007aff;--green:#34c759;--orange:#ff9500;--red:#ff3b30;--sec:#6d6d72}
*{box-sizing:border-box}body{margin:0;font:17px -apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",Roboto,sans-serif;color:#000;
background:linear-gradient(160deg,#e6edfb,#f5ecf4 55%,#e9f4ee);min-height:100vh}
.w{max-width:760px;margin:0 auto;padding:34px 18px 70px}h1{font-size:34px;font-weight:700;margin:4px 6px}
.lead{color:var(--sec);margin:4px 6px 22px;font-size:15px}
.hd{font-size:13px;color:var(--sec);text-transform:uppercase;margin:24px 18px 7px;letter-spacing:.2px}
.ft{font-size:13px;color:var(--sec);margin:7px 18px 0;line-height:1.35}
.card{background:rgba(255,255,255,.74);backdrop-filter:blur(30px);-webkit-backdrop-filter:blur(30px);border:1px solid rgba(255,255,255,.85);
border-radius:26px;overflow:hidden;box-shadow:0 8px 30px rgba(0,0,0,.06)}
.row{display:flex;align-items:center;gap:14px;padding:13px 18px;min-height:52px;border-top:.5px solid rgba(60,60,67,.18)}.row:first-child{border-top:0}
.grow{flex:1;min-width:0}.t{font-weight:500}.s{font-size:13px;color:var(--sec);margin-top:2px;overflow-wrap:anywhere}
.ic{width:30px;height:30px;border-radius:8px;display:flex;align-items:center;justify-content:center;color:#fff;font-weight:700;font-size:15px;flex:none}
.badge{font-size:13px;font-weight:600;color:#fff;background:var(--green);border-radius:99px;padding:3px 10px;white-space:nowrap}
.v{color:#3c3c43;font-variant-numeric:tabular-nums}
button,.btn{font:600 15px inherit;border:0;border-radius:99px;padding:9px 16px;background:rgba(118,118,128,.12);color:var(--blue);cursor:pointer;white-space:nowrap}
button.p{background:var(--blue);color:#fff}button.d{color:var(--red)}
input[type=text],input[type=password],textarea{font:inherit;border:0;background:transparent;outline:0;flex:1;min-width:0}
.drop{display:block;border:2px dashed rgba(0,122,255,.35);border-radius:20px;margin:0 14px 14px;padding:26px;text-align:center;color:var(--sec);cursor:pointer;transition:.2s}
.drop.on{background:rgba(0,122,255,.08);border-color:var(--blue)}
.msg{background:var(--green);color:#fff;border-radius:16px;padding:12px 18px;margin:0 0 6px}.err{background:var(--red)}
a{color:var(--blue);text-decoration:none}.top{display:flex;justify-content:space-between;align-items:center;gap:10px}
.lang a{font-size:15px;padding:6px 8px;color:var(--sec)}.lang a.on{color:#000;font-weight:600}
code{font-size:13px;background:rgba(118,118,128,.12);padding:2px 6px;border-radius:6px}
details summary{cursor:pointer;color:var(--blue)}
"""

COLORS = ["#007aff", "#ff9500", "#34c759", "#af52de", "#ff2d55", "#30b0c7", "#5856d6"]
MESSAGES = {"msg_bad_password", "msg_login_blocked", "msg_deleted", "msg_unpinned", "msg_forgotten", "msg_polling",
            "msg_repo_added", "msg_repo_removed", "msg_repo_invalid", "msg_uploaded", "msg_upload_exists", "msg_upload_error"}


def esc(s):
    return html.escape(str(s))


def human(n):
    return "%.1f MB" % (n / 1048576) if n >= 1048576 else "%d kB" % (n // 1024)


def duration(lang, sec):
    d, h, m = sec // 86400, sec % 86400 // 3600, sec % 3600 // 60
    if d:
        return tr(lang, "dur_dh", d=d, h=h)
    return tr(lang, "dur_hm", h=h, m=m) if h else tr(lang, "dur_m", m=m)


def health(lang, dv):
    """Second line of a device: free storage, uptimes, last error (when the device reports them)."""
    parts = []
    if dv.get("free") is not None:
        gb = dv["free"] / 1024
        txt = tr(lang, "health_free", v=("%.1f GB" % gb) if gb >= 1 else "%d MB" % dv["free"])
        parts.append('<span%s>%s</span>' % (' style="color:var(--orange)"' if dv["free"] < 500 else "", esc(txt)))
    if dv.get("uptime") is not None:
        parts.append(esc(tr(lang, "health_uptime", v=duration(lang, dv["uptime"]))))
    if dv.get("appUptime") is not None:
        parts.append(esc(tr(lang, "health_app", v=duration(lang, dv["appUptime"]))))
    if dv.get("info"):
        parts.append(esc(dv["info"]))
    if dv.get("crash"):
        parts.append('<span style="color:var(--red)">%s</span>' % esc(tr(lang, "health_crash", v=dv["crash"][:16])))
    return '<div class="s">%s</div>' % " · ".join(parts) if parts else ""


def page(lang, authed, q, nonce=""):
    T = lambda k, **kw: esc(tr(lang, k, **kw))
    h = ['<!DOCTYPE html><html lang="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
         '<title>apkdock</title><style>%s</style></head><body><div class="w">' % (lang, CSS)]
    langs = "".join('<a class="%s" href="/?lang=%s">%s</a>' % ("on" if c == lang else "", c, c.upper()) for c in sorted(LANGS))
    h.append('<div class="top"><h1>apkdock</h1><div class="lang">%s%s</div></div>'
             % (langs, ' <a href="/logout" class="btn">%s</a>' % T("logout") if authed else ""))
    h.append('<p class="lead">%s <code>/api/latest?package=…</code></p>' % T("lead"))

    m = q.get("m", "")
    if m in MESSAGES:
        params = {k: v for k, v in q.items() if k not in ("m", "lang")}
        h.append('<div class="msg%s">%s</div>' % (" err" if m in ("msg_bad_password", "msg_login_blocked", "msg_repo_invalid", "msg_upload_error") else "",
                                                 esc(tr(lang, m, **{k: v[:200] for k, v in params.items()}))))

    if not authed:
        if not PASSWORD:
            h.append('<div class="hd">%s</div><div class="card"><div class="row"><div class="grow"><div class="t">%s</div>'
                     '<div class="s">%s</div></div></div></div>' % (T("admin"), T("admin_disabled"), T("admin_disabled_hint")))
        else:
            h.append('<div class="hd">%s</div><form method="post" action="/login" class="card"><div class="row">'
                     '<input type="password" name="password" placeholder="%s" autofocus><button class="p">%s</button></div></form>'
                     % (T("login"), T("password"), T("login")))

    cfg = config()
    h.append('<div class="hd">%s</div><div class="card">' % T("apps"))
    pk = packages()
    if not pk:
        h.append('<div class="row"><div class="grow s">%s</div></div>' % T("no_apps"))
    for i, p in enumerate(pk):
        vs = versions(p)
        if not vs:
            continue
        pin = cfg["pins"].get(p, "")
        h.append('<div class="row"><div class="ic" style="background:%s">%s</div><div class="grow"><div class="t">%s</div>'
                 '<div class="s">%s <code title="%s">%s…</code></div></div><span class="badge">%s</span>%s</div>'
                 % (COLORS[i % len(COLORS)], esc(p.split(".")[-1][:1].upper()), esc(p), T("pinned_key"), esc(pin), esc(pin[:16]),
                    esc(vs[0]["versionName"]),
                    ('<form method="post" action="/admin/unpin" data-confirm="%s"><input type="hidden" name="package" value="%s">'
                     '<button class="d">%s</button></form>' % (esc(json.dumps(tr(lang, "unpin_confirm"))), esc(p), T("unpin"))) if authed and pin else ""))
        for v in vs:
            notes = v.get("notes", "")
            h.append('<div class="row" style="padding-left:62px"><div class="grow"><div class="v">%s <span class="s">(%d)</span></div>'
                     '<div class="s">%s · %s · %s</div>%s</div><a class="btn" href="/apk/%s/%s">%s</a>%s</div>'
                     % (esc(v["versionName"]), v["versionCode"], esc(v["added"].replace("T", " ")[:16]), human(v["size"]), esc(v["source"]),
                        ('<details class="s"><summary>%s</summary><div style="white-space:pre-wrap;margin-top:4px">%s</div></details>'
                         % (T("changes"), esc(notes))) if notes else "",
                        esc(p), esc(v["file"]), T("download"),
                        ('<form method="post" action="/admin/delete" data-confirm="%s"><input type="hidden" name="package" value="%s">'
                         '<input type="hidden" name="code" value="%d"><button class="d">%s</button></form>'
                         % (esc(json.dumps(tr(lang, "delete_confirm", version=v["versionName"]))), esc(p), v["versionCode"], T("delete"))) if authed else ""))
    h.append('</div><div class="ft">%s</div>' % T("keep_hint", n=KEEP))

    devs = load_json(DEVICES, {})
    h.append('<div class="hd">%s</div><div class="card">' % T("devices"))
    if not devs:
        h.append('<div class="row"><div class="grow s">%s</div></div>' % T("no_devices"))
    for did, dv in sorted(devs.items(), key=lambda x: x[1].get("lastSeen", ""), reverse=True):
        ok = dv.get("latest") is None or dv.get("versionCode", 0) >= dv.get("latest", 0)
        color = "#34c759" if ok else "#ff9500"
        h.append('<div class="row"><div class="ic" style="background:%s">%s</div><div class="grow"><div class="t">%s</div>'
                 '<div class="s">%s · %s · %s %s</div>%s</div><span class="badge" style="background:%s">%s</span>%s</div>'
                 % (color, "✓" if ok else "↑", esc(dv.get("name", did)), esc(dv.get("package", "")), esc(dv.get("ip", "")),
                    T("seen"), esc(dv.get("lastSeen", "").replace("T", " ")[:16]), health(lang, dv),
                    color, esc(dv.get("versionName") or dv.get("versionCode")),
                    ('<form method="post" action="/admin/forget"><input type="hidden" name="device" value="%s"><button class="d">%s</button></form>'
                     % (esc(did), T("remove"))) if authed else ""))
    h.append('</div><div class="ft">%s</div>' % T("devices_hint"))

    if authed:
        h.append('<div class="hd">%s</div><div class="card"><div class="row"><textarea id="notes" rows="2" placeholder="%s" style="resize:vertical">'
                 '</textarea></div><label class="drop" id="drop"><input type="file" id="file" accept=".apk" hidden><span id="dt">%s</span></label></div>'
                 '<div class="ft">%s</div>' % (T("upload"), T("notes_placeholder"), T("drop_hint"), T("upload_hint")))
        h.append('<div class="hd">%s</div><div class="card">' % T("github"))
        for r in cfg["repos"]:
            st = status.get(r)
            st_text = tr(lang, st[0], **st[1]) if st else tr(lang, "st_waiting")
            bad = st is not None and st[0] in ERROR_STATUSES
            h.append('<div class="row"><div class="ic" style="background:#1f2328">G</div><div class="grow"><div class="t">%s</div><div class="s"%s>%s</div></div>'
                     '<form method="post" action="/admin/repos"><input type="hidden" name="action" value="remove"><input type="hidden" name="repo" value="%s">'
                     '<button class="d">%s</button></form></div>' % (esc(r), ' style="color:var(--red)"' if bad else '', esc(st_text), esc(r), T("remove")))
        h.append('<form class="row" method="post" action="/admin/repos"><input type="hidden" name="action" value="add">'
                 '<input type="text" name="repo" placeholder="%s"><button>%s</button></form>'
                 '<form class="row" method="post" action="/admin/poll"><div class="grow s">%s</div><button class="p">%s</button></form></div>'
                 % (T("repo_placeholder"), T("add"), T("poll_hint", n=POLL_MINUTES), T("poll_now")))
        js_msgs = json.dumps({k: tr(lang, k) for k in ("uploading", "msg_uploaded", "msg_upload_exists", "msg_upload_error")}, ensure_ascii=False)
        h.append("""<script nonce="%s">
const M=%s,d=document.getElementById('drop'),f=document.getElementById('file'),t=document.getElementById('dt');
async function up(file){if(!file)return;t.textContent=M.uploading.replace('{name}',file.name);
 const r=await fetch('/admin/upload',{method:'POST',headers:{'Content-Type':'application/vnd.android.package-archive',
  'X-Filename':encodeURIComponent(file.name),'X-Notes':encodeURIComponent(document.getElementById('notes').value)},body:file});
 const j=await r.json().catch(()=>({error:'?'}));
 const p=j.ok?{m:j.new?'msg_uploaded':'msg_upload_exists',package:j.package,version:j.versionName}:{m:'msg_upload_error',error:j.error};
 location.href='/?'+new URLSearchParams(p)}
f.onchange=()=>up(f.files[0]);
['dragenter','dragover'].forEach(e=>d.addEventListener(e,ev=>{ev.preventDefault();d.classList.add('on')}));
['dragleave','drop'].forEach(e=>d.addEventListener(e,ev=>{ev.preventDefault();d.classList.remove('on')}));
d.addEventListener('drop',ev=>up(ev.dataTransfer.files[0]));
</script>""" % (nonce, js_msgs))
    # confirmations without inline event handlers (the Content-Security-Policy allows only this script)
    h.append('<script nonce="%s">document.querySelectorAll("form[data-confirm]").forEach(f=>f.addEventListener("submit",'
             'e=>{if(!confirm(JSON.parse(f.dataset.confirm)))e.preventDefault()}))</script>' % nonce)
    h.append('<div class="ft" style="text-align:center;margin-top:30px">apkdock %s · <a href="https://github.com/jaku00/apkdock">GitHub</a></div>'
             % __version__)
    h.append("</div></body></html>")
    return "".join(h)


def main():
    os.makedirs(APPS, exist_ok=True)
    for n in os.listdir(DATA):   # leftovers of downloads interrupted by a restart
        if n.startswith("tmp") and n.endswith(".apk"):
            try:
                os.remove(os.path.join(DATA, n))
            except OSError:
                pass
    config()
    threading.Thread(target=poller, daemon=True).start()
    print("apkdock %s listening on :%d, data in %s, polling GitHub every %d min"
          % (__version__, PORT, DATA, POLL_MINUTES), flush=True)
    # a LAN server inside a container: listens on all interfaces of the container
    httpd = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)  # nosec B104
    httpd.daemon_threads = True
    httpd.serve_forever()


if __name__ == "__main__":
    main()
