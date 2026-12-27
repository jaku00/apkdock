"""End-to-end tests. Run: python -m unittest discover -s tests"""
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.cookiejar import CookieJar

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FX = os.path.join(ROOT, "tests", "fixtures")
DATA = tempfile.mkdtemp(prefix="apkdock-test-")
os.environ.update({"DATA_DIR": DATA, "ADMIN_PASSWORD": "secret", "GITHUB_REPOS": "owner/app"})
sys.path.insert(0, ROOT)

from apkdock import apk, server  # noqa: E402

KEY_A = "eddc6ee78ee21abbb054253e8a22787e88a86e77a7e25632478c5bf7d9b4617e"
KEY_B = "0cae2e82d62a9411c4cb3d2773198b8412e3ac5e8e6c09bba5645332a8caf21f"
PKG = "dev.apkdock.sample"


def read(path):
    with open(path, "rb") as f:
        return f.read()


def fx(name):
    return os.path.join(FX, name)


class ApkTests(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(apk.read_manifest(fx("sample-2.0-keyA.apk")),
                         {"package": PKG, "versionCode": 2, "versionName": "2.0"})

    def test_signer_v1_rsa(self):
        self.assertEqual(apk.signer_sha256(fx("sample-1.0-keyA.apk")), KEY_A)

    def test_signer_ec(self):
        self.assertEqual(apk.signer_sha256(fx("sample-2.0-keyB.apk")), KEY_B)

    def test_signer_v2_only(self):
        self.assertEqual(apk.signer_sha256(fx("sample-3.0-keyA-v2only.apk")), KEY_A)

    def test_not_an_apk(self):
        bad = os.path.join(DATA, "bad.apk")
        with open(bad, "wb") as f:
            f.write(b"not a zip")
        with self.assertRaises(Exception):
            apk.read_manifest(bad)


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs(server.APPS, exist_ok=True)
        cls.httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.base = "http://127.0.0.1:%d" % cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.jar = CookieJar()
        cls.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cls.jar))

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        shutil.rmtree(DATA, ignore_errors=True)

    def req(self, path, data=None, headers=None, method=None):
        r = urllib.request.Request(self.base + path, data=data, headers=headers or {}, method=method)
        try:
            with self.opener.open(r) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def login(self):
        self.req("/login", b"password=secret")

    def upload(self, name, notes=""):
        with open(fx(name), "rb") as f:
            code, body = self.req("/admin/upload", f.read(), {"X-Filename": name, "X-Notes": notes})
        return code, json.loads(body)

    def test_01_upload_requires_login(self):
        code, _ = self.req("/admin/upload", b"x")
        self.assertEqual(code, 401)

    def test_02_wrong_password(self):
        code, body = self.req("/login", b"password=nope")
        self.assertIn(b"Wrong password", body)

    def test_03_unknown_package(self):
        code, _ = self.req("/api/latest?package=" + PKG)
        self.assertEqual(code, 404)

    def test_04_upload_pin_and_latest(self):
        self.login()
        code, j = self.upload("sample-1.0-keyA.apk")
        self.assertTrue(j["ok"] and j["new"])
        code, j = self.upload("sample-2.0-keyA.apk", "Fixed%20things")
        self.assertTrue(j["new"])
        code, j = self.upload("sample-2.0-keyA.apk")
        self.assertFalse(j["new"])
        code, body = self.req("/api/latest?package=%s&device=dev1&name=Hall&version=1&versionName=1.0" % PKG)
        latest = json.loads(body)
        self.assertEqual((latest["versionCode"], latest["notes"], latest["signer"]), (2, "Fixed things", KEY_A))
        code, apkbytes = self.req(latest["url"])
        import hashlib
        self.assertEqual(hashlib.sha256(apkbytes).hexdigest(), latest["sha256"])

    def test_05_wrong_key_rejected(self):
        self.login()
        code, j = self.upload("sample-2.0-keyB.apk")
        self.assertEqual(code, 400)
        self.assertIn("different key", j["error"])

    def test_06_devices(self):
        self.login()
        code, body = self.req("/api/devices")
        d = json.loads(body)["dev1"]
        self.assertEqual((d["name"], d["versionCode"], d["latest"]), ("Hall", 1, 2))

    def test_07_unpin_does_not_pin_existing_version(self):
        self.login()
        self.req("/admin/unpin", ("package=" + PKG).encode())
        code, j = self.upload("sample-2.0-keyB.apk")          # same versionCode as stored: not stored, not pinned
        self.assertFalse(j["new"])
        self.assertNotIn(PKG, server.config()["pins"])
        code, j = self.upload("sample-3.0-keyA-v2only.apk")   # pins key A again
        self.assertTrue(j["new"])
        self.assertEqual(server.config()["pins"][PKG], KEY_A)

    def test_08_page_languages(self):
        code, en = self.req("/", headers={"Accept-Language": "en-US,en"})
        code, fi = self.req("/", headers={"Accept-Language": "fi-FI,fi;q=0.9"})
        self.assertIn(b"Devices", en)
        self.assertIn("Laitteet".encode(), fi)
        code, forced = self.req("/?lang=en", headers={"Accept-Language": "fi"})
        self.assertIn(b"Devices", forced)

    def test_09_github_release(self):
        class R(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

        release = [{"draft": False, "prerelease": False, "tag_name": "v9", "body": "From GitHub",
                    "assets": [{"id": 99, "name": "sample.apk", "url": "asset"}]}]
        files = {"asset": fx("sample-2.0-keyB.apk")}
        orig = server.gh
        server.gh = lambda url, accept=None: R(json.dumps(release).encode()) if "releases" in url else R(read(files[url]))
        try:
            server.poll_repo("owner/app")
            self.assertEqual(server.status["owner/app"][0], "st_rejected")
            self.assertEqual(server.config()["seen"]["owner/app#99"], "rejected")
        finally:
            server.gh = orig

    def test_11_devices_need_login(self):
        r = urllib.request.Request(self.base + "/api/devices")
        try:
            urllib.request.urlopen(r)
            self.fail("expected 401")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 401)

    def test_12_cross_site_post_refused(self):
        self.login()
        code, _ = self.req("/admin/poll", b"", {"Origin": "http://evil.example"})
        self.assertEqual(code, 403)
        code, _ = self.req("/admin/poll", b"", {"Origin": "http://127.0.0.1:%d" % self.httpd.server_address[1]})
        self.assertEqual(code, 200)   # 303 to the page, followed

    def test_13_session_expires(self):
        self.assertTrue(server.session_valid(server.session_token()))
        old = server.session_token(server.time.time() - (server.SESSION_DAYS + 1) * 86400)
        self.assertFalse(server.session_valid(old))
        self.assertFalse(server.session_valid("123.abc"))
        self.assertFalse(server.session_valid("garbage"))

    def test_14_security_headers(self):
        r = urllib.request.urlopen(self.base + "/")
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        self.assertEqual(r.headers["Referrer-Policy"], "same-origin")   # no-referrer would make forms send Origin: null
        self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"])
        nonce = r.headers["Content-Security-Policy"].split("'nonce-")[1].split("'")[0]
        self.assertNotIn(b"onsubmit=", r.read())

    def test_15_malformed_and_oversized_apks(self):
        import zipfile
        bad = os.path.join(DATA, "loop.apk")
        with zipfile.ZipFile(bad, "w") as z:     # chunk of size 0 used to loop forever
            z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00\x10\x00\x00\x00" + b"\x01\x00\x1c\x00\x00\x00\x00\x00")
        with self.assertRaises(ValueError):
            apk.read_manifest(bad)
        big = os.path.join(DATA, "bomb.apk")
        with zipfile.ZipFile(big, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("AndroidManifest.xml", b"\0" * (apk.MAX_MEMBER + 10))
        with self.assertRaises(ValueError):
            apk.read_manifest(big)

    def test_16_download_limit(self):
        src = io.BytesIO(b"x" * 3000)
        with self.assertRaises(ValueError):
            server.download(src, io.BytesIO(), 2000)
        self.assertEqual(server.download(io.BytesIO(b"abc"), io.BytesIO(), 2000), 3)

    def test_17_damaged_config_restored_from_backup(self):
        with server.lock:
            cfg = server.config()
            server.save_json(server.CONFIG, cfg)          # makes config.json.bak
            pins = dict(server.config()["pins"])
            with open(server.CONFIG, "w") as f:
                f.write("{broken")
            self.assertEqual(server.config()["pins"], pins)
            os.remove(server.CONFIG + ".bak")
            with open(server.CONFIG, "w") as f:
                f.write("{broken")
            with self.assertRaises(server.ConfigError):
                server.config()
            server.save_json(server.CONFIG, cfg)

    def test_18_device_list_bounded(self):
        old = server.MAX_DEVICES
        server.MAX_DEVICES = 3
        try:
            for i in range(6):
                self.req("/api/latest?package=%s&device=d%d&name=N%%0a%d" % (PKG, i, i))
            d = server.load_json(server.DEVICES, {})
            self.assertLessEqual(len(d), 3)
            self.assertNotIn("\n", "".join(v["name"] for v in d.values()))
        finally:
            server.MAX_DEVICES = old

    def test_19_apk_paths_and_headers(self):
        code, _ = self.req("/apk/%s/..apk" % PKG)
        self.assertEqual(code, 404)
        code, _ = self.req("/apk/%s/not-recorded.apk" % PKG)
        self.assertEqual(code, 404)
        self.assertEqual(server.header_value("a\r\nSet-Cookie: x=1"), "aSet-Cookie: x=1")

    def test_20_device_health(self):
        self.req("/api/latest?package=%s&device=hl&name=Hall&version=1&free=2048&uptime=90061&appUptime=3700"
                 "&crash=2026-12-24%%2015:13:22&info=286%%20photos" % PKG)
        d = server.load_json(server.DEVICES, {})["hl"]
        self.assertEqual((d["free"], d["uptime"], d["appUptime"], d["crash"], d["info"]),
                         (2048, 90061, 3700, "2026-12-24 15:13:22", "286 photos"))
        self.req("/api/latest?package=%s&device=hl2&free=abc&crash=<script>" % PKG)
        d2 = server.load_json(server.DEVICES, {})["hl2"]
        self.assertEqual((d2["free"], d2["crash"]), (None, None))
        self.login()
        code, body = self.req("/?lang=fi")
        self.assertIn("vapaa 2.0 GB".encode(), body)
        self.assertIn("päällä 1 pv 1 h".encode(), body)
        self.assertIn("viimeisin virhe 2026-12-24 15:13".encode(), body)
        self.req("/?lang=en")

    def test_99_login_rate_limit(self):
        for _ in range(server.LOGIN_MAX_FAILS):
            server.login_failed("127.0.0.1")
        code, body = self.req("/login", b"password=secret")
        self.assertIn(b"Too many", body)
        server._fails.clear()

    def test_10_error_messages(self):
        import socket
        dns = urllib.error.URLError(socket.gaierror(-3, "Try again"))
        self.assertEqual(server.error_status(dns)[0], "st_dns")
        self.assertEqual(server.error_status(urllib.error.URLError(socket.timeout("timed out")))[0], "st_timeout")
        nf = urllib.error.HTTPError("u", 404, "Not Found", {}, None)
        self.assertEqual(server.error_status(nf)[0], "st_not_found")
        rl = urllib.error.HTTPError("u", 403, "Forbidden", {}, None)
        self.assertEqual(server.error_status(rl), ("st_rate_limit", {"time": server.stamp(), "code": 403}))
        self.assertEqual(server.error_status(ValueError("x"))[0], "st_error")
        for lang in ("en", "fi"):
            for key, args in (("st_dns", {"host": "api.github.com"}), ("st_timeout", {}), ("st_not_found", {}), ("st_rate_limit", {"code": 403})):
                self.assertNotIn("{", server.tr(lang, key, time="t", **args))


if __name__ == "__main__":
    unittest.main()
