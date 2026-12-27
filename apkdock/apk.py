"""Minimal APK inspection without dependencies: package name, version and signing certificate."""
import re
import struct
import zipfile

ATTR_IDS = {0x0101021B: "versionCode", 0x0101021C: "versionName"}
MAX_MEMBER = 8 * 1024 * 1024   # manifest / signature files larger than this are not real (zip bomb guard)


def _read_member(z, name):
    """Read a small zip member; refuses oversized entries instead of inflating them."""
    info = z.getinfo(name)
    if info.file_size > MAX_MEMBER:
        raise ValueError("%s is too large (%d bytes)" % (name, info.file_size))
    with z.open(info) as f:
        data = f.read(MAX_MEMBER + 1)
    if len(data) > MAX_MEMBER:
        raise ValueError("%s is too large" % name)
    return data


def _strings(buf, off):
    _, _, size, count, _, flags, s_start, _ = struct.unpack_from("<HHIIIIII", buf, off)
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from("<%dI" % count, buf, off + 28)
    base = off + s_start
    out = []
    for o in offsets:
        p = base + o
        if utf8:
            n = buf[p]; p += 2 if n & 0x80 else 1
            n = buf[p]
            if n & 0x80:
                n = ((n & 0x7F) << 8) | buf[p + 1]; p += 2
            else:
                p += 1
            out.append(buf[p:p + n].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", buf, p)[0]; p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", buf, p)[0]; p += 2
            out.append(buf[p:p + n * 2].decode("utf-16-le", "replace"))
    return out, off + size


def read_manifest(path):
    """Return {'package', 'versionCode', 'versionName'} from the binary AndroidManifest.xml."""
    with zipfile.ZipFile(path) as z:
        buf = _read_member(z, "AndroidManifest.xml")
    off = 8
    strings, res_ids = [], []
    while off < len(buf):
        typ, hsize, size = struct.unpack_from("<HHI", buf, off)
        if size < 8 or off + size > len(buf):      # malformed chunk: would loop forever or read past the end
            raise ValueError("malformed AndroidManifest.xml")
        if typ == 0x0001:
            strings, _ = _strings(buf, off)
        elif typ == 0x0180:
            res_ids = list(struct.unpack_from("<%dI" % ((size - 8) // 4), buf, off + 8))
        elif typ == 0x0102:
            name_idx = struct.unpack_from("<i", buf, off + 20)[0]
            if strings[name_idx] == "manifest":
                a_start, a_size, a_count = struct.unpack_from("<HHH", buf, off + 24)
                res = {}
                for i in range(a_count):
                    a = off + 16 + a_start + i * a_size
                    _ns, nm, raw = struct.unpack_from("<iii", buf, a)
                    data = struct.unpack_from("<I", buf, a + 16)[0]
                    key = ATTR_IDS.get(res_ids[nm]) if nm < len(res_ids) else None
                    if key is None and 0 <= nm < len(strings):
                        key = strings[nm] if strings[nm] in ("package", "versionCode", "versionName") else None
                    if not key:
                        continue
                    res[key] = strings[raw] if raw >= 0 else data
                if "versionCode" in res:
                    res["versionCode"] = int(res["versionCode"])
                return res
        off += size
    raise ValueError("no <manifest> element found")


if __name__ == "__main__":
    import sys
    print(read_manifest(sys.argv[1]))


# ---------------------------------------------------------------- signing certificate

def _der(buf, p):
    """Return (tag, content start, content end, element end) of a DER element at p."""
    tag = buf[p]
    n = buf[p + 1]
    p += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[p:p + k], "big")
        p += k
    return tag, p, p + n, p + n


def _pkcs7_first_cert(der):
    """PKCS#7 SignedData -> DER bytes of the first certificate (APK v1 / JAR signature)."""
    _, s, e, _ = _der(der, 0)                 # ContentInfo SEQUENCE
    _, s2, e2, nxt = _der(der, s)             # contentType OID
    _, s3, e3, _ = _der(der, nxt)             # [0] EXPLICIT
    _, sd, sde, _ = _der(der, s3)             # SignedData SEQUENCE
    p = sd
    for _ in range(3):                        # version, digestAlgorithms, contentInfo
        _, _, _, p = _der(der, p)
    tag, cs, ce, _ = _der(der, p)             # [0] IMPLICIT certificates
    if tag != 0xA0:
        raise ValueError("PKCS#7: no certificates")
    _, _, _, cend = _der(der, cs)
    return der[cs:cend]


def _v2_certs(data):
    """First signer certificate from the APK Signature Scheme v2/v3 block, or None."""
    eocd = data.rfind(b"PK\x05\x06")
    if eocd < 0:
        return None
    cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
    if cd_off < 24 or data[cd_off - 16:cd_off] != b"APK Sig Block 42":
        return None
    size = struct.unpack_from("<Q", data, cd_off - 24)[0]
    start = cd_off - size - 8
    if size < 32 or start < 0:
        return None
    p, end = start + 8, cd_off - 24
    while p + 12 <= end:
        ln, bid = struct.unpack_from("<QI", data, p)
        if bid in (0x7109871A, 0xF05368C0):   # v2, v3
            v = p + 12
            v += 4                                # length of signers sequence
            v += 4                                # length of first signer
            v += 4                                # length of signed data
            dl = struct.unpack_from("<I", data, v)[0]; v += 4 + dl     # digests
            v += 4                                # length of certificates sequence
            cl = struct.unpack_from("<I", data, v)[0]; v += 4
            return data[v:v + cl]
        p += 8 + ln
    return None


def signer_sha256(path):
    """SHA-256 of the signing certificate, identical to `apksigner verify --print-certs`."""
    import hashlib
    import mmap
    with open(path, "rb") as f:
        # memory-mapped: a 200 MB APK is not read into memory
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            try:
                cert = _v2_certs(data)
            except (struct.error, IndexError, OverflowError, ValueError):
                cert = None
    if cert is None:
        with zipfile.ZipFile(path) as z:
            names = [n for n in z.namelist() if re.match(r"^META-INF/[^/]+\.(RSA|DSA|EC)$", n, re.I)]
            if not names:
                raise ValueError("APK is not signed")
            cert = _pkcs7_first_cert(_read_member(z, names[0]))
    if not cert:
        raise ValueError("no signing certificate found")
    return hashlib.sha256(cert).hexdigest()
