#!/usr/bin/env python3
"""Make the shared login test data.

  make-login-vectors.py           make new keys with openssl, write login-vectors.json and login_vectors.h
  make-login-vectors.py --header  write login_vectors.h again from the two JSON files
  make-login-vectors.py --check   fail if login_vectors.h does not match the JSON files

login-routes.json is written by hand. device-replies.json is optional: recorded replies of real
devices (see tests/manual/login_probe.py). When it exists, device_replies.h is made from it too.
"""

import argparse
import base64
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROUTES = HERE / "login-routes.json"
VECTORS = HERE / "login-vectors.json"
HEADER = HERE / "login_vectors.h"
DEVICE_REPLIES = HERE / "device-replies.json"
DEVICE_HEADER = HERE / "device_replies.h"

NOW = 1_800_000_000
SITE = "https://studio.tail1234.ts.net:7443"
OLD_SITE = "https://old-name.tail1234.ts.net:7443"
ROUNDS = 600_000
DAY = 86_400


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sha256(data):
    return hashlib.sha256(data).digest()


def fill(text, length):
    """Fixed made-up bytes that differ for each text."""
    return hashlib.shake_256(text.encode()).digest(length)


# ---- Keys and signatures ----


class Key:
    def __init__(self, folder, curve="P-256"):
        self.make(folder, "EC", f"ec_paramgen_curve:{curve}")

    def make(self, folder, kind, *options):
        self.path = Path(folder) / f"{len(list(Path(folder).iterdir()))}.pem"
        chosen = [word for option in options for word in ("-pkeyopt", option)]
        self.run("genpkey", "-algorithm", kind, *chosen, "-out", str(self.path))
        self.public = self.run("pkey", "-in", str(self.path), "-pubout", "-outform", "DER")

    @staticmethod
    def run(*arguments, data=None):
        return subprocess.run(["openssl", *arguments], input=data, check=True, capture_output=True).stdout

    def compressed(self):
        return self.run("ec", "-in", str(self.path), "-pubout", "-conv_form", "compressed", "-outform", "DER")

    def sign(self, message, digest="sha256", *options):
        return self.run("dgst", f"-{digest}", *options, "-sign", str(self.path), data=message)


class RsaKey(Key):
    def __init__(self, folder, bits=2048, exponent=65537, kind="RSA"):
        self.make(folder, kind, f"rsa_keygen_bits:{bits}", f"rsa_keygen_pubexp:{exponent}")

    def modulus(self):
        """Only for a key of 2048 bits."""
        return self.public[33:33 + 256]

    def sign_pss(self, message):
        return self.sign(message, "sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32")

    def sign_block(self, block):
        """The private key on 256 bytes that already hold the padding. Signing would add its own checks."""
        return self.run("pkeyutl", "-decrypt", "-inkey", str(self.path), "-pkeyopt", "rsa_padding_mode:none", data=block)


def der_signature(r, s):
    return bytes([0x30, len(r) + len(s) + 4, 2, len(r)]) + r + bytes([2, len(s)]) + s


def split_signature(sig):
    r_n = sig[3]
    return sig[4:4 + r_n], sig[6 + r_n:]


def es256_vectors(key, other, p384, k256, rsa):
    message = b"TailRemote login test message"
    r = b"\1"
    while r[0]:  # one with a sign byte, so that the odd encodings below keep the right value
        good = key.sign(message)
        r, s = split_signature(good)
    off_curve = key.public[:-1] + bytes([key.public[-1] ^ 1])
    rows = []

    def add(name, public=key.public, key_ok=True, msg=message, sig=good, ok=False):
        rows.append({"name": name, "key": public.hex(), "keyOk": key_ok, "message": msg.hex(),
                     "signature": sig.hex(), "ok": ok})

    add("good", ok=True)
    empty = key.sign(b"")
    add("good, empty message", msg=b"", sig=empty, ok=True)
    add("changed message", msg=message + b".")
    add("another key", public=other.public)
    add("cut-off signature", sig=good[:-1])
    add("no signature", sig=b"")
    add("extra byte after the signature", sig=good + b"\0")
    add("extra byte inside the signature", sig=bytes([0x30, good[1] + 1]) + good[2:] + b"\0")
    add("signature with an oversized length", sig=good[:1] + b"\x7f" + good[2:])
    add("signature number with an oversized length", sig=good[:3] + b"\x7f" + good[4:])
    add("signature with a long-form length", sig=b"\x30\x81" + good[1:])
    add("signature number with needless zeros", sig=der_signature(r, b"\0" + s))
    add("signature with a negative number", sig=der_signature(r[1:], s))
    add("signature of zeros", sig=der_signature(b"\0", b"\0"))
    add("signature as raw numbers", sig=r[-32:] + s[-32:].rjust(32, b"\0"))
    add("point not on the curve", public=off_curve, key_ok=False)
    add("point with an uneven form byte", public=key.public[:26] + b"\x06" + key.public[27:], key_ok=False)
    add("compressed point", public=key.compressed(), key_ok=False)
    add("extra byte after the key", public=key.public + b"\0", key_ok=False)
    add("cut-off key", public=key.public[:-1], key_ok=False)
    add("no key", public=b"", key_ok=False)
    add("key with an oversized length", public=b"\x30\x7f" + key.public[2:], key_ok=False)
    add("P-384 key", public=p384.public, key_ok=False, sig=p384.sign(message))
    add("secp256k1 key", public=k256.public, key_ok=False, sig=k256.sign(message))
    add("raw point without the DER frame", public=key.public[26:], key_ok=False)
    add("RS256 key", public=rsa.public, key_ok=False, sig=rsa.sign(message))
    add("RS256 signature", sig=rsa.sign(message))
    return rows


def der(tag, content):
    n = len(content)
    size = bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else b"\x82" + struct.pack(">H", n)
    return bytes([tag]) + size + content


RSA_NAME = bytes.fromhex("06092a864886f70d010101")
SHA256_NAME = bytes.fromhex("0609608648016503040201")


def rsa_public(modulus, exponent=b"\1\0\1", settings=b"\5\0", unused=b"\0"):
    """DER SubjectPublicKeyInfo of any numbers. `modulus` and `exponent` go in as they are."""
    numbers = der(0x30, der(2, modulus) + der(2, exponent))
    return der(0x30, der(0x30, RSA_NAME + settings) + der(3, unused + numbers))


def rsa_block(message, first=b"\0", filler=b"\xff", kind=b"\1", settings=b"\5\0", hash_name=SHA256_NAME,
              digest=None, after=b""):
    """What a signature holds before the private key is used: 0, 1, FF..., 0, the hash and its name."""
    info = der(0x30, der(0x30, hash_name + settings) + der(4, digest or sha256(message))) + after
    return first + kind + filler * (256 - 3 - len(info)) + b"\0" + info


def rs256_vectors(folder, key, other, p256):
    message = b"TailRemote login test message"
    good, n = key.sign(message), key.modulus()
    assert good == key.sign_block(rsa_block(message)) and rsa_public(b"\0" + n) == key.public and len(key.public) == 294
    # The same number again, but with the modulus added. It fits in 256 bytes only for some messages.
    count = 0
    while int.from_bytes(key.sign(b"%d" % count), "big") + int.from_bytes(n, "big") >= 1 << 2048:
        count += 1
    small = b"%d" % count
    too_large = (int.from_bytes(key.sign(small), "big") + int.from_bytes(n, "big")).to_bytes(256, "big")
    rows = []

    def add(name, public=key.public, key_ok=True, msg=message, sig=good, ok=False):
        rows.append({"name": name, "key": public.hex(), "keyOk": key_ok, "message": msg.hex(),
                     "signature": sig.hex(), "ok": ok})

    def block(name, **options):
        add(name, sig=key.sign_block(rsa_block(message, **options)))

    def bad_key(name, public, sig=good):
        add(name, public=public, key_ok=False, sig=sig)

    add("good", ok=True)
    add("good, empty message", msg=b"", sig=key.sign(b""), ok=True)
    add("good, signature that is small", msg=small, sig=key.sign(small), ok=True)
    add("the same signature with the modulus added", msg=small, sig=too_large)
    add("changed message", msg=message + b".")
    add("another key", public=other.public)
    add("cut-off signature", sig=good[:-1])
    add("no signature", sig=b"")
    add("extra byte after the signature", sig=good + b"\0")
    add("extra byte before the signature", sig=b"\0" + good)
    add("signature of zeros", sig=bytes(256))
    add("signature of one", sig=bytes(255) + b"\1")
    add("signature that is the modulus", sig=n)
    add("ES256 signature", sig=p256.sign(message))
    add("SHA-1 signature", sig=key.sign(message, "sha1"))
    add("SHA-512 signature", sig=key.sign(message, "sha512"))
    add("PSS signature", sig=key.sign_pss(message))
    block("padding with another first byte", first=b"\1")
    block("padding of encryption", kind=b"\2")
    block("padding of zeros", kind=b"\0", filler=b"\0")
    block("padding with other bytes", filler=b"\xfe")
    block("short padding and extra bytes after the hash", after=bytes(64))
    block("changed hash", digest=sha256(message)[:-1] + bytes([sha256(message)[-1] ^ 1]))
    block("hash name without its empty settings", settings=b"")
    block("name of another hash", hash_name=SHA256_NAME[:-1] + b"\3")
    add("hash without a name", sig=key.sign_block(b"\0\1" + b"\xff" * 221 + b"\0" + sha256(message)))
    for bits in (1024, 3072, 4096):
        wrong = RsaKey(folder, bits)
        bad_key(f"key of {bits} bits", wrong.public, wrong.sign(message))
    for exponent in (3, 65539):
        wrong = RsaKey(folder, exponent=exponent)
        bad_key(f"exponent {exponent}", wrong.public, wrong.sign(message))
    pss = RsaKey(folder, kind="RSA-PSS")
    bad_key("key for PSS only", pss.public, pss.sign_pss(message))
    bad_key("number of 2047 bits", rsa_public(b"\0" + bytes([n[0] & 0x7f]) + n[1:]))
    bad_key("even number", rsa_public(b"\0" + n[:-1] + bytes([n[-1] ^ 1])))
    bad_key("negative number", rsa_public(n))
    bad_key("number with needless zeros", rsa_public(b"\0\0" + n))
    bad_key("exponent with needless zeros", rsa_public(b"\0" + n, exponent=b"\0\1\0\1"))
    bad_key("key name without its empty settings", rsa_public(b"\0" + n, settings=b""))
    bad_key("key with unused bits", rsa_public(b"\0" + n, unused=b"\1"))
    bad_key("extra byte after the key", key.public + b"\0")
    bad_key("cut-off key", key.public[:-1])
    bad_key("no key", b"")
    bad_key("key with an oversized length", key.public[:3] + b"\x23" + key.public[4:])
    bad_key("key without the DER frame", key.public[24:])
    bad_key("P-256 key", p256.public, p256.sign(message))
    return rows


# ---- Passkeys ----


def site_name(origin):
    return origin.split("//")[1].split(":")[0]


def passkey_vectors(folder, key, other, p384, rsa, other_rsa):
    rows = []
    credential = fill("credential", 32)
    user = fill("user", 16)

    def add(name, expect, kind="use", type_=None, issued_for=None, answered=None, origin=SITE,
            cross="missing", top=False, rp=None, flags=None, counter=7, credential=credential,
            saved_for=SITE, user=user, signer=key, public=None, algorithm=-7, change=None):
        challenge = fill("challenge " + name, 32)
        client = {"type": type_ or ("webauthn.get" if kind == "use" else "webauthn.create"),
                  "challenge": b64(answered or challenge), "origin": origin}
        if cross != "missing":
            client["crossOrigin"] = cross
        if top:
            client["topOrigin"] = "https://example.com"
        client_data = json.dumps(client, separators=(",", ":")).encode()
        if flags is None:
            flags = 0x05 if kind == "use" else 0x45
        auth = sha256((rp or site_name(SITE)).encode()) + bytes([flags]) + struct.pack(">I", counter)
        if kind == "save":
            auth += bytes(16) + struct.pack(">H", len(credential)) + credential + b"\xa0"
        row = {"name": name, "kind": kind, "site": SITE, "savedFor": saved_for,
               "issuedFor": issued_for or kind, "challenge": challenge.hex(),
               "type": client["type"], "answered": client["challenge"], "origin": origin,
               "crossOrigin": cross is True, "topOrigin": top, "clientData": client_data,
               "credential": credential, "savedCredential": fill("credential", 32),
               "storedUser": fill("user", 16), "user": user, "authData": auth,
               "key": key.public if public is None else public, "algorithm": algorithm,
               "signature": signer.sign(auth + sha256(client_data)) if kind == "use" else b"",
               "expect": expect}
        if change:
            row.update(change(row))
        rows.append({k: v.hex() if isinstance(v, bytes) else v for k, v in row.items()})

    add("good", "ok")
    add("good, crossOrigin false", "ok", cross=False)
    add("good, no user ID", "ok", user=b"")
    add("good, counter always zero", "ok", counter=0)
    add("good, synced passkey flags", "ok", flags=0x1D)
    add("type of a new passkey", "failed", type_="webauthn.create")
    add("unknown type", "failed", type_="payment.get")
    add("challenge that was never issued", "failed", answered=fill("elsewhere", 32))
    add("challenge issued for saving", "failed", issued_for="save")
    add("another computer's origin", "failed", origin="https://laptop.tail1234.ts.net:7443")
    add("another port", "failed", origin="https://studio.tail1234.ts.net")
    add("plain HTTP origin", "failed", origin="http://studio.tail1234.ts.net:7443")
    add("longer origin", "failed", origin=SITE + "0")
    add("inside a frame of another site", "failed", cross=True)
    add("top origin present", "failed", top=True)
    add("credential that is not saved", "unknown", credential=fill("other credential", 32))
    add("start of a saved credential", "unknown", credential=credential[:31])
    add("saved before the computer was renamed", "old-name", saved_for=OLD_SITE)
    add("passkey of another domain", "failed", rp="tail1234.ts.net")
    add("person not present", "failed", flags=0x04)
    add("person not verified", "failed", flags=0x01)
    add("another user ID", "failed", user=fill("somebody", 16))
    add("cut-off user ID", "failed", user=user[:15])
    add("signed by another key", "failed", signer=other)
    add("cut-off authenticator data", "failed",
        change=lambda row: {"authData": row["authData"][:36],
                            "signature": key.sign(row["authData"][:36] + sha256(row["clientData"]))})
    add("client data that was built again", "failed",
        change=lambda row: {"clientData": row["clientData"].replace(b'","', b'", "')})
    add("no signature", "failed", change=lambda row: {"signature": b""})
    add("oversized authenticator data", "failed",
        change=lambda row: {"authData": row["authData"] + bytes(1100),
                            "signature": key.sign(row["authData"] + bytes(1100) + sha256(row["clientData"]))})

    # The algorithm of a sign-in is the one that the passkey was saved with.
    def rs256(name, expect, **options):
        add("RS256: " + name, expect, **{"signer": rsa, "public": rsa.public, "algorithm": -257, **options})

    rs256("good", "ok")
    rs256("good, no user ID", "ok", user=b"")
    rs256("signed by another key", "failed", signer=other_rsa)
    rs256("ES256 signature", "failed", signer=key)
    add("ES256: RS256 signature", "failed", signer=rsa, public=key.public)
    rs256("another computer's origin", "failed", origin="https://laptop.tail1234.ts.net:7443")
    rs256("person not verified", "failed", flags=0x01)
    rs256("no signature", "failed", change=lambda row: {"signature": b""})
    rs256("cut-off signature", "failed", change=lambda row: {"signature": row["signature"][:-1]})
    rs256("extra byte after the signature", "failed", change=lambda row: {"signature": row["signature"] + b"\0"})
    rs256("PSS signature", "failed",
          change=lambda row: {"signature": rsa.sign_pss(row["authData"] + sha256(row["clientData"]))})
    rs256("short padding and extra bytes after the hash", "failed", change=lambda row: {
        "signature": rsa.sign_block(rsa_block(row["authData"] + sha256(row["clientData"]), after=bytes(64)))})

    new = fill("new credential", 32)

    def save(name, expect, **options):
        add(name, expect, kind="save", **{"credential": new, **options})

    save("save: good", "ok")
    save("save: good, longest credential ID", "ok", credential=fill("long", 255))
    save("save: type of a sign-in", "failed", type_="webauthn.get")
    save("save: challenge that was never issued", "failed", answered=fill("elsewhere", 32))
    save("save: challenge issued for a sign-in", "failed", issued_for="use")
    save("save: another origin", "failed", origin="https://laptop.tail1234.ts.net:7443")
    save("save: inside a frame of another site", "failed", cross=True)
    save("save: another domain", "failed", rp="tail1234.ts.net")
    save("save: person not present", "failed", flags=0x44)
    save("save: person not verified", "failed", flags=0x41)
    save("save: RS256 with an ES256 key", "failed", algorithm=-257)
    save("save: ES256 with an RS256 key", "failed", public=rsa.public)
    save("save: RS256", "ok", algorithm=-257, public=rsa.public)
    save("save: RS256, longest credential ID", "ok", algorithm=-257, public=rsa.public, credential=fill("long", 255))
    save("save: RS256, already saved", "exists", algorithm=-257, public=rsa.public, credential=credential)
    save("save: RS256, another origin", "failed", algorithm=-257, public=rsa.public,
         origin="https://laptop.tail1234.ts.net:7443")
    for number in (0, 7, 257, -8, -37, -258, -65535):
        save(f"save: RS256 key as algorithm {number}", "failed", algorithm=number, public=rsa.public)
    save("save: ES256 key as algorithm 0", "failed", algorithm=0)
    save("save: no key as algorithm 0", "failed", algorithm=0, public=b"")
    save("save: RS256 key of 1024 bits", "failed", algorithm=-257, public=RsaKey(folder, 1024).public)
    save("save: RS256 key of 4096 bits", "failed", algorithm=-257, public=RsaKey(folder, 4096).public)
    save("save: RS256 key with exponent 3", "failed", algorithm=-257, public=RsaKey(folder, exponent=3).public)
    save("save: RS256 key with an extra byte", "failed", algorithm=-257, public=rsa.public + b"\0")
    save("save: P-384 key", "failed", public=p384.public)
    save("save: point not on the curve", "failed",
         public=key.public[:-1] + bytes([key.public[-1] ^ 1]))
    save("save: no credential ID", "failed", credential=b"")
    save("save: credential ID of 256 bytes", "failed", credential=fill("long", 256))
    save("save: already saved", "exists", credential=credential)
    return rows


# ---- Files, written here a second time so that the C code is checked against another writer ----


def text(value):
    return data(value.encode())


def data(value):
    return bytes([len(value)]) + value


def seal(body):
    return body + sha256(body)


def passkey_record(i, site=site_name(SITE), credential=None, name="iPhone", identity=None, key_n=91, version=1):
    """Version 2 has two bytes for the length of a key. Nothing else differs."""
    key = fill(f"key {i}", key_n)
    return (struct.pack("<QQiI", 0xA0 + i if identity is None else identity, NOW - DAY, -257 if key_n > 200 else -7, 0)
            + text(site) + data(fill(f"credential {i}", 32) if credential is None else credential)
            + (data(key) if version == 1 else struct.pack("<H", key_n) + key) + text(name))


def login_file(on=1, version=1, number=NOW - 10, rounds=ROUNDS, passkeys=(), count=None, extra=b"", magic=b"TRLG"):
    return seal(magic + bytes([version, on]) + struct.pack("<QI", number, rounds) + fill("salt", 16)
                + fill("hash", 32) + fill("user", 16) + bytes([len(passkeys) if count is None else count])
                + b"".join(passkeys) + extra)


def sign_in_record(i, listener=1, method=1, passkey=0, name="Safari", address="100.64.0.9"):
    return (struct.pack("<Q", 0xB0 + i) + fill(f"sign-in {i}", 32) + struct.pack("<QQQ", NOW - 100, NOW - 50, passkey)
            + bytes([listener, method]) + text(address) + text(name))


def sign_in_file(rows, number=NOW - 10, version=1, count=None, extra=b""):
    return seal(b"TRSI" + bytes([version]) + struct.pack("<QB", number, len(rows) if count is None else count)
                + b"".join(rows) + extra)


def login_files():
    rows = []

    def add(name, expect, content=None, found="bytes", marker=(False, True)):
        for exists in marker:
            rows.append({"name": f"{name}, marker {'exists' if exists else 'not found'}", "found": found,
                         "bytes": (content or b"").hex(), "marker": exists, "expect": expect})

    full = [passkey_record(i) for i in range(16)]
    add("not found", "off", found="not-found", marker=(False,))
    add("not found", "damaged", found="not-found", marker=(True,))
    add("cannot be read", "damaged", found="unreadable")
    add("on", "on", login_file())
    add("on, 16 passkeys", "on", login_file(passkeys=full))
    add("off", "off", login_file(on=0, passkeys=full[:1]))
    add("empty", "damaged", b"")
    good = login_file(passkeys=full[:2])
    add("cut off", "damaged", good[:-1])
    add("only the start", "damaged", good[:20])
    add("only a checksum", "damaged", seal(b""))
    add("one changed bit", "damaged", good[:40] + bytes([good[40] ^ 1]) + good[41:])
    add("extra byte at the end", "damaged", good + b"\0")
    add("extra byte before the checksum", "damaged", login_file(extra=b"\0"))
    add("unknown version", "damaged", login_file(version=3))
    # A key of more than 200 bytes, which is an RS256 key, needs version 2. Older hosts refuse that version.
    long = [passkey_record(0, version=2), passkey_record(1, key_n=294, version=2)]
    add("ES256 and RS256 passkey", "on", login_file(version=2, passkeys=long))
    add("RS256 passkey, login off", "off", login_file(on=0, version=2, passkeys=long[1:]))
    add("16 RS256 passkeys, every field as long as it can be", "on", marker=(True,), content=login_file(version=2, passkeys=[
        passkey_record(i, site="x" * 253, credential=fill(f"long {i}", 255), name="x" * 64, key_n=294, version=2)
        for i in range(16)]))
    add("longest key of version 1", "on", login_file(passkeys=[passkey_record(0, key_n=200)]))
    add("key too long for version 1", "damaged", login_file(passkeys=[passkey_record(0, key_n=201)]))
    add("key too long for version 2", "damaged", login_file(version=2, passkeys=[passkey_record(0, key_n=295, version=2)]))
    add("version 2 without passkeys", "damaged", login_file(version=2))
    add("version 2 without a long key", "damaged", login_file(version=2, passkeys=long[:1]))
    add("RS256 passkey with the number of version 1", "damaged", login_file(passkeys=long))
    mixed = login_file(version=2, passkeys=long)
    add("RS256 passkey, one changed bit", "damaged", mixed[:-60] + bytes([mixed[-60] ^ 1]) + mixed[-59:])
    add("RS256 passkey, cut off", "damaged", mixed[:-1])
    add("another kind of file", "damaged", login_file(magic=b"TRSI"))
    add("neither on nor off", "damaged", login_file(on=2))
    add("too few rounds", "damaged", login_file(rounds=1000))
    add("too many rounds", "damaged", login_file(rounds=0xFFFFFFFF))
    add("too many passkeys", "damaged", login_file(passkeys=full + [passkey_record(16)]))
    add("fewer passkeys than it says", "damaged", login_file(passkeys=full[:1], count=2))
    add("name too long", "damaged", login_file(passkeys=[passkey_record(0, name="x" * 65)]))
    add("name with a zero byte", "damaged", login_file(passkeys=[passkey_record(0, name="a\0b")]))
    add("domain too long", "damaged", login_file(passkeys=[passkey_record(0, site="x" * 254)]))
    add("no credential ID", "damaged", login_file(passkeys=[passkey_record(0, credential=b"")]))
    add("no passkey ID", "damaged", login_file(passkeys=[passkey_record(0, identity=0)]))
    return rows


def sign_in_files():
    rows = []
    login = login_file(passkeys=[passkey_record(0)])

    def add(name, expect, content, login=login):
        rows.append({"name": name, "login": login.hex(), "bytes": content.hex(), "expect": expect})

    two = [sign_in_record(0), sign_in_record(1, listener=2, method=2, address="192.168.1.20")]
    by_passkey = sign_in_record(2, method=3, passkey=0xA0)
    good = sign_in_file(two + [by_passkey])
    add("good", 3, good)
    add("none", 0, sign_in_file([]))
    add("32 sign-ins", 32, sign_in_file([sign_in_record(i) for i in range(32)]))
    add("passkey is gone", 2, sign_in_file(two + [sign_in_record(2, method=3, passkey=0xA9)]))
    # -1: the whole file is refused.
    add("older number", -1, sign_in_file(two, number=NOW - 11))
    add("newer number", -1, sign_in_file(two, number=NOW - 9))
    add("login is off", -1, good, login=login_file(on=0, passkeys=[passkey_record(0)]))
    add("empty", -1, b"")
    add("cut off", -1, good[:-1])
    add("one changed bit", -1, good[:30] + bytes([good[30] ^ 1]) + good[31:])
    add("unknown version", -1, sign_in_file(two, version=2))
    add("extra byte before the checksum", -1, sign_in_file(two, extra=b"\0"))
    add("too many sign-ins", -1, sign_in_file([sign_in_record(i) for i in range(33)]))
    add("fewer sign-ins than it says", -1, sign_in_file(two, count=3))
    add("made by the computer itself", -1, sign_in_file([sign_in_record(0, listener=0)]))
    add("unknown listener", -1, sign_in_file([sign_in_record(0, listener=3)]))
    add("unknown method", -1, sign_in_file([sign_in_record(0, method=4)]))
    add("password sign-in with a passkey", -1, sign_in_file([sign_in_record(0, passkey=0xA0)]))
    add("passkey sign-in without a passkey", -1, sign_in_file([sign_in_record(0, method=3)]))
    add("address too long", -1, sign_in_file([sign_in_record(0, address="1" * 46)]))
    return rows


# ---- Steps in time ----
# "do" is explained in test_login.c, where the same steps are run.


def scenarios():
    rows = []

    def add(name, *steps):
        full = []
        for at, do, value, expect, *more in steps:
            step = {"at": at, "do": do, "from": "tailscale", "address": "100.64.0.9", "text": value,
                    "times": 1, "expect": str(expect)}
            step.update(more[0] if more else {})
            full.append(step)
        rows.append({"name": name, "steps": full})

    direct = {"from": "direct"}
    code = "K0M1N2"
    add("code works once", (0, "make-code", code, "ok"), (1, "use-code", code, "ok"), (2, "use-code", code, "expired"))
    add("code on the other listener", (0, "make-code", code, "ok"), (1, "use-code", code, "ok", direct))
    add("code typed loosely", (0, "make-code", code, "ok"), (1, "use-code", " k o-m l n 2 ", "ok"))
    add("wrong code", (0, "make-code", code, "ok"), (1, "use-code", "K0M1N3", "wrong"), (1, "use-code", "K0M1N", "wrong"),
        (1, "use-code", "K0M1N22", "wrong"), (1, "use-code", "", "wrong"), (1, "use-code", code, "ok"))
    add("no code was made", (0, "use-code", code, "wrong"), (0, "use-code", "", "wrong"))
    add("code just before its end", (0, "make-code", code, "ok"), (599, "use-code", code, "ok"))
    add("code at its end", (0, "make-code", code, "ok"), (600, "use-code", code, "expired"))
    add("code after 49 wrong tries", (0, "make-code", code, "ok"), (1, "use-code", "AAAAAA", "wrong", {"times": 49}),
        (2, "use-code", code, "ok"))
    add("code after 50 wrong tries", (0, "make-code", code, "ok"), (1, "use-code", "AAAAAA", "wrong", {"times": 50}),
        (2, "use-code", code, "expired"))
    add("wrong tries on both listeners count together", (0, "make-code", code, "ok"),
        (1, "use-code", "AAAAAA", "wrong", {"times": 25}), (1, "use-code", "AAAAAA", "wrong", {"times": 25, **direct}),
        (2, "use-code", code, "expired"))
    add("new code replaces the old one", (0, "make-code", code, "ok"), (1, "make-code", "ABCDEF", "ok"),
        (2, "use-code", code, "wrong"), (2, "use-code", "ABCDEF", "ok"))
    add("password change ends a code", (0, "make-code", code, "ok"), (1, "set-password", "", "ok"),
        (2, "use-code", code, "wrong"))
    add("clock jumps back during a code", (0, "make-code", code, "ok"), (-5000, "use-code", "AAAAAA", "wrong"),
        (-4401, "use-code", code, "ok"))
    add("no code while login is off", (0, "off", "", "ok"), (1, "make-code", code, "unavailable"),
        (1, "use-code", code, "unavailable"))

    other = {"address": "100.64.0.10"}
    add("five tries a minute", (0, "attempt", "", 0, {"times": 5}), (1, "attempt", "", 59), (59, "attempt", "", 1),
        (60, "attempt", "", 0))
    add("tries move out one by one", (0, "attempt", "", 0), (30, "attempt", "", 0, {"times": 4}),
        (59, "attempt", "", 1), (60, "attempt", "", 0), (61, "attempt", "", 29), (90, "attempt", "", 0, {"times": 4}),
        (90, "attempt", "", 30))
    add("another address is free", (0, "attempt", "", 0, {"times": 5}), (0, "attempt", "", 60),
        (0, "attempt", "", 0, other))
    add("the other listener is free", (0, "attempt", "", 0, {"times": 5}), (0, "attempt", "", 60),
        (0, "attempt", "", 0, direct))
    add("twenty tries at once", (0, "count-attempts", "", 5, {"times": 20}))
    add("success gives the try back", (0, "attempt", "", 0, {"times": 5}), (1, "sign-in", "a", "ok"),
        (1, "attempt", "", 0), (1, "attempt", "", 59))
    add("a good code gives the try back", (0, "make-code", code, "ok"), (0, "attempt", "", 0, {"times": 5}),
        (1, "use-code", code, "ok"), (1, "attempt", "", 0), (1, "attempt", "", 59))
    add("try given back by the host", (0, "attempt", "", 0, {"times": 5}), (1, "give-back", "", ""),
        (1, "attempt", "", 0), (1, "attempt", "", 59))
    add("nothing to give back", (0, "give-back", "", ""), (0, "attempt", "", 0, {"times": 5}), (0, "attempt", "", 60))
    add("clock jumps back after five tries", (0, "attempt", "", 0, {"times": 5}), (-90000, "attempt", "", 60),
        (-89940, "attempt", "", 0))

    add("recent sign-in", (0, "sign-in", "a", "ok"), (299, "change", "a", "allow"), (300, "change", "a", "need-recent"),
        (300, "status", "a", "allow"))
    add("clock is set back after the five minutes", (0, "sign-in", "a", "ok"), (300, "change", "a", "need-recent"),
        (-3600, "change", "a", "need-recent"), (-3600, "status", "a", "allow"), (200, "change", "a", "need-recent"))
    add("clock is set back during the five minutes", (0, "sign-in", "a", "ok"), (10, "change", "a", "allow"),
        (-3600, "change", "a", "need-recent"), (20, "change", "a", "need-recent"), (20, "sign-in", "b", "ok"),
        (20, "change", "b", "allow"))
    add("clock is corrected a little after a sign-in", (0, "sign-in", "a", "ok"), (-60, "change", "a", "allow"),
        (299, "change", "a", "allow"), (300, "change", "a", "need-recent"))
    add("sign-in on the other listener", (0, "sign-in", "a", "ok"), (0, "status", "a", "allow"),
        (0, "status", "a", "need-sign-in", direct), (0, "sign-in", "b", "ok", direct), (0, "status", "b", "need-sign-in"),
        (0, "status", "b", "allow", direct))
    add("always used before 30 days pass, ends after 90", (0, "sign-in", "a", "ok"), (30 * DAY - 1, "status", "a", "allow"),
        (60 * DAY - 2, "status", "a", "allow"),
        (90 * DAY - 3, "status", "a", "allow"), (90 * DAY - 1, "status", "a", "allow"), (90 * DAY, "status", "a", "need-sign-in"))
    add("unused for 30 days", (0, "sign-in", "a", "ok"), (30 * DAY, "status", "a", "need-sign-in"),
        (30 * DAY, "alive", "a", "no"))
    add("a wrong cookie is not use", (0, "sign-in", "a", "ok"), (20 * DAY, "status", "b", "need-sign-in"),
        (30 * DAY, "status", "a", "need-sign-in"))
    add("clock jumps back after a sign-in", (0, "sign-in", "a", "ok"), (-400 * DAY, "status", "a", "allow"),
        (10, "status", "a", "allow"))
    add("sign out", (0, "sign-in", "a", "ok"), (0, "sign-in", "b", "ok"), (1, "sign-out", "a", "yes"),
        (1, "sign-out", "a", "no"), (1, "status", "a", "need-sign-in"), (1, "alive", "a", "no"), (1, "status", "b", "allow"))
    add("password change ends every sign-in", (0, "sign-in", "a", "ok"), (0, "sign-in", "b", "ok", direct),
        (1, "set-password", "", "ok"), (1, "status", "a", "need-sign-in"), (1, "status", "b", "need-sign-in", direct))
    add("login off and on again ends every sign-in", (0, "sign-in", "a", "ok"), (1, "off", "", "ok"),
        (1, "status", "a", "allow"), (1, "alive", "a", "no"), (2, "on", "", "ok"), (2, "status", "a", "need-sign-in"))
    add("turning on twice changes nothing", (0, "sign-in", "a", "ok"), (1, "on", "", "ok"), (1, "status", "a", "allow"))
    add("open desktop counts as use", (0, "sign-in", "a", "ok"), (1, "open-desktop", "a", "yes"),
        (45 * DAY, "status", "a", "allow"), (60 * DAY, "close-desktop", "a", ""), (89 * DAY, "status", "a", "allow"))
    add("90 days do not cut an open desktop", (0, "sign-in", "a", "ok"), (1, "open-desktop", "a", "yes"),
        (91 * DAY, "status", "a", "need-sign-in"), (91 * DAY, "alive", "a", "yes"), (91 * DAY, "close-desktop", "a", ""),
        (91 * DAY, "status", "a", "need-sign-in"), (91 * DAY, "alive", "a", "no"))
    add("sign-out while an offer is handled", (0, "sign-in", "a", "ok"), (1, "sign-out", "a", "yes"),
        (1, "open-desktop", "a", "no"))
    labels = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
    add("the 33rd sign-in ends the one unused for longest",
        *[(i, "sign-in", label, "ok") for i, label in enumerate(labels)], (40, "status", "A", "allow"),
        (41, "sign-in", "z", "ok"), (42, "alive", "A", "yes"), (42, "alive", "B", "no"), (42, "alive", "C", "yes"))

    # A credential that nobody saved: "unknown" shows that the challenge passed.
    add("challenge works once", (0, "make-challenge", "a", "yes"), (1, "answer", "a", "unknown"), (1, "answer", "a", "failed"))
    add("challenge just before its end", (0, "make-challenge", "a", "yes"), (299, "answer", "a", "unknown"))
    add("challenge at its end", (0, "make-challenge", "a", "yes"), (300, "answer", "a", "failed"))
    add("fifth challenge of one address replaces its first",
        *[(i, "make-challenge", label, "yes") for i, label in enumerate("abcde")],
        (6, "make-challenge", "f", "yes", other), (7, "answer", "a", "failed"),
        *[(7, "answer", label, "unknown") for label in "bcdef"])
    add("65th challenge replaces the oldest",
        *[(i, "make-challenge", chr(48 + i), "yes", {"address": f"100.64.1.{i // 4}"}) for i in range(65)],
        (70, "answer", chr(48), "failed"), (70, "answer", chr(49), "unknown"), (70, "answer", chr(112), "unknown"))
    add("no challenge while login is off", (0, "off", "", "ok"), (0, "make-challenge", "a", "no"))
    return rows


def make_vectors():
    with tempfile.TemporaryDirectory() as folder:
        key, other = Key(folder), Key(folder)
        p384, k256 = Key(folder, "P-384"), Key(folder, "secp256k1")
        rsa, other_rsa = RsaKey(folder), RsaKey(folder)
        es256 = es256_vectors(key, other, p384, k256, rsa)
        rs256 = rs256_vectors(folder, rsa, other_rsa, key)
        passkeys = passkey_vectors(folder, key, other, p384, rsa, other_rsa)
    passwords = [("correct horse battery staple", 1), ("correct horse battery staple", ROUNDS),
                 ("mật khẩu rất dài của tôi 🔑", ROUNDS), ("", 2)]
    return {
        "note": "Made by make-login-vectors.py. Do not edit. Bytes are hex. Steps count seconds from now.",
        "now": NOW,
        "sha256": [{"data": d.hex(), "hash": sha256(d).hex()} for d in (b"", b"abc", bytes(range(256)) * 4)],
        "pbkdf2": [{"password": p, "salt": fill("salt", 16).hex(), "rounds": r,
                    "hash": hashlib.pbkdf2_hmac("sha256", p.encode(), fill("salt", 16), r).hex()} for p, r in passwords],
        "es256": es256,
        "rs256": rs256,
        "passkeys": passkeys,
        "loginFiles": login_files(),
        "signInFiles": sign_in_files(),
        "scenarios": scenarios(),
    }


# ---- Header ----


def literal(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    out = "".join(chr(b) if 32 <= b < 127 and b not in b'"\\?' else f"\\{b:03o}" for b in value.encode())
    return f'"{out}"' if len(out) < 2000 else "\n    ".join(f'"{out[i:i + 1000]}"' for i in range(0, len(out), 1000))


def table(name, fields, rows):
    lines = [f"static const struct {{ {fields} }} {name}[] = {{"]
    lines += ["    { " + ", ".join(literal(v) for v in row) + " }," for row in rows]
    return "\n".join(lines + ["};"])


PASSKEY_FIELDS = ("name", "kind", "site", "savedFor", "issuedFor", "challenge", "type", "answered", "origin",
                  "clientData", "credential", "savedCredential", "storedUser", "user", "authData", "key",
                  "signature", "expect", "crossOrigin", "topOrigin", "algorithm")


def passkey_table(name, rows):
    fields = "const char *" + ", *".join(PASSKEY_FIELDS[:18]) + "; bool crossOrigin, topOrigin; int32_t algorithm;"
    return table(name, fields, [[row[f] for f in PASSKEY_FIELDS] for row in rows])


def make_header(vectors, routes):
    parts = [
        "/* Made from login-vectors.json and login-routes.json by make-login-vectors.py. Do not edit. */",
        "#pragma once\n\n#include <stdbool.h>\n#include <stdint.h>",
        f"#define VECTOR_NOW {vectors['now']}ULL",
        table("SHA256", "const char *data, *hash;", [r.values() for r in vectors["sha256"]]),
        table("PBKDF2", "const char *password, *salt; uint32_t rounds; const char *hash;",
              [r.values() for r in vectors["pbkdf2"]]),
        table("ES256", "const char *name, *key; bool keyOk; const char *message, *signature; bool ok;",
              [r.values() for r in vectors["es256"]]),
        table("RS256", "const char *name, *key; bool keyOk; const char *message, *signature; bool ok;",
              [r.values() for r in vectors["rs256"]]),
        passkey_table("PASSKEYS", vectors["passkeys"]),
        table("LOGIN_FILES", "const char *name, *found, *bytes; bool marker; const char *expect;",
              [r.values() for r in vectors["loginFiles"]]),
        table("SIGN_IN_FILES", "const char *name, *login, *bytes; int expect;",
              [r.values() for r in vectors["signInFiles"]]),
        "/* A new scenario starts where the name changes. */\n" + table(
            "STEPS", "const char *scenario; int64_t at; const char *action, *from, *address, *text; int times; const char *expect;",
            [[s["name"], *step.values()] for s in vectors["scenarios"] for step in s["steps"]]),
        table("ROUTE_ROWS", "const char *method, *path, *from, *login, *signIn, *expect;", routes["rows"]),
    ]
    return "\n\n".join(parts) + "\n"


def device_rows(replies):
    """Pairs each recorded sign-in with the passkey that the same device saved."""
    rows = []
    saved = {r["id"]: r for r in replies if r["kind"] == "save"}
    for r in replies:
        client = json.loads(unb64(r["clientDataJSON"]))
        key = saved.get(r["id"], r)
        rows.append({
            "name": f"{r['device']}, {r['kind']}", "kind": r["kind"], "site": r["origin"],
            "savedFor": r["origin"], "issuedFor": r["kind"], "challenge": unb64(r["challenge"]).hex(),
            "type": client["type"], "answered": client["challenge"], "origin": client["origin"],
            "crossOrigin": client.get("crossOrigin", False) is not False, "topOrigin": "topOrigin" in client,
            "clientData": unb64(r["clientDataJSON"]).hex(), "credential": unb64(r["id"]).hex(),
            "savedCredential": unb64(r["id"]).hex() if r["kind"] == "use" else "00",
            "storedUser": unb64(key["user"]).hex(), "user": unb64(r.get("userHandle") or "").hex(),
            "authData": unb64(r["authenticatorData"]).hex(), "key": unb64(key["publicKey"]).hex(),
            "algorithm": key["algorithm"], "signature": unb64(r.get("signature") or "").hex(), "expect": "ok"})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--header", action="store_true", help="write the header again from the JSON files")
    mode.add_argument("--check", action="store_true", help="only check that the header matches the JSON files")
    options = parser.parse_args()
    if not options.header and not options.check:
        VECTORS.write_text(json.dumps(make_vectors(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    files = {HEADER: make_header(json.loads(VECTORS.read_text(encoding="utf-8")),
                                 json.loads(ROUTES.read_text(encoding="utf-8")))}
    if DEVICE_REPLIES.exists():
        rows = device_rows(json.loads(DEVICE_REPLIES.read_text(encoding="utf-8")))
        files[DEVICE_HEADER] = ("/* Made from device-replies.json by make-login-vectors.py. Do not edit. */\n"
                                + passkey_table("DEVICE_REPLIES", rows) + "\n")
    for path, content in files.items():
        if not options.check:
            path.write_text(content, encoding="utf-8", newline="\n")
        elif not path.exists() or path.read_text(encoding="utf-8") != content:
            print(f"{path.name} does not match the JSON files. Run make-login-vectors.py --header.", file=sys.stderr)
            return 1
    print("Login test data is up to date." if options.check else "Login test data written.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
