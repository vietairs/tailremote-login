#!/usr/bin/env python3
"""Make the shared test data for updates: versions, signed update lists and file addresses.

  make-update-vectors.py           make new keys with openssl, write update-vectors.json and update_vectors.h
  make-update-vectors.py --header  write update_vectors.h again from the JSON file
  make-update-vectors.py --check   fail if update_vectors.h does not match the JSON file

The private keys are used once and are not saved. So a list that a host test needs must be made here.
"""

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = HERE / "update-vectors.json"
HEADER = HERE / "update_vectors.h"

TAG = "tailremote-update-1 "
KEY_BYTES = 91
LIST_MAX = 256 * 1024
URL_MAX = 311
FILES = "https://github.com/vietairs/tailremote-login/releases/download/"
LOCAL_FILES = "http://127.0.0.1:8917/"


class Key:
    def __init__(self, folder, name):
        self.path = Path(folder) / f"{name}.pem"
        # Without "named_curve" the openssl of macOS writes the whole curve into the key,
        # and the hosts refuse such a key.
        self.run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                 "-pkeyopt", "ec_param_enc:named_curve", "-out", str(self.path))
        self.public = self.run("pkey", "-in", str(self.path), "-pubout", "-outform", "DER")
        if len(self.public) != KEY_BYTES:
            raise SystemExit(f"openssl made a public key of {len(self.public)} bytes, not {KEY_BYTES}.")

    @staticmethod
    def run(*arguments, data=None):
        return subprocess.run(["openssl", *arguments], input=data, check=True, capture_output=True).stdout

    def sign(self, text):
        return self.run("dgst", "-sha256", "-sign", str(self.path), data=text.encode())

    def seal(self, body):
        """A whole update list: line 1 with the signature, then the body."""
        return f"{TAG}{self.sign(body).hex()}\n{body}"


# ---- Versions ----


def version_pairs():
    """The first one is newer than the second one."""
    newer = [
        ("2.5.1-login.1", "2.5.0-login.3"),
        ("2.5.1-login.2", "2.5.1-login.1"),
        ("2.5.1-login.10", "2.5.1-login.9"),
        ("2.6.0-login.1", "2.5.1-login.10"),
        ("2.5.1", "2.5.1-login.1"),
        ("2.5.1-login.1", "2.5.1-login"),
        ("2.5.1-login.a", "2.5.1-login.1"),
        ("2.5.1-login", "2.5.1-beta.9"),
        ("2.10.0", "2.9.9"),
        ("2.5.1.1", "2.5.1"),
        (" v2.5.2\r\n", "2.5.1"),
    ]
    equal = [("2.5.1-login.1", "2.5.1-login.1"), ("2.5.1", "2.5.1"), ("2.5", "2.5.0"), ("V2.5.1", "2.5.1"),
             ("2.5.1-login.01", "2.5.1-login.1"), ("2.5.1+a", "2.5.1+b")]
    rows = [{"offered": a, "installed": b, "newer": True} for a, b in newer]
    rows += [{"offered": b, "installed": a, "newer": False} for a, b in newer]
    rows += [{"offered": x, "installed": y, "newer": False} for a, b in equal for x, y in ((a, b), (b, a))]
    for text in NO_VERSIONS:
        rows += [{"offered": text, "installed": "1.0.0", "newer": False},
                 {"offered": "9.0.0", "installed": text, "newer": False}]
    return rows


NO_VERSIONS = ["", " ", "v", "2", "2.5.x", "2..5", "2.5.", ".2.5", "-2.5", "2.5.1-", "2.5.1+", "2.5.1-a..b", "2.5.1-.a",
               "2.5.1-a.", "2.5.1-a/b", "2.5.1+a/b", "2.5.1-ä", "../2.5.1", "2.5.1/..", "2.5 .1", "2.5.1 -a", "2.5.1;a",
               "2.5.1\n2.5.2", "vv2.5.1", "1.2.3.4.5", "99999999.1", "2.5.1-" + "a" * 58]


def version_texts():
    """What a host may show and use as a part of a file name."""
    good = [("2.5.1", "2.5.1"), ("v2.5.1-login.2", "2.5.1-login.2"), (" \t2.5.1-login.10 \r\n", "2.5.1-login.10"),
            ("2.5.1-login.2+build.7", "2.5.1-login.2+build.7"), ("2.5.1-" + "a" * 57, "2.5.1-" + "a" * 57)]
    return [{"raw": raw, "ok": True, "clean": clean} for raw, clean in good] \
        + [{"raw": raw, "ok": False, "clean": ""} for raw in NO_VERSIONS]


# ---- Update lists ----


def compact(value):
    return json.dumps(value, separators=(",", ":"))


def list_forms(first, second, third):
    body = compact({"version": "2.5.1-login.2", "notes": "Test"}) + "\n"
    good = first.seal(body)
    head, _ = good.split("\n", 1)
    signature = head[len(TAG):]
    rows = []

    def add(name, file, ok=False, fill_to=0):
        """`fill_to`: the test adds blanks to the end until the file has this many bytes."""
        rows.append({"name": name, "file": file, "fillTo": fill_to, "ok": ok})

    def full(name, size, ok):
        # The length of a signature changes a little from one to the next. Wait for the usual one.
        while True:
            blanks = size - len(TAG) - 142 - 1 - len(body)
            made = first.seal(body + " " * blanks)
            if len(made) == size:
                return add(name, made.rstrip(" "), ok, size)

    add("signed by key 1", good, True)
    add("signed by key 2", second.seal(body), True)
    add("signed by a third key", third.seal(body))
    add("one byte of the list changed", good.replace("login.2", "login.3"))
    add("one byte more in the list", good + " ")
    add("one byte less in the list", good[:-1])
    add("one digit of the signature changed", f"{TAG}{signature[:-1]}{'1' if signature[-1] == '0' else '0'}\n{body}")
    add("signature of another list", f"{first.seal('{}').split(chr(10))[0]}\n{body}")
    add("no line 1", body)
    fingerprint = hashlib.sha256(body.encode()).hexdigest()
    add("signature of the SHA-256 as text", f"{TAG}{first.sign(fingerprint).hex()}\n{body}")
    add("no line feed", head + body.rstrip("\n"))
    add("line 1 alone, without a line feed", head)
    add("carriage return and line feed", f"{head}\r\n{body}")
    add("carriage return alone", f"{head}\r{body}")
    add("upper-case hex", f"{TAG}{signature.upper()}\n{body}")
    add("odd number of digits", f"{TAG}{signature[:-1]}\n{body}")
    add("two digits too many", f"{TAG}{signature}00\n{body}")
    add("very long signature", f"{TAG}{signature * 8}\n{body}")
    add("blank after the signature", f"{TAG}{signature} \n{body}")
    add("word after the signature", f"{TAG}{signature} key-1\n{body}")
    add("two blanks before the signature", f"{TAG} {signature}\n{body}")
    add("blank before line 1", " " + good)
    add("line feed before line 1", "\n" + good)
    add("no signature in line 1", f"{TAG}\n{body}")
    add("no blank in line 1", f"{TAG.rstrip()}{signature}\n{body}")
    add("another form of the list", good.replace("update-1", "update-2"))
    add("upper-case start of line 1", good.replace("tailremote", "TailRemote"))
    add("empty list", first.seal(""))
    add("empty file", "")
    full("longest list", LIST_MAX, True)
    full("one byte too long", LIST_MAX + 1, False)
    return rows


def host_list(version, windows):
    names = {
        "linux-arch-x86_64": f"tailremote-{version}-1-x86_64.pkg.tar.zst",
        "linux-deb-amd64": f"tailremote_{version}_amd64.deb",
        "linux-deb-arm64": f"tailremote_{version}_arm64.deb",
    }
    if windows:
        names["windows-x64-setup"] = f"TailRemote-{version}-windows-x64-selfsigned-setup.exe"
        names["windows-x64"] = f"TailRemote-{version}-windows-x64-selfsigned.zip"
    return compact({"version": version, "notes": "Web update test", "platforms": {
        platform: {"version": version, "urls": [f"{LOCAL_FILES}v{version}/{name}"], "sha256": "0123456789abcdef" * 4}
        for platform, name in names.items()}})


def host_lists(first, second, third):
    """Lists that the local web servers in the tests of the hosts send."""
    body = host_list("9.9.9", True)
    signed = first.seal(body)
    rows = [("9.9.9, key 1", signed, True), ("9.9.9, key 2", second.seal(body), True),
            ("9.9.9, third key", third.seal(body), False),
            ("9.9.9, one byte changed", signed.replace("Web update test", "Web update text"), False),
            ("9.9.9, no signature", body, False)]
    rows += [(f"{version}, key 1", first.seal(host_list(version, False)), True) for version in ("2.3.1", "2.4.0", "1.0.0")]
    return [{"name": name, "file": file, "ok": ok} for name, file, ok in rows]


# ---- File addresses ----


def addresses():
    rows = []

    def add(name, url, ok=False, base=FILES):
        rows.append({"name": name, "url": url, "base": base, "ok": ok})

    add("file of a release", FILES + "v2.5.1-login.1/TailRemote-2.5.1-login.1-arm64.zip", True)
    add("file with a plus sign", FILES + "v2.5.1+7/tailremote_2.5.1+7_amd64.deb", True)
    add("longest address", FILES + "a" * (URL_MAX - len(FILES)), True)
    add("address too long", FILES + "a" * (URL_MAX + 1 - len(FILES)))
    add("upstream", "https://github.com/LewisOrton/tailremote/releases/download/v2.5.1/TailRemote-2.5.1-arm64.zip")
    add("page of our releases", "https://github.com/vietairs/tailremote-login/releases/tag/v2.5.1")
    add("plain http", FILES.replace("https", "http") + "a.zip")
    add("upper-case start", FILES.replace("https", "HTTPS") + "a.zip")
    add("longer server name", FILES.replace("github.com", "github.com.example") + "a.zip")
    add("server name after an at sign", FILES.replace("github.com", "github.com@example") + "a.zip")
    add("way up", FILES + "../../../other/file")
    add("way up in the middle", FILES + "v1/../../../../other/file")
    add("way up at the end", FILES + "v1/..")
    add("two slashes", FILES + "a//b")
    add("slash straight after the start", FILES + "/a")
    for name, sign in (("question mark", "?"), ("percent sign", "%2e"), ("number sign", "#"), ("backslash", "\\"),
                       ("blank", " "), ("line feed", "\n"), ("quotation mark", "'"), ("dollar sign", "$"),
                       ("at sign", "@"), ("colon", ":"), ("letter outside ASCII", "ä")):
        add(name, f"{FILES}a{sign}b")
    add("blank before the address", " " + FILES + "a.zip")
    add("start alone", FILES)
    add("start without its last slash", FILES[:-1])
    add("empty address", "")
    add("empty start", FILES + "a.zip", base="")
    add("start without a slash at the end", "https://github.com.example/a.zip", base="https://github.com")
    add("local file", LOCAL_FILES + "v9.9.9/a.deb", True, LOCAL_FILES)
    add("local file, longer server name", "http://127.0.0.1:8917.example/a", base=LOCAL_FILES)
    add("local file, longer port", "http://127.0.0.1:89170/a", base=LOCAL_FILES)
    add("local file with our real start", LOCAL_FILES + "v9.9.9/a.deb")
    return rows


def make_vectors():
    with tempfile.TemporaryDirectory() as folder:
        first, second, third = (Key(folder, name) for name in ("first", "second", "third"))
        return {
            "note": "Made by make-update-vectors.py. Do not edit. All lists were signed with keys that nobody has any more.",
            "keys": [first.public.hex(), second.public.hex()],
            "versions": version_pairs(),
            "versionTexts": version_texts(),
            "lists": list_forms(first, second, third),
            "hostLists": host_lists(first, second, third),
            "addresses": addresses(),
        }


# ---- Header ----


def literal(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    plain = {ord("\\"): "\\\\", ord('"'): '\\"'}
    return '"' + "".join(plain.get(b) or (chr(b) if 32 <= b < 127 and b != ord("?") else f"\\{b:03o}")
                         for b in value.encode()) + '"'


def table(name, fields, rows):
    lines = [f"static const struct {{ {fields} }} {name}[] = {{"]
    lines += ["    { " + ", ".join(literal(v) for v in row.values()) + " }," for row in rows]
    return "\n".join(lines + ["};"])


def make_header(vectors):
    return "\n\n".join([
        "/* Made from update-vectors.json by make-update-vectors.py. Do not edit. */",
        "#pragma once\n\n#include <stdbool.h>\n#include <stddef.h>",
        "/* The public keys 1 and 2, as update_list_open takes them. */\n"
        "static const char *const UPDATE_KEYS[] = {\n    "
        + ",\n    ".join(literal(key) for key in vectors["keys"]) + ",\n    NULL\n};",
        table("UPDATE_VERSIONS", "const char *offered, *installed; bool newer;", vectors["versions"]),
        table("UPDATE_VERSION_TEXTS", "const char *raw; bool ok; const char *clean;", vectors["versionTexts"]),
        "/* Add blanks to the end of `file` until it has `fillTo` bytes. */\n"
        + table("UPDATE_LISTS", "const char *name, *file; size_t fillTo; bool ok;", vectors["lists"]),
        "/* For the local web servers in the tests of the hosts. */\n"
        + table("UPDATE_HOST_LISTS", "const char *name, *file; bool ok;", vectors["hostLists"]),
        table("UPDATE_ADDRESSES", "const char *name, *url, *base; bool ok;", vectors["addresses"]),
    ]) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--header", action="store_true", help="write the header again from the JSON file")
    mode.add_argument("--check", action="store_true", help="only check that the header matches the JSON file")
    options = parser.parse_args()
    if not options.header and not options.check:
        VECTORS.write_text(json.dumps(make_vectors(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    header = make_header(json.loads(VECTORS.read_text(encoding="utf-8")))
    if not options.check:
        HEADER.write_text(header, encoding="utf-8", newline="\n")
    elif not HEADER.exists() or HEADER.read_text(encoding="utf-8") != header:
        print(f"{HEADER.name} does not match {VECTORS.name}. Run make-update-vectors.py --header.", file=sys.stderr)
        return 1
    print("Update test data is up to date." if options.check else "Update test data written.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
