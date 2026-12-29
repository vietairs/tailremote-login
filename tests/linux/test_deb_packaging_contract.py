import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_DEB_SH = REPO_ROOT / "linux" / "packaging" / "deb" / "build-deb.sh"
MINIFY_WEB_PY = REPO_ROOT / "scripts" / "minify-web.py"
SW_ENCODER_C = REPO_ROOT / "linux" / "src" / "encoder" / "tr_encoder_sw.c"

PKGBUILD = REPO_ROOT / "linux" / "packaging" / "arch" / "PKGBUILD"
LICENCE_FILES = ("LICENSE", "THIRD_PARTY_LICENSES.md")
PUBLIC_REPOSITORY = "https://github.com/vietairs/tailremote-login"

# The packaging scripts use options that only the GNU form of `install` has.
GNU_INSTALL_STAND_IN = """
#!/usr/bin/env python3
import getopt, os, shutil, sys
opts, pos = getopt.getopt(sys.argv[1:], "dDm:")
opt_map = dict(opts)
mode = int(opt_map["-m"], 8) if "-m" in opt_map else None
if "-d" in opt_map:
    for d in pos:
        os.makedirs(d, exist_ok=True)
        if mode is not None:
            os.chmod(d, mode)
else:
    if "-D" in opt_map:
        os.makedirs(os.path.dirname(pos[1]), exist_ok=True)
    shutil.copy2(pos[0], pos[1])
    if mode is not None:
        os.chmod(pos[1], mode)
"""


def _write_exe(path: Path, content: str) -> None:
    path.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")
    path.chmod(0o755)


def _loader_codec_packages() -> tuple[list[str], list[str]]:
    src = SW_ENCODER_C.read_text(encoding="utf-8")
    x264_pkgs = [f"libx264-{v}" for v in re.findall(r'"libx264\.so\.(\d+)"', src)]
    openh264_pkgs = [
        f"libopenh264-{v}" for v in re.findall(r'"libopenh264\.so\.(\d+)"', src)
    ]
    if not x264_pkgs or not openh264_pkgs:
        raise AssertionError("Failed to extract versioned codec SONAMEs from tr_encoder_sw.c")
    return x264_pkgs, openh264_pkgs


def _parse_control(control_text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    current_key = ""
    for line in control_text.splitlines():
        if not line:
            continue
        if line[0].isspace() and current_key:
            fields[current_key] += "\n" + line
        elif ":" in line:
            key, val = line.split(":", 1)
            current_key = key.strip()
            fields[current_key] = val.strip()
    return fields


class DebPackagingContractTest(unittest.TestCase):
    def _build_package(self, arch: str) -> tuple[dict[str, str], dict[str, str]]:
        """Returns the fields of the control file and the files in the doc folder."""
        with tempfile.TemporaryDirectory(prefix=f"tailremote-deb-{arch}-") as tmp:
            root = Path(tmp)
            stub_bin = root / "stub-bin"
            out_dir = root / "out"
            stub_bin.mkdir()
            out_dir.mkdir()

            dummy_bin = root / "tailremote"
            dummy_bin.write_bytes(b"\x7fELFdummy")
            dummy_bin.chmod(0o755)

            # Dummy binary is not a real ELF; stub strip so build-deb.sh runs cleanly everywhere.
            _write_exe(stub_bin / "strip", "#!/bin/sh\nexit 0\n")

            env = os.environ.copy()
            env["PATH"] = f"{stub_bin}:{env.get('PATH', '')}"

            control_capture = root / "control"
            unpacked = root / "unpacked"
            has_dpkg_deb = shutil.which("dpkg-deb") is not None
            if not has_dpkg_deb:
                _write_exe(stub_bin / "install", GNU_INSTALL_STAND_IN)
                _write_exe(
                    stub_bin / "dpkg-deb",
                    f"""
                    #!/bin/sh
                    if [ "$1" = "--build" ]; then
                        shift
                        while [ $# -gt 2 ]; do shift; done
                        cp "$1/DEBIAN/control" "{control_capture}"
                        cp -R "$1" "{unpacked}"
                        printf 'deb' > "$2"
                        exit 0
                    fi
                    if [ "$1" = "--fsys-tarfile" ]; then
                        printf 'tar'
                        exit 0
                    fi
                    exit 0
                    """,
                )
                _write_exe(stub_bin / "xz", "#!/bin/sh\ncat >/dev/null\nprintf 'xz'\n")
                _write_exe(stub_bin / "ar", "#!/bin/sh\nexit 0\n")

            proc = subprocess.run(
                [
                    "bash",
                    str(BUILD_DEB_SH),
                    "--binary",
                    str(dummy_bin),
                    "--version",
                    "2.5.0",
                    "--arch",
                    arch,
                    "--out-dir",
                    str(out_dir),
                    "--source-dir",
                    str(REPO_ROOT),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"build-deb.sh failed for {arch}:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

            deb_path = out_dir / f"tailremote_2.5.0_{arch}.deb"
            self.assertTrue(deb_path.is_file(), f"Expected .deb at {deb_path}")

            if has_dpkg_deb:
                ctrl = subprocess.run(
                    ["dpkg-deb", "--field", str(deb_path)],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
                subprocess.run(["dpkg-deb", "-x", str(deb_path), str(unpacked)], check=True)
            else:
                ctrl = control_capture.read_text(encoding="utf-8")
            doc_dir = unpacked / "usr" / "share" / "doc" / "tailremote"
            docs = {p.name: p.read_text(encoding="utf-8") for p in doc_dir.iterdir()}
            return _parse_control(ctrl), docs

    def test_recommends_cover_all_loader_sw_codec_sonames(self) -> None:
        x264_pkgs, openh264_pkgs = _loader_codec_packages()
        expected_chain = " | ".join(x264_pkgs + openh264_pkgs)

        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                fields, _ = self._build_package(arch)
                self.assertEqual(fields.get("Architecture"), arch)

                depends = fields.get("Depends", "")
                self.assertNotIn("libx264-", depends)
                self.assertNotIn("libopenh264-", depends)

                recommends_items = [
                    item.strip() for item in fields.get("Recommends", "").split(",")
                ]
                self.assertIn(expected_chain, recommends_items)
                if arch == "amd64":
                    self.assertIn("intel-media-va-driver", recommends_items)
                else:
                    self.assertNotIn("intel-media-va-driver", recommends_items)

    def test_package_contains_licence_files_and_names_this_build(self) -> None:
        fields, docs = self._build_package("amd64")
        for name in LICENCE_FILES:
            self.assertEqual(docs.get(name), (REPO_ROOT / name).read_text(encoding="utf-8"))

        # Reports about this build must not reach the author of the original project.
        self.assertIn("unofficial build", fields.get("Maintainer", ""))
        self.assertRegex(fields.get("Maintainer", ""), r"<[^<>@ ]+@users\.noreply\.github\.com>$")
        self.assertEqual(fields.get("Homepage"), PUBLIC_REPOSITORY)
        self.assertIn("Copyright: 2025-2026 Lewis Orton\n", docs["copyright"])
        self.assertIn(PUBLIC_REPOSITORY, docs["copyright"])


@unittest.skipUnless(shutil.which("node"), "needs Node.js")
class PageSyntaxCheckTest(unittest.TestCase):
    """Node 18, the version of Ubuntu 24.04, does not see by itself that a .js file is a module."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="tailremote-node-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.stub_bin = self.root / "stub-bin"
        self.stub_bin.mkdir()
        node = shutil.which("node")
        old = f'"{node}" --no-experimental-detect-module'
        # A version without this option is old enough itself.
        if subprocess.run(f"{old} --version", shell=True, capture_output=True).returncode != 0:
            old = f'"{node}"'
        _write_exe(self.stub_bin / "node", f'#!/bin/sh\nexec {old} "$@"\n')

    def _minify(self, web: Path, old_node: bool) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        if old_node:
            env["PATH"] = f"{self.stub_bin}:{env.get('PATH', '')}"
        return subprocess.run(
            [sys.executable, str(MINIFY_WEB_PY), "--no-esbuild", str(web)],
            env=env, capture_output=True, text=True, check=False,
        )

    def test_an_old_node_makes_the_same_page(self) -> None:
        pages = []
        for old_node in (False, True):
            web = self.root / f"web-{old_node}"
            shutil.copytree(REPO_ROOT / "web", web)
            proc = self._minify(web, old_node)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            pages.append({p.relative_to(web): p.read_bytes() for p in web.rglob("*") if p.is_file()})
        self.assertIn(Path("app.js"), pages[0])
        self.assertEqual(pages[0], pages[1])

    def test_a_broken_file_still_stops_the_build(self) -> None:
        module = "import { a } from './a.js';\nconst b = ;\n"
        script = "const b = ;\n"
        # Node 22 finds no fault in a broken module, so only the old Node gets one here.
        for old_node, name, text in ((True, "module", module), (True, "script", script), (False, "script", script)):
            with self.subTest(name=name, old_node=old_node):
                web = self.root / f"broken-{name}-{old_node}"
                web.mkdir()
                (web / "app.js").write_text(text, encoding="utf-8")
                proc = self._minify(web, old_node)
                self.assertEqual(proc.returncode, 1)
                self.assertIn("Unexpected token ';'", proc.stderr)


class LicenceNoticesTest(unittest.TestCase):
    """The program contains code made from these files, so each package needs their notices."""

    def setUp(self) -> None:
        self.notices = (REPO_ROOT / "THIRD_PARTY_LICENSES.md").read_text(encoding="utf-8")

    def test_each_wayland_protocol_is_named(self) -> None:
        cmake = (REPO_ROOT / "linux" / "CMakeLists.txt").read_text(encoding="utf-8")
        protocols = set(re.findall(r"/([\w-]+\.xml)\"", cmake))
        self.assertIn("xdg-shell.xml", protocols)
        for name in sorted(protocols):
            with self.subTest(name=name):
                self.assertIn(f"`{name}`", self.notices)

    def test_copied_tables_and_interfaces_have_a_notice(self) -> None:
        for path, notice in (
            ("linux/src/util/tr_nfc_table.h", "Unicode, Inc."),
            ("linux/src/encoder/tr_vaapi_abi.h", "Copyright (c) 2007-2009 Intel Corporation"),
            ("linux/src/encoder/tr_nvenc_abi.h", "Copyright (c) 2010-2022 NVIDIA Corporation"),
            ("shared/TailOpus.c", "Copyright 2001-2011 Xiph.Org"),
        ):
            with self.subTest(path=path):
                self.assertTrue((REPO_ROOT / path).is_file())
                self.assertIn(f"`{path}`", self.notices)
                self.assertIn(notice, self.notices)


class ArchPackagingContractTest(unittest.TestCase):
    def test_package_names_the_repository_of_this_build(self) -> None:
        self.assertIn(f'\nurl="{PUBLIC_REPOSITORY}"\n', PKGBUILD.read_text(encoding="utf-8"))

    def test_package_contains_licence_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tailremote-arch-") as tmp:
            root = Path(tmp)
            stub_bin = root / "stub-bin"
            build_dir = root / "src" / "build"
            pkg_dir = root / "pkg"
            for d in (stub_bin, build_dir, pkg_dir):
                d.mkdir(parents=True)
            (build_dir / "tailremote").write_bytes(b"\x7fELFdummy")
            _write_exe(stub_bin / "strip", "#!/bin/sh\nexit 0\n")
            if sys.platform != "linux":
                _write_exe(stub_bin / "install", GNU_INSTALL_STAND_IN)

            env = os.environ.copy()
            env.update(
                PATH=f"{stub_bin}:{env.get('PATH', '')}",
                TAILREMOTE_SRC_DIR=str(REPO_ROOT),
                srcdir=str(root / "src"),
                pkgdir=str(pkg_dir),
            )
            proc = subprocess.run(
                ["bash", "-euc", 'source "$1"; package', "bash", str(PKGBUILD)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            licences = pkg_dir / "usr" / "share" / "licenses" / "tailremote"
            for name in LICENCE_FILES:
                with self.subTest(name=name):
                    self.assertFalse((licences / name).is_symlink())
                    self.assertEqual((licences / name).read_bytes(), (REPO_ROOT / name).read_bytes())


if __name__ == "__main__":
    unittest.main()
