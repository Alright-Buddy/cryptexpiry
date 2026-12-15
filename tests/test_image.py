"""Container images (docker save / OCI archives), built by tests/imagekit.py."""

import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from imagekit import build_image, jar  # noqa: E402

from cryptexpiry import image  # noqa: E402
from cryptexpiry.cli import main  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
PK = "PRIVATE" + " KEY"


def private_pem(name):
    with open(os.path.join(FIXTURES, "keys", "private_keys.json"), encoding="utf-8") as handle:
        item = json.load(handle)[name]
    body = "\n".join(item["der_b64"][i:i + 64] for i in range(0, len(item["der_b64"]), 64))
    return f"-----BEGIN {item['label']}-----\n{body}\n-----END {item['label']}-----\n"


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def findings(path, *extra):
    out_file = os.path.join(tempfile.mkdtemp(), "out.json")
    code, _, err = run(path, "--no-config", "--min-severity", "info", "-f", "json",
                       "-o", out_file, *extra)
    with open(out_file, encoding="utf-8") as handle:
        data = json.load(handle)
    return {(f["path"].split(":/", 1)[1], f["rule_id"]) for f in data["findings"]}, err


BASE = {
    "etc/os-release": "ID=ubuntu\n",
    "var/lib/dpkg/status": ("Package: libssl3t64\nStatus: install ok installed\n"
                            "Version: 3.0.13-0ubuntu3\n\n"
                            "Package: libssl1.1\nStatus: deinstall ok config-files\n"
                            "Version: 1.1.1f\n"),
    "etc/ssl/certs/ca-certificates.crt": open(
        os.path.join(FIXTURES, "keys", "rsa2048_until2040.pem")).read(),
    "usr/share/doc/openssl/README": "RSA everywhere\n",
}


class ImageTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def build(self, layers, **options):
        path = os.path.join(self.dir, f"image{len(os.listdir(self.dir))}.tar")
        build_image(path, layers, **options)
        return path

    def test_docker_and_oci_layouts_agree(self):
        layers = [BASE, {"app/main.py": "key = RSA.generate(1024)\n",
                         "etc/ssh/ssh_host_ed25519_key": private_pem("openssh_ed25519")}]
        docker, _ = findings(self.build(layers, fmt="docker"))
        oci, _ = findings(self.build(layers, fmt="oci", compress=False))
        self.assertEqual(docker, oci)
        self.assertEqual(docker, {("app/main.py", "PQ001"), ("app/main.py", "PQ301"),
                                  ("etc/ssh/ssh_host_ed25519_key", "PQ210"),
                                  ("var/lib/dpkg/status", "PQ103")})

    def test_layers_whiteouts_and_opaque_folders(self):
        layers = [
            {"app/old.py": "x = RSA\n", "app/keep.py": "y = DSA\n",
             "srv/data/a.py": "z = ECDSA\n"},
            {"app/old.py": ("whiteout",), "srv/data": ("opaque",), "srv/data/b.py": "w = MD5\n"},
            {"app/keep.py": "y = 'replaced, nothing here'\n"},
        ]
        got, _ = findings(self.build(layers))
        self.assertEqual(got, {("srv/data/b.py", "PQ007")})

    def test_installed_packages(self):
        layers = [{
            "lib/apk/db/installed": "P:musl\nV:1.2.5-r0\n\nP:libcrypto3\nV:3.5.1-r0\n\n",
            "var/lib/dpkg/status.d/libssl1.1": "Package: libssl1.1\nVersion: 1.1.1n\n",
            "usr/lib/python3.12/site-packages/rsa-4.9.dist-info/METADATA": "Name: rsa\nVersion: 4.9\n",
            "app/node_modules/@noble/curves/package.json": '{"name": "@noble/curves", "version": "1.4.0"}',
            "app/node_modules/@noble/curves/abstract/package.json": '{"type": "module"}',
            "usr/local/bundle/specifications/jwt-2.8.2.gemspec":
                's.name = "jwt".freeze\ns.version = "2.8.2".freeze\n',
            "app/App.deps.json": json.dumps({"libraries": {
                "NBitcoin/7.0.37": {"type": "package"}, "App/1.0.0": {"type": "project"}}}),
            "var/www/vendor/composer/installed.json": json.dumps(
                {"packages": [{"name": "phpseclib/phpseclib", "version": "3.0.42"}]}),
            "opt/svc.jar": jar({"BOOT-INF/lib/jjwt-api.jar": jar({
                "META-INF/maven/io.jsonwebtoken/jjwt-api/pom.properties":
                    "groupId=io.jsonwebtoken\nartifactId=jjwt-api\nversion=0.12.6\n"})}),
        }]
        out_file = os.path.join(self.dir, "out.json")
        run(self.build(layers), "--no-config", "--min-severity", "info", "-f", "json",
            "-o", out_file)
        with open(out_file, encoding="utf-8") as handle:
            data = json.load(handle)["findings"]
        got = {(f["ecosystem"], f["package"], f["version"], f["rule_id"]) for f in data}
        self.assertEqual(got, {
            ("apk", "libcrypto3", "3.5.1-r0", "PQ103"), ("deb", "libssl1.1", "1.1.1n", "PQ102"),
            ("pypi", "rsa", "4.9", "PQ101"), ("npm", "@noble/curves", "1.4.0", "PQ101"),
            ("gem", "jwt", "2.8.2", "PQ103"), ("nuget", "nbitcoin", "7.0.37", "PQ101"),
            ("composer", "phpseclib/phpseclib", "3.0.42", "PQ103"),
            ("maven", "io.jsonwebtoken:jjwt-api", "0.12.6", "PQ103"),
        })
        openssl = next(f for f in data if f["package"] == "libcrypto3")
        self.assertIn("ML-KEM, ML-DSA and SLH-DSA are available", openssl["title"])
        self.assertTrue(all(f["source"] == "installed" for f in data))

    def test_what_is_skipped(self):
        layers = [{
            **BASE,
            "app/node_modules/x/test/key.pem": private_pem("ec_sec1"),     # a package's test key
            "usr/lib/python3/dist-packages/certifi/cacert.pem": BASE["etc/ssl/certs/ca-certificates.crt"],
            "usr/lib/x86_64-linux-gnu/engines/README": "RSA DSA",          # OS files
            "app/link.py": ("symlink", "/etc/shadow"),
            "app/requirements.txt": "rsa==4.9\n",                            # dependency lines
        }]
        got, _ = findings(self.build(layers))
        self.assertEqual(got, {("var/lib/dpkg/status", "PQ103")})

    def test_keys_say_image(self):
        _, out, _ = run(self.build([{"app/server.key": private_pem("rsa_pkcs1")}]),
                        "--no-config", "-f", "compact")
        self.assertIn("Private key in the image", out)

    def test_cbom_names_the_image(self):
        out_file = os.path.join(self.dir, "cbom.json")
        run(self.build([BASE], tag="shop/api:2.1"), "--no-config", "-f", "cbom", "-o", out_file)
        with open(out_file, encoding="utf-8") as handle:
            data = json.load(handle)
        self.assertEqual(data["metadata"]["component"]["name"], "shop/api:2.1")
        self.assertIn("pkg:deb/ubuntu/libssl3t64@3.0.13-0ubuntu3",
                      [c.get("purl") for c in data["components"]])


class HostileImageTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def test_decompression_bomb_stops_cleanly(self):
        path = os.path.join(self.dir, "bomb.tar")
        build_image(path, [{"app/a.py": "x = RSA\n"}, {"big.bin": b"\0" * 5_000_000}])
        with mock.patch.object(image, "MAX_DECOMPRESSED", 1_000_000):
            code, out, err = run(path, "--no-config", "-f", "compact")
        self.assertIn("more than 16 GB", err)  # the message names the real limit

    def test_zstd_layer_is_reported_not_crashed_on(self):
        path = os.path.join(self.dir, "zstd.tar")
        with tarfile.open(path, "w") as tar:
            for name, data in (("l/layer.tar", b"\x28\xb5\x2f\xfd" + b"\0" * 100),
                               ("manifest.json", json.dumps([{"Layers": ["l/layer.tar"]}]).encode())):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        code, _, err = run(path, "--no-config")
        self.assertIn("zstd", err)

    def test_digest_cannot_point_outside_blobs(self):
        path = os.path.join(self.dir, "oci.tar")
        with tarfile.open(path, "w") as tar:
            data = json.dumps({"manifests": [{"digest": "sha256:../../etc/passwd"}]}).encode()
            info = tarfile.TarInfo("index.json")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        code, _, err = run(path, "--no-config")
        self.assertIn("bad digest", err)

    def test_odd_member_names_and_links(self):
        layer = io.BytesIO()
        with tarfile.open(fileobj=layer, mode="w") as tar:
            for name, data in (("../../escape.py", b"x = RSA\n"), ("/abs/b.py", b"y = DSA\n")):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            info = tarfile.TarInfo("app/hard.py")
            info.type = tarfile.LNKTYPE
            info.linkname = "/etc/shadow"
            tar.addfile(info)
        path = os.path.join(self.dir, "odd.tar")
        with tarfile.open(path, "w") as tar:
            blob = layer.getvalue()
            for name, data in (("l/layer.tar", blob),
                               ("manifest.json", json.dumps([{"Layers": ["l/layer.tar"]}]).encode())):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        got, _ = findings(path)
        self.assertEqual(got, {("escape.py", "PQ001"), ("abs/b.py", "PQ005")})
        self.assertFalse(os.path.exists(os.path.join(self.dir, "..", "escape.py")))

    def test_millions_of_tiny_entries_stop_cleanly(self):
        path = os.path.join(self.dir, "many.tar")
        build_image(path, [{f"d/{i}": b"" for i in range(3000)}, {"app/a.py": "x = RSA\n"}])
        with mock.patch.object(image, "MAX_ENTRIES", 1000):
            code, out, err = run(path, "--no-config", "-f", "compact")
        self.assertIn("more than 1,000 files", err)
        self.assertIn("PQ001", out)  # the top layer was read before the limit

    def test_jar_with_too_many_entries_is_skipped(self):
        many = jar({f"x/{i}": b"" for i in range(50)} | {
            "META-INF/maven/net.i2p.crypto/eddsa/pom.properties":
                "groupId=net.i2p.crypto\nartifactId=eddsa\nversion=0.3.0\n"})
        self.assertEqual(len(image.parse_jar(many, "a.jar")), 1)
        with mock.patch.object(image, "MAX_JAR_ENTRIES", 10):
            self.assertEqual(image.parse_jar(many, "a.jar"), [])

    def test_a_tar_that_is_not_an_image(self):
        path = os.path.join(self.dir, "backup.tar")
        with tarfile.open(path, "w") as tar:
            info = tarfile.TarInfo("notes.py")
            data = b"k = RSA\n"
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        code, out, err = run(path, "--no-config", "-f", "compact")
        self.assertEqual((code, out), (0, ""))

    def test_garbage_and_truncated_images(self):
        good = os.path.join(self.dir, "good.tar")
        build_image(good, [BASE, {"app/a.py": "x = RSA\n"}])
        with open(good, "rb") as handle:
            raw = handle.read()
        for cut in (100, len(raw) // 3, len(raw) // 2, len(raw) - 700):
            path = os.path.join(self.dir, f"cut{cut}.tar")
            with open(path, "wb") as handle:
                handle.write(raw[:cut])
            with self.subTest(cut=cut):
                run(path, "--no-config")  # no exception is the test


if __name__ == "__main__":
    unittest.main()
