"""Batch 6 (v0.11): Maven, Gradle, NuGet, Composer and Bundler.

tests/fixtures/ecosystems holds one small project per ecosystem, written in the
exact format each tool produces.
"""

import io
import json
import os
import random
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from cryptexpiry import deps, ecosystems, lockfiles, safexml
from cryptexpiry.cli import main

try:
    import cyclonedx.validation.json  # noqa: F401
    HAVE_CYCLONEDX = True
except ImportError:
    HAVE_CYCLONEDX = False

HERE = os.path.dirname(__file__)
FIXTURES = os.path.join(HERE, "fixtures", "ecosystems")


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def findings(folder):
    out_file = os.path.join(tempfile.mkdtemp(), "out.json")
    run(os.path.join(FIXTURES, folder), "--no-config", "--min-severity", "info",
        "-f", "json", "-o", out_file)
    with open(out_file, encoding="utf-8") as handle:
        data = json.load(handle)["findings"]
    return {(f["package"], f["rule_id"], f["dev"], f["version"], os.path.basename(f["path"]),
             " → ".join(f["chain"])) for f in data}


class ProjectTests(unittest.TestCase):
    def test_maven(self):
        self.assertEqual(findings("maven"), {
            ("org.bouncycastle:bcprov-jdk15on", "PQ102", False, "", "pom.xml", ""),
            ("io.jsonwebtoken:jjwt-api", "PQ103", False, "", "pom.xml", ""),
            ("org.web3j:crypto", "PQ101", True, "", "pom.xml", ""),
        })  # not: java-jwt (version pin only), jsch (an exclusion)

    def test_gradle(self):
        self.assertEqual(findings("gradle"), {
            ("org.bouncycastle:bcprov-jdk18on", "PQ103", False, "1.78.1", "build.gradle.kts", ""),
            ("com.google.crypto.tink:tink", "PQ103", False, "1.13.0", "build.gradle.kts", ""),
            ("net.i2p.crypto:eddsa", "PQ101", True, "0.3.0", "build.gradle.kts", ""),
            ("com.nimbusds:nimbus-jose-jwt", "PQ103", False, "9.40", "libs.versions.toml", ""),
        })  # not: the commented-out jsch line

    def test_dotnet(self):
        self.assertEqual(findings("dotnet"), {
            ("bouncycastle.cryptography", "PQ103", False, "2.4.0", "App.csproj", ""),
            ("nbitcoin", "PQ101", True, "7.0.37", "App.csproj", ""),
            ("system.identitymodel.tokens.jwt", "PQ103", False, "7.1.2", "packages.lock.json",
             "Microsoft.AspNetCore.Authentication.JwtBearer → "
             "Microsoft.IdentityModel.Protocols.OpenIdConnect → System.IdentityModel.Tokens.Jwt"),
        })

    def test_php(self):
        self.assertEqual(findings("php"), {
            ("firebase/php-jwt", "PQ103", False, "v6.10.1", "composer.json", ""),
            ("lcobucci/jwt", "PQ103", False, "5.3.0", "composer.json", ""),
            ("phpseclib/phpseclib", "PQ103", True, "3.0.42", "composer.json", ""),
        })

    def test_ruby(self):
        self.assertEqual(findings("ruby"), {
            ("jwt", "PQ103", False, "2.8.2", "Gemfile", ""),
            ("rbnacl", "PQ103", False, "7.1.1", "Gemfile", ""),
            ("ed25519", "PQ101", True, "1.3.0", "Gemfile", ""),
        })

    @unittest.skipUnless(HAVE_CYCLONEDX, "cyclonedx-python-lib not installed")
    def test_cbom_package_urls(self):
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
        out_file = os.path.join(tempfile.mkdtemp(), "cbom.json")
        run(FIXTURES, "--no-config", "-f", "cbom", "-o", out_file)
        with open(out_file, encoding="utf-8") as handle:
            raw = handle.read()
        self.assertIsNone(JsonStrictValidator(SchemaVersion.V1_6).validate_str(raw))
        purls = {c.get("purl") for c in json.loads(raw)["components"]}
        for expected in ("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78.1",
                         "pkg:nuget/bouncycastle.cryptography@2.4.0",
                         "pkg:composer/phpseclib/phpseclib@3.0.42", "pkg:gem/jwt@2.8.2"):
            self.assertIn(expected, purls)


class ParserEdgeTests(unittest.TestCase):
    def test_gradle_forms(self):
        text = "\n".join([
            "implementation 'org.bouncycastle:bcprov-jdk18on:1.78'",           # Groovy
            'api("com.auth0:java-jwt:4.4.0")',
            "testImplementation(platform('org.junit:junit-bom:5.10.0'))",
            "kapt 'com.google.dagger:dagger-compiler:2.51'",
            "implementation group: 'com.jcraft', name: 'jsch', version: '0.1.55'",
            'implementation("$group:$name:1.0")',                                 # variables: skipped
            "    /* implementation('com.nimbusds:nimbus-jose-jwt:9.0') */",
            "debugImplementation 'com.jcraft:jsch:0.1.55'",
        ])
        got = [(d.name, d.dev) for d in ecosystems.parse_gradle(text)]
        self.assertEqual(got, [("org.bouncycastle:bcprov-jdk18on", False),
                               ("com.auth0:java-jwt", False), ("org.junit:junit-bom", True),
                               ("com.google.dagger:dagger-compiler", True),
                               ("com.jcraft:jsch", False), ("com.jcraft:jsch", False)])

    def test_gemfile_groups(self):
        text = "\n".join([
            'source "https://rubygems.org"', 'gem "jwt"',
            "platforms :jruby do", '  gem "jruby-openssl"', "end",
            "group :test do", '  gem "ed25519"', "  if ENV['X']", '    gem "rbnacl"', "  end",
            '  gem "net-ssh"', "end",
            'gem "ecdsa", group: :development', 'gem "x25519", groups: [:test, :production]',
            "gem 'openssl' # group: :test (only a comment)",
        ])
        got = [(d.name, d.dev) for d in ecosystems.parse_gemfile(text)]
        self.assertEqual(got, [("jwt", False), ("jruby-openssl", False), ("ed25519", True),
                               ("rbnacl", True), ("net-ssh", True), ("ecdsa", True),
                               ("x25519", False), ("openssl", False)])

    def test_gemspec(self):
        text = ('spec.add_dependency "jwt", "~> 2.0"\n'
                "s.add_runtime_dependency('rbnacl')\n"
                'spec.add_development_dependency "ed25519"\n')
        self.assertEqual([(d.name, d.dev) for d in ecosystems.parse_gemspec(text)],
                         [("jwt", False), ("rbnacl", False), ("ed25519", True)])

    def test_msbuild_case_and_update(self):
        text = ('<Project><ItemGroup><packagereference include="NBitcoin" />'
                '<PackageReference Update="SSH.NET" PrivateAssets="All" /></ItemGroup></Project>')
        got = [(d.name, d.dev) for d in ecosystems.parse_msbuild_project(text)]
        self.assertEqual(got, [("NBitcoin", False), ("SSH.NET", True)])

    def test_manifest_detection(self):
        for name, eco in (("pom.xml", "maven"), ("Build.Gradle.KTS", "maven"),
                          ("MyApp.csproj", "nuget"), ("Gemfile", "gem"), ("x.gemspec", "gem"),
                          ("composer.json", "composer"), ("libs.versions.toml", "maven"),
                          ("requirements-dev.txt", "pypi")):
            self.assertEqual(deps.manifest_ecosystem(name), eco, name)
        for name in ("notes.xml", "build.gradle.bak", "Gemfile.lock", "x.csproj.user"):
            self.assertIsNone(deps.manifest_ecosystem(name), name)


class ManifestCodeTests(unittest.TestCase):
    """Build files hold crypto settings too; dependency lines aren't reported twice."""

    def test_settings_in_manifests_are_checked(self):
        repo = tempfile.mkdtemp()
        with open(os.path.join(repo, "pom.xml"), "w") as handle:
            handle.write("<project><dependencies><dependency>\n"
                         "<groupId>org.bouncycastle</groupId>\n"
                         "<artifactId>bcprov-jdk15on</artifactId></dependency></dependencies>\n"
                         "<build><plugins><plugin><configuration>\n"
                         "<keyalg>RSA</keyalg>\n<keysize>1024</keysize>\n"
                         "</configuration></plugin></plugins></build></project>\n")
        with open(os.path.join(repo, "requirements.txt"), "w") as handle:
            handle.write("rsa==4.9\necdsa>=0.18  # ECDSA signatures\n")
        with open(os.path.join(repo, "pyproject.toml"), "w") as handle:
            handle.write('[project]\nname = "x"\n\n[tool.cryptexpiry]\n'
                         'rules.disable = ["PQ011"]\n[[tool.cryptexpiry.rules.custom]]\n'
                         'id = "ACME001"\ntitle = "Uses RSA"\nseverity = "high"\n'
                         'category = "review"\npattern = "RSA-legacy"\n')
        code, out, _ = run(repo, "-f", "compact", "--no-color")
        got = sorted(line.split(": ")[0].replace(repo + os.sep, "") + " " + line.split()[2]
                     for line in out.splitlines())
        self.assertEqual(got, ["pom.xml:3:13 PQ102", "pom.xml:5:9 PQ001", "pom.xml:6:1 PQ301",
                               "requirements.txt:1:1 PQ101", "requirements.txt:2:1 PQ101"])


class HostileXmlTests(unittest.TestCase):
    BOMB = ('<?xml version="1.0"?>\n<!DOCTYPE lolz [\n<!ENTITY lol "lol">\n'
            + "".join(f'<!ENTITY lol{i} "{("&lol" + str(i - 1) + ";") * 10 if i else "&lol;" * 10}">\n'
                      for i in range(1, 10))
            + ']>\n<project><dependencies><dependency><groupId>&lol9;</groupId>'
              '<artifactId>x</artifactId></dependency></dependencies></project>')
    EXTERNAL = ('<?xml version="1.0"?>\n<!DOCTYPE p [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'
                "<project><dependencies><dependency><groupId>&xxe;</groupId>"
                "<artifactId>x</artifactId></dependency></dependencies></project>")

    def test_entity_tricks_are_refused(self):
        for text in (self.BOMB, self.EXTERNAL):
            self.assertIsNone(safexml.parse(text))
            self.assertEqual(ecosystems.parse_pom(text), [])

    def test_deep_nesting_is_refused(self):
        self.assertIsNone(safexml.parse("<a>" * 5000 + "</a>" * 5000))

    def test_broken_xml_keeps_what_came_before(self):
        text = ("<Project><ItemGroup><PackageReference Include=\"NBitcoin\" />\n"
                "<PackageReference Include=\"SSH.NET\" <<< broken")
        self.assertEqual([d.name for d in ecosystems.parse_msbuild_project(text)], ["NBitcoin"])


class FuzzTests(unittest.TestCase):
    """Garbage and mangled real files must never crash a parser."""

    def samples(self):
        out = []
        for folder, _, files in os.walk(FIXTURES):
            for name in files:
                with open(os.path.join(folder, name), encoding="utf-8") as handle:
                    out.append(handle.read())
        return out

    def test_parsers_survive_mangled_input(self):
        rng = random.Random(11)
        manifest_parsers = [ecosystems.parse_pom, ecosystems.parse_gradle,
                            ecosystems.parse_version_catalog, ecosystems.parse_msbuild_project,
                            ecosystems.parse_packages_config, ecosystems.parse_composer_json,
                            ecosystems.parse_gemfile, ecosystems.parse_gemspec]
        lock_parsers = [lockfiles.parse_composer_lock, lockfiles.parse_gemfile_lock,
                        lockfiles.parse_nuget_lock, lockfiles.parse_gradle_lockfile]
        texts = self.samples() + ["", "{", "[]", "null", '{"packages": [1, null, {"name": 5}]}',
                                  '{"dependencies": {"net8.0": [1]}}', "<a", "\x00\x01"]
        for text in list(texts):
            for _ in range(40):
                chars = list(text)
                for _ in range(rng.randint(1, 8)):
                    if chars:
                        chars[rng.randrange(len(chars))] = rng.choice('{}[]<>"\':=,\n \\&;')
                texts.append("".join(chars[:rng.randint(0, len(chars))]))
        for text in texts:
            for parser in manifest_parsers:
                parser(text)
            for parser in lock_parsers:
                lockfiles.analyze(parser(text, set()), set())


if __name__ == "__main__":
    unittest.main()
