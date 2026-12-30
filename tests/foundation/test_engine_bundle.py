from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from planeon_trust.common.engine_bundle import EngineBundleError, build_engine_bundle, main, pack_engine_bundle, write_engine_bundle
from planeon_trust.common.policy import PolicyDenied

from tests.foundation.support import FIXTURES, NOW, document


KEYSET = FIXTURES / "policy-keyset.json"


def members(data: bytes) -> dict[str, bytes]:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        return {item.name: archive.extractfile(item).read() for item in archive.getmembers()}


class EngineBundleTests(unittest.TestCase):
    """F3: the engine gets the verified policy and nothing else."""

    def copy(self, directory: str) -> Path:
        root = Path(directory) / "policy"
        shutil.copytree(FIXTURES / "v1", root)
        return root

    def test_bundle_holds_exactly_the_verified_policy(self):
        for version in ("v1", "v2"):
            with self.subTest(version=version):
                root = FIXTURES / version
                policy, data = build_engine_bundle(root / "policy-artifact.json", KEYSET, now=NOW)
                content = members(data)
                self.assertEqual(sorted(content), [".manifest", "data.json", "policy.rego"])
                self.assertEqual(content["policy.rego"], (root / "policy.rego").read_bytes())
                self.assertEqual(content["data.json"], (root / "data.json").read_bytes())
                digest = document(root / "policy-artifact.json")["payload"]["policyDigest"]
                self.assertEqual(policy.policy_digest, digest)
                self.assertEqual(json.loads(content[".manifest"]), {"revision": digest, "rego_version": 1, "roots": [""]})

    def test_same_policy_gives_the_same_bytes(self):
        path = FIXTURES / "v1" / "policy-artifact.json"
        first = build_engine_bundle(path, KEYSET, now=NOW)[1]
        with tempfile.TemporaryDirectory() as directory:
            second = build_engine_bundle(self.copy(directory) / "policy-artifact.json", KEYSET, now=NOW)[1]
        self.assertEqual(first, second)
        self.assertEqual(hashlib.sha256(first).hexdigest(), PINNED_V1)
        self.assertEqual(first[:10], b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff")
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(first))) as archive:
            for item in archive.getmembers():
                self.assertEqual((item.mtime, item.uid, item.gid, item.uname, item.gname, item.mode), (0, 0, 0, "", "", 0o444))
                self.assertTrue(item.isreg())

    def test_unverified_or_changed_policy_gives_no_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.copy(directory)
            (root / "policy.rego").write_bytes((root / "policy.rego").read_bytes() + b"\n")
            with self.assertRaisesRegex(PolicyDenied, "MODULE_DIGEST_MISMATCH"):
                build_engine_bundle(root / "policy-artifact.json", KEYSET, now=NOW)

    def test_file_changed_after_the_check_is_caught(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.copy(directory)
            from planeon_trust.common import engine_bundle

            verify = engine_bundle.verify_policy_artifact

            def verify_then_change(*args, **kwargs):
                policy = verify(*args, **kwargs)
                (root / name).write_bytes(content)
                return policy

            for name, content in (("data.json", b'{"version":9}'), ("policy.rego", b"package planeon.authz\n")):
                before = (root / name).read_bytes()
                with self.subTest(name=name), mock.patch.object(engine_bundle, "verify_policy_artifact", verify_then_change):
                    with self.assertRaisesRegex(EngineBundleError, f"changed after verification: {name}"):
                        build_engine_bundle(root / "policy-artifact.json", KEYSET, now=NOW)
                (root / name).write_bytes(before)

    def lib(self, code: str) -> None:
        pack_engine_bundle("sha256:" + "0" * 64, b"{}", [("lib/reach.rego", b"package lib\n" + code.encode())])

    def refused(self, *codes: str, line: str = r"\d+") -> None:
        for code in codes:
            with self.subTest(code=code), self.assertRaisesRegex(EngineBundleError, rf"lib/reach\.rego line {line}, "):
                self.lib(code)

    def free(self, *codes: str) -> None:
        for code in codes:
            with self.subTest(code=code):
                self.lib(code)

    def test_policy_that_reaches_out_gives_no_bundle(self):
        self.refused(
            'x := http.send({"method": "get", "url": "http://127.0.0.1:8080"})', 'x := http["send"]({})', "x := net.lookup_ip_addr(input.resource.id)",
            "x := opa.runtime().env", "x := http .send({})", "x := true with data.f as http.send", 'x := net["lookup_ip_addr"]("a")', 'x := opa["runtime"]()',
            "print(input.subjectId)", line="2",
        )
        self.refused("x := http # why\n.send({})", "x := http#why\n.send({})", 'x := http # why\n# and why\n\t["send"]({})', "x := opa #\r\n.runtime()", "print # why\n(input)")

    def test_the_closed_words_are_no_word_of_a_policy(self):
        self.refused(
            "x := (http).send({})", 'x := (http)["send"]({})', "x := ( http ).send({})", "x := ((http)).send({})", "x := (http # c\n).send({})", 'x := (net).lookup_ip_addr("x")',
            "x := (opa).runtime()", "(print)(1)", 'internal["print"]([[1]])', "internal.print([[1]])", 'trace("x")', "(trace)(input.subjectId)",
            "x := http", 'x := {"a": http}', "x := [http][0].send({})", "x if some net in [1]", "f(opa) := opa", "print := 1", "trace := 1", "internal := 1",
            "import data.a as http", "import data.a as print", "x := y.\nhttp", "x := y .http", "x := y. http", "x := .http", "x := [1, .net]", 'x := "a".http',
            "x := -http", "x := 1 http", "x := y,http", 'x if not.print("a")', 'x if.trace("a")', "x := true.http", "x := null.internal", "import.http",
            *(f"x := {before}{word}.print(1)" for before in ("", "y.") for word in "as contains default else every false if import in not null package some true with".split()),
            "x := `a`.http", "x := [.http]", "x := (.http)", "x := {.http}",
        )
        self.free(
            "x := data.http", "x := input.a.print", "x := f(1).trace", "x := y[0].internal", "x := {1}.opa", "import data.a.http", "x := data.internet.on", "network := 1", "https_only := true",
            "blueprint(x) := x", "http2 := 1", "_http := 1", "HTTP := 1", "x := y.notes.http", "x := truex.http", '# print, trace and http\n', 'x := "print(1)"', 'x := `trace(1)`', 'x := "http"', 'x := data["net"]',
        )

    def test_names_that_the_contract_refuses_in_every_place(self):
        """Answer 7. A comment and a text do nothing; the contract says it all the same."""
        self.refused(
            "# http.send in a comment", "# opa [", 'x := "http.send"', "x := `net\n.a`", "x := data.net.on", "x := json.match_schema({}, input.attributes)", "x := json.verify_schema({})",
            "# match_schema", 'x := "verify_schema"', "x := data.match_schema", "verify_schema := 1",
        )
        self.free('x := "http://example.test"', "# see https://example.test/http", "x := data.rematch_schema", "match_schema_2 := 1", "x := `net`", "# net and opa")

    def test_json_and_rego_have_one_form_each(self):
        self.refused(
            'x := json["match\\u005fschema"](1, 2)', 'x := json["verify\\u005fschema"](1)', 'x := json["patch"]({}, [])', "x := (json).patch({}, [])", "x := json .patch({}, [])", "x := json. patch({}, [])",
            "x := json # c\n.patch({}, [])", "x := json", 'x := json.patch["a"]', "x := (json.patch)({}, [])", "x := json.1", "json := 1", "x if json=y", "x if json+y",
        )
        self.free("x := json.patch({}, [])", 'x := json.unmarshal("{}").a', "x := y with json.patch as f", "x := input.json.a", 'x := input.json["a"]', "jsonx := 1")
        self.refused('x := rego.parse_module("a", "b")', "x := rego.metadata.rule()", "x := (rego).metadata", "rego := 1", "x := rego", "x := y.import rego", "import data.a as rego")
        self.free("import rego.v1", "import  rego.v1\nx := 1", "import data.rego.a", "x := input.rego")

    def test_an_escape_is_no_name_in_brackets(self):
        self.refused('x := data["a\\u0062"]', 'x := data[ "a\\u0062" ]', 'x := data[("a\\u0062")]', 'x := data[(("a\\u0062" # c\n))]', 'x := data["a\\"b"]', 'x := ["a\\n"]')
        self.free('x := data["ab"]', "x := data[`a\\u0062`]", 'x := "a\\u0062"', 'x := ["a\\n", "b"]', 'x := {"a\\n"}', 'x := f("a\\n")', 'x := data[f("a\\n")]', 'x := ["b", "a\\n"]')

    def test_an_annotation_is_refused_whole(self):
        self.refused(
            '# METADATA\n# schemas:\n#   - input: {"$ref": "https://example.test/a.json"}\nallow := true', '# METADATA\n# "sch\\x65mas": []', "#METADATA", "x := 1 #  METADATA", "#\u00a0METADATA",
            "# Metadata of a rule", "## metadata",
        )
        self.free("# a note on METADATA", "# schemas", "schemas_used := 1", "# meta data", 'x := "# METADATA"')

    def test_what_the_reader_cannot_read_is_refused(self):
        self.refused(
            'x := $"{(http).send({})}"', 'x := $"a"', "x := $`a`", 'x := "open', "x := `open", "x := 'a'", 'x := "a\tb"', 'x := "a\nb"', 'x := "\\x41"', 'x := "\\u00g0"', 'x := "a\\"', "x := 1.", "x := 1.http", "x := 0x1", "x := 1a",
            "x := 1.2.3", "\u00e9 := 1", "x := a\u0131", "\ufeffx := 1", "x := 1 ? 2", "x := a \x40 b", "x := a \\ b", "x := a\u00a0", "x := a ~ b", "x := a^b",
            "# a\rx := 1", "x := 1\r", "x := `a\rb`", "x := 1 \x0c", "# \x00", "x := `\x1f`", "# \x7f",
            'x := "\\u00e"', *(code for sign in map(chr, (*range(9), 11, 12, *range(14, 32), 127)) for code in (f"# {sign}", f"x := `{sign}`")),
        )
        self.free(
            "x := -1.5e+3 * 2 % 3 / 1", "x := {1 | true} | {2} & {3}", 'x := "\u00e9 \u0131 \U0001f600" # \u00e9', "x if {\r\n\tinput.a == 1\r\n}\r\n", 'x := {"a": [1, 2]}["a"][0]; y != 1', 'x := "\\"\\\\\\/\\b\\f\\n\\r\\t\\u00e9"',
            "x := `a\tb\r\n\\`", "x contains y if { y := 1; y >= 1 }", 'x := "#" # "', "x := `\"` # `", 'x := "`" # `', "x := []", 'x := ""',
        )
        with self.assertRaisesRegex(EngineBundleError, "lib/bytes.rego"):
            pack_engine_bundle("sha256:" + "0" * 64, b"{}", [("lib/bytes.rego", b"package lib\n\xff")])

    def test_the_reader_goes_over_a_policy_once(self):
        from planeon_trust.common import engine_bundle

        class Watched:
            def match(self, text, at):
                found = pattern.match(text, at)
                spans.append((at, at if found is None else found.end()))
                return found

        pattern = engine_bundle._PART
        for sample in ('"', "`", "#", "http ", "(", "[(", '"\\n"(', "package a.", "1.", "\\", "a.", "\r\n", '["\\n"]', "0", "/"):
            text, spans = "package a\n" + sample * 3000, []
            with self.subTest(sample=sample), mock.patch.object(engine_bundle, "_PART", Watched()):
                engine_bundle._first_refused(text)
                self.assertEqual([start for start, _ in spans[1:]], [end for _, end in spans[:-1]])
                self.assertTrue(all(end > start for start, end in spans[:-1]))

    def test_paths_and_data_have_one_form(self):
        digest = "sha256:" + "0" * 64
        module = b"package planeon.authz\n"
        for modules in ([], [("b.rego", module), ("a.rego", module)], [("a.rego", module), ("a.rego", module)], [("a/.b.rego", module)], [("../a.rego", module)], [("a.json", module)], [("a.rego", b"")]):
            with self.subTest(paths=[path for path, _ in modules]), self.assertRaises(EngineBundleError):
                pack_engine_bundle(digest, b"{}", modules)
        for data in (
            b"", b"[]", b"1", b"{", b'{"planeon":{}}', b'{"a":1,"a":2}', b'{"a":"' + b"x" * 262144 + b'"}', b'{"system":{}}', b'{"s\\u0079stem":{}}',
            b'{"a":1e999}', b'{"a":[-1e999]}', b'{"a":"\\ud800"}', b'{"a":{"\\udfff":1}}', b'{"a":NaN}', b'{"a":-Infinity}', b'{"a":' + b"9" * 5000 + b"}", b'{"a":' + b"[" * 64 + b"]" * 64 + b"}",
        ):
            with self.subTest(data=data[:20]), self.assertRaisesRegex(EngineBundleError, "data.json"):
                pack_engine_bundle(digest, data, [("a.rego", module)])
        pack_engine_bundle(digest, b'{"a":["\\ud83d\\ude00",1e308]}', [("a.rego", module)])
        pack_engine_bundle(digest, b'{"systems":{"system":' + b"[" * 62 + b"]" * 62 + b"}}", [("a.rego", module)])

    def test_a_module_has_a_limit(self):
        digest = "sha256:" + "0" * 64
        module = b"package planeon.authz\n#"
        pack_engine_bundle(digest, b"{}", [("a.rego", module + b"x" * (262144 - len(module)))])
        with self.assertRaisesRegex(EngineBundleError, "a.rego"):
            pack_engine_bundle(digest, b"{}", [("a.rego", module + b"x" * (262145 - len(module)))])

    def test_the_engines_own_place_is_closed(self):
        digest = "sha256:" + "0" * 64
        for line in (
            "package system", "package system.authz", "package  system.log", "package # why\n system.authz", 'package system["authz"]', "package (system)", 'package["system"]',
            'package planeon["authz"]', 'package planeon["\\u0061"]', "package planeon .authz", "package planeon. authz", "package planeon.authz.", "package planeon.1", 'package "planeon"',
            "package", "package.a", "package a (b)", "package a;b := 1", "package a\npackage b", "package a\nx := 1\npackage system", "package http", "package json", "import rego.v1\npackage a", "x := 1", "# only a comment", " ",
        ):
            with self.subTest(line=line), self.assertRaisesRegex(EngineBundleError, "a.rego"):
                pack_engine_bundle(digest, b"{}", [("a.rego", line.encode() + b"\n")])
        for line in ("package systems", "package planeon.system", "package system_two", "# why\n\npackage # why\n a.b # why\nx := 1", "package a.http\nimport rego.v1", "\r\npackage a\r\n", "package a\nx := y.package"):
            with self.subTest(line=line):
                pack_engine_bundle(digest, b"{}", [("a.rego", line.encode() + b"\n")])

    def test_a_path_may_have_240_characters(self):
        digest = "sha256:" + "0" * 64
        module = b"package planeon.authz\n"
        for path in ("a" * 235 + ".rego", "b/" + "a" * 233 + ".rego", "/".join(["c" * 46] * 4 + ["c" * 47]) + ".rego", "\u00fc" * 235 + ".rego"):
            with self.subTest(path=path[:10]):
                self.assertEqual(len(path), 240)
                data = pack_engine_bundle(digest, b"{}", [(path, module)])
                self.assertEqual(data, pack_engine_bundle(digest, b"{}", [(path, module)]))
                self.assertEqual(members(data)[path], module)
        for path in ("a" * 236 + ".rego", "\ud800.rego"):
            with self.subTest(path=path[:10]), self.assertRaises(EngineBundleError):
                pack_engine_bundle(digest, b"{}", [(path, module)])

    def test_long_content_survives_the_stored_form(self):
        from planeon_trust.common.engine_bundle import _stored_gzip

        for size in (0, 1, 65535, 65536, 200000):
            data = bytes(index % 251 for index in range(size))
            with self.subTest(size=size):
                self.assertEqual(gzip.decompress(_stored_gzip(data)), data)

    def test_writer_never_replaces_a_file(self):
        path = FIXTURES / "v1" / "policy-artifact.json"
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "bundle.tar.gz"
            write_engine_bundle(path, KEYSET, target, now=NOW)
            before = target.read_bytes()
            with self.assertRaises(FileExistsError):
                write_engine_bundle(path, KEYSET, target, now=NOW)
            self.assertEqual(target.read_bytes(), before)

    def test_a_write_that_breaks_off_leaves_nothing(self):
        path = FIXTURES / "v1" / "policy-artifact.json"
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "bundle.tar.gz"
            opened = os.fdopen

            def full_disk(*args, **kwargs):
                stream = opened(*args, **kwargs)
                write = stream.write

                class Full:
                    def __enter__(self):
                        return self

                    def __exit__(self, *_):
                        stream.close()

                    def write(self, data):
                        write(data[:100])
                        raise OSError(28, "no space")

                return Full()

            with mock.patch("os.fdopen", full_disk), self.assertRaises(OSError):
                write_engine_bundle(path, KEYSET, target, now=NOW)
            self.assertEqual(list(Path(directory).iterdir()), [])
            write_engine_bundle(path, KEYSET, target, now=NOW)
            self.assertEqual([item.name for item in Path(directory).iterdir()], ["bundle.tar.gz"])
            self.assertEqual(target.stat().st_mode & 0o777, 0o444)

    def test_command_reports_revision_and_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "bundle.tar.gz"
            with mock.patch("sys.stdout", new_callable=io.StringIO) as output:
                status = main(["--artifact", str(FIXTURES / "v1" / "policy-artifact.json"), "--keyset", str(KEYSET), "--out", str(target)], now=NOW)
            self.assertEqual(status, 0)
            report = json.loads(output.getvalue())
            self.assertEqual(report["bundleDigest"], "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest())
            self.assertEqual(report["revision"], document(FIXTURES / "v1" / "policy-artifact.json")["payload"]["policyDigest"])


PINNED_V1 = "671a32b935bd8b38f32ab935f29abc4fa0ec003e8b9567f6594a6a5344e887b7"


class DeepDataTests(unittest.TestCase):
    def test_data_nested_beyond_the_reader_gets_no_bundle(self):
        deep = b'{"a":' + b"[" * 60000 + b"]" * 60000 + b"}"
        with self.assertRaisesRegex(EngineBundleError, "data.json"):
            pack_engine_bundle("sha256:" + "a" * 64, deep, [("a.rego", b"package a\n")])


if __name__ == "__main__":
    unittest.main()
