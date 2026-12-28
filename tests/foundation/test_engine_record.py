"""adoption/opa/ENGINE.json says which engine files a run may use and how far each one got. No engine is started here."""

import copy
import hashlib
import json
import re
import unittest
from pathlib import Path

from tests.engine import run_opa_engine as runner
from tests.engine import vectors


ROOT = Path(__file__).resolve().parents[2]
RECORD = ROOT / "adoption/opa/ENGINE.json"
PUBLISHED = ROOT / "fixtures/policy/engine"
LINUX = "eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c"
MAC = "25bb390076004088c21f5f8ecf99ff75f3d7510a208217301d8d009bc7d384f1"
FILES = {
    "linux/amd64": ("opa_linux_amd64_static", LINUX, 64895610, "PINNED_ENGINE"),
    "darwin/arm64": ("opa_darwin_arm64_static", MAC, 63105906, "DEVELOPMENT_ONLY"),
}
RESULTS = "c1ac13c4de6af015419a1a7268595fa71c3e0defedbc7da13a8a6c27fec96085"
HEX64 = re.compile(r"[0-9a-f]{64}")


def problems(record, provider):
    out = []
    if set(record) != {"dossier", "engines", "moduleId", "notShown", "signatures", "startLine", "vectors", "version"}:
        return ["fields"]
    if (record["dossier"], record["moduleId"], record["version"]) != ("TRUST-SAFE-OPA-001", provider["moduleId"], provider["version"]):
        out.append("identity")
    if [item.get("platform") for item in record["engines"]] != sorted(FILES):
        return out + ["platforms"]
    for item in record["engines"]:
        if set(item) != {"fileName", "platform", "record", "run", "sha256", "size", "use"}:
            out.append("engine fields")
            continue
        if (item["fileName"], item["sha256"], item["size"], item["use"]) != FILES[item["platform"]]:
            out.append("engine file")
        if item["run"] == "NOT_RUN":
            if item["record"] is not None:
                out.append("record without a run")
        elif item["run"] != "RUN" or not HEX64.fullmatch(str(item["record"])) or not HEX64.fullmatch(str(record["vectors"])):
            out.append("run without a record")
    if provider["image"]["binary"]["sha256"] != LINUX:
        out.append("not the engine of the pinned image")
    if record["startLine"] != runner.chart_start_line(Path(runner.CHART_BUNDLE)):
        out.append("start line")
    if record["signatures"] != "NOT_VERIFIED":
        out.append("signatures")
    if not record["notShown"]:
        out.append("nothing named as not shown")
    return out


class EngineRecordTests(unittest.TestCase):
    def setUp(self):
        self.text = RECORD.read_text(encoding="utf-8")
        self.record = json.loads(self.text)
        self.provider = json.loads((RECORD.parent / "PROVIDER.json").read_text(encoding="utf-8"))

    def test_committed_record(self):
        self.assertEqual(problems(self.record, self.provider), [])
        self.assertEqual(self.text, json.dumps(self.record, indent=1, sort_keys=True) + "\n")

    def test_runner_takes_its_engines_from_the_record(self):
        self.assertEqual(runner.ENGINES, {digest: (platform, use) for platform, (_, digest, _, use) in FILES.items()})

    def test_only_the_linux_file_met_the_sealed_cases(self):
        self.assertEqual({item["platform"]: (item["run"], item["record"]) for item in self.record["engines"]}, {
            "darwin/arm64": ("NOT_RUN", None),
            "linux/amd64": ("RUN", "4149d530b9511df274be83d3d1b8b379f091ebe54de863ea3b4dbf85615b6fa3"),
        })
        self.assertEqual(self.record["vectors"], "fad0288be1461f51078eb726ef0b9856d6b47ad4a9769156b5d040401a0da1de")

    def test_the_published_run_is_the_named_one(self):
        digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
        linux = next(item for item in self.record["engines"] if item["platform"] == "linux/amd64")
        self.assertEqual(digest(PUBLISHED / "run/record.json"), linux["record"])
        self.assertEqual(vectors.load_set(PUBLISHED / "set", self.record["vectors"], runner.chart_start_line("<bundle>")).seal, self.record["vectors"])
        self.assertEqual(digest(PUBLISHED / "run/RESULTS.sha256"), RESULTS)
        for line in (PUBLISHED / "run/RESULTS.sha256").read_text(encoding="ascii").splitlines():
            wanted, name = line.split("  ")
            if name == "texts-apart.json":  # it stayed behind on the machine
                self.assertFalse((PUBLISHED / "run" / name).exists())
            else:
                self.assertEqual(digest(PUBLISHED / "run" / name), wanted, name)

    def test_spoiled_records(self):
        engine = lambda index, **change: lambda record: record["engines"][index].update(change)
        whole = lambda **change: lambda record: record.update(change)
        for expected, change in (
            ("fields", whole(selectable=True)),
            ("identity", whole(version="1.23.2")),
            ("platforms", lambda record: record["engines"].pop()),
            ("platforms", lambda record: record["engines"].append(copy.deepcopy(record["engines"][0]))),
            ("engine fields", engine(0, note="x")),
            ("engine file", engine(0, use="PINNED_ENGINE")),
            ("engine file", engine(1, sha256=MAC)),
            ("engine file", engine(1, size=1)),
            ("record without a run", engine(0, record="0" * 64)),
            ("run without a record", engine(0, run="RUN")),
            ("run without a record", engine(1, record=None)),
            ("run without a record", whole(vectors=None)),
            ("run without a record", engine(1, run="PASSED", record="0" * 64)),
            ("start line", lambda record: record["startLine"].remove("--skip-version-check")),
            ("signatures", whole(signatures="VERIFIED")),
            ("nothing named as not shown", whole(notShown=[])),
        ):
            with self.subTest(expected=expected):
                record = copy.deepcopy(self.record)
                change(record)
                self.assertIn(expected, problems(record, self.provider))


if __name__ == "__main__":
    unittest.main()
