"""adoption/opa/ENGINE.json says which engine files a run may use and how far each one got. No engine is started here."""

import copy
import json
import re
import unittest
from pathlib import Path

from tests.engine import run_opa_engine as runner


ROOT = Path(__file__).resolve().parents[2]
RECORD = ROOT / "adoption/opa/ENGINE.json"
LINUX = "eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c"
MAC = "25bb390076004088c21f5f8ecf99ff75f3d7510a208217301d8d009bc7d384f1"
FILES = {
    "linux/amd64": ("opa_linux_amd64_static", LINUX, 64895610, "PINNED_ENGINE"),
    "darwin/arm64": ("opa_darwin_arm64_static", MAC, 63105906, "DEVELOPMENT_ONLY"),
}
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

    def test_no_engine_was_run_so_far(self):
        self.assertEqual({item["run"] for item in self.record["engines"]}, {"NOT_RUN"})
        self.assertIsNone(self.record["vectors"])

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
            ("record without a run", engine(1, record="0" * 64)),
            ("run without a record", engine(1, run="RUN")),
            ("run without a record", engine(1, run="RUN", record="0" * 64)),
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
