"""Consistency checks of the safety provider dossiers (TRUST-SAFE-ADOPT-PINS-001): Open Policy Agent and Presidio.

Standard library only. Reads the dossier files by this file's own path, writes nothing and opens no socket.
problems() holds every rule. The committed files must give none, and each spoiled copy in memory must give its own.
"""

import copy
import datetime
import hashlib
import json
import re
import unittest
from pathlib import Path

ADOPTION = Path(__file__).resolve().parents[2] / "adoption"
HEX64 = re.compile(r"[0-9a-f]{64}")
KINDS = {"opa": {"oci-index": 1, "oci-manifest": 1, "oci-layer": 2, "release-asset": 1},
         "presidio-analyzer": {"wheel": 52}}
MODULES = {"opa": ("external.opa-engine", "1.23.3"), "presidio-analyzer": ("planeon.presidio", "2.2.366")}
ROOTS = {"opa": "opa-1.23.3-static.index.json", "presidio-analyzer": "presidio_analyzer-2.2.366-py3-none-any.whl"}
OPA_BINARY = "eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c"
PRESIDIO_CLOSURE = "b3ffc1e433d00aac8e107fd49b6b9df44982f517c7c33ba2c6b034f05ee8b356"
MODEL = "en_core_web_lg"
INDEX, MANIFEST, LAYERS = (
    "897ef5d4b6620fdefbf24cc2bcb82d1fddc66d0f89235f4ca723710b722323a2",
    "4bd2c23131d6042d7d58be40d9ce735c950170634bdc9b6c3624f38ae6a3ed8f",
    ["bab2673cd00e70cefc3cc6baef4fec3f0397f62efe156a9ed3a197b8275fb12d",
     "c9717fde44c4af672be99002e0f596438617e528daeab978b6ff1f6c263a3e8b"])
# Named by the index, never read and never pinned.
ARM64 = "3e95ab1005e31e5b73d0bc6c41fc4c25eb1eda670d846e90a1382c91d8309161"
DECISION = "OQ-6 (owner, 2026-11-20): 7 days, security exemption"
OPEN_ADVISORIES = {"opa": set(), "presidio-analyzer": {
    ("RUSTSEC-2026-0592", "pkg:cargo/url@2.5.8"), ("RUSTSEC-2026-0649", "pkg:cargo/serde_json@1.0.151"),
    ("RUSTSEC-2026-0650", "pkg:cargo/serde_json@1.0.151"), ("RUSTSEC-2026-0659", "pkg:cargo/serde_json@1.0.151")}}
# What the list of known faults was asked about the libraries copied into the wheels, and every notice it named.
SRSLY, PYYAML = "pkg:pypi/srsly@2.5.6", "pkg:pypi/pyyaml@6.0.5"
ASKED_COPIES = {"opa": {}, "presidio-analyzer": {
    ("ujson 1.35", SRSLY): {
        "GHSA-3j69-69wj-xqx2", "GHSA-c38f-wx89-p2xg", "GHSA-fh56-85cw-5pq6", "GHSA-fm67-cv37-96ff",
        "GHSA-wpqr-jcpx-745r", "OSV-2021-955", "PYSEC-2026-1056", "PYSEC-2026-1057", "PYSEC-2026-2293",
        "PYSEC-2026-2294"},
    ("msgpack 1.1.0", SRSLY): {"GHSA-6v7p-g79w-8964", "GHSA-j586-36cw-2gc2", "PYSEC-2026-3625"},
    ("cloudpickle 3.1.2", SRSLY): set(), ("ruamel.yaml 0.16.7", SRSLY): set(),
    ("click 8.3.1", "pkg:pypi/typer@0.29.4"): set(), ("ssl_match_hostname 3.5.0.1", "pkg:pypi/urllib3@2.8.1"): set(),
    ("libyaml 0.2.6", PYYAML): {
        "DEBIAN-CVE-2013-6393", "DEBIAN-CVE-2014-2525", "DEBIAN-CVE-2014-9130", "DEBIAN-CVE-2026-44842"},
    ("OpenBLAS 0.3.31.188.0", "pkg:pypi/numpy@2.4.6"): {"DEBIAN-CVE-2021-4048"}}}
# Entries found by reading a copy, which the list did not name.
READ_COPIES = {("ruamel.yaml 0.16.7", SRSLY): {"CVE-2019-20478"}}
# Every other name of each entry, whole: the answer's aliases, and for Debian's notices the number they are made from.
ALIASES = {
    "CVE-2019-20478": set(), "DEBIAN-CVE-2013-6393": {"CVE-2013-6393"}, "DEBIAN-CVE-2014-2525": {"CVE-2014-2525"},
    "DEBIAN-CVE-2014-9130": {"CVE-2014-9130"}, "DEBIAN-CVE-2021-4048": {"CVE-2021-4048"},
    "DEBIAN-CVE-2026-44842": {"CVE-2026-44842"}, "GHSA-3j69-69wj-xqx2": {"CVE-2026-54911", "PYSEC-2026-2294"},
    "GHSA-6v7p-g79w-8964": {"CVE-2026-57585", "PYSEC-2026-3625"},
    "GHSA-c38f-wx89-p2xg": {"CVE-2026-44660", "PYSEC-2026-2293"},
    "GHSA-fh56-85cw-5pq6": {"CVE-2021-45958", "OSV-2021-955", "PYSEC-2022-25"},
    "GHSA-fm67-cv37-96ff": {"CVE-2022-31117", "PYSEC-2026-1056"}, "GHSA-j586-36cw-2gc2": {"CVE-2026-114613"},
    "GHSA-wpqr-jcpx-745r": {"CVE-2022-31116", "PYSEC-2026-1057"}}
STATES = {"APPLIES": "applies", "NOT_RULED_OUT": "cannot be ruled out"}
# The only entries that may say anything but DOES_NOT_APPLY, each with exactly this verdict. The test has no network and
# finds no fault itself: it refuses a record in which somebody has entered a further one as applying.
MAY_APPLY = {"opa": {}, "presidio-analyzer": {
    ("GHSA-3j69-69wj-xqx2", SRSLY): "APPLIES", ("GHSA-c38f-wx89-p2xg", SRSLY): "APPLIES",
    ("GHSA-j586-36cw-2gc2", SRSLY): "APPLIES", ("DEBIAN-CVE-2026-44842", PYYAML): "NOT_RULED_OUT"}}
ENTRY = {"component", "id", "reason", "verdict"}
BEFORE_USE = {"checkedBy", "conditionBeforeUse", "reachedBy"}
CHECKED_BY = "the packet that makes planeon.presidio selectable"
NO_NOTICE = "no notice found; the list does not show whether it knows the name"
NOTES = {"ruamel.yaml 0.16.7": NO_NOTICE + ". One number was looked at by reading the copy: see open"}
FROM_MEMORY = "Found by reading, not named by the list. The number and its range are from memory, not checked."
# Every wheel whose licence expression differs from its METADATA, with exactly this one.
EXPRESSIONS = {
    "anyio": "MIT AND PSF-2.0",
    "catalogue": "MIT AND Apache-2.0",
    "charset-normalizer": "MIT AND PSF-2.0",
    "cloudpathlib": "MIT AND PSF-2.0",
    "confection": "MIT AND PSF-2.0",
    "httpcore2": "BSD-3-Clause AND MIT",
    "httpx2": "BSD-3-Clause AND MIT",
    "numpy": "BSD-3-Clause AND BSD-2-Clause AND BSD-3-Clause-Open-MPI AND 0BSD AND MIT AND Zlib AND "
        "CC0-1.0 AND GPL-3.0-or-later WITH GCC-exception-3.1 AND LGPL-2.1-or-later AND PSF-2.0",
    "packaging": "(Apache-2.0 OR BSD-2-Clause) AND MIT",
    "pydantic": "MIT AND PSF-2.0 AND BSD-3-Clause",
    "pydantic-core": "MIT AND Unicode-3.0 AND Unicode-DFS-2016 AND Zlib",
    "pygments": "BSD-2-Clause AND Apache-2.0 AND MIT",
    "rich": "MIT AND MPL-2.0 AND BSD-2-Clause",
    "setuptools": "MIT AND Apache-2.0 AND (Apache-2.0 OR BSD-2-Clause) AND BSD-3-Clause AND MPL-2.0 AND "
        "LGPL-3.0-or-later AND PSF-2.0",
    "spacy": "MIT AND Apache-2.0 AND BSD-3-Clause AND CC-BY-4.0",
    "srsly": "MIT AND BSD-3-Clause AND Apache-2.0 AND TCL",
    "thinc": "MIT AND BSD-3-Clause",
    "tldextract": "BSD-3-Clause AND MPL-2.0",
    "typer": "MIT AND BSD-3-Clause",
    "urllib3": "MIT AND PSF-2.0 AND Apache-2.0 AND (Apache-2.0 OR BSD-3-Clause)",
}
# Parts of the wheels with a marked origin and no shown licence, by class.
OPEN_PARTS = {"CODE": 95, "TRACE": 99}
OPEN_FIELDS = {"class", "lines", "member", "source", "what"}
MIRROR = {"state": "NOT_DONE", "due": "with the packet that installs the files"}
ASKED = {"opa": {"Go": 86}, "presidio-analyzer": {
    "wheels": 52, "Rust crates that pydantic-core lists": 101, "packages inside setuptools": 12}}
ENTRY_TEXT = ("fileName", "kind", "package", "version", "sha256", "sourceUrl", "uploadTime", "plannedMirrorObject")
# The digests of each dossier's artifacts, as literals from the pin lists. Never read from the record under test.
DIGESTS = {
    "opa": {
        "897ef5d4b6620fdefbf24cc2bcb82d1fddc66d0f89235f4ca723710b722323a2",  # index
        "4bd2c23131d6042d7d58be40d9ce735c950170634bdc9b6c3624f38ae6a3ed8f",  # manifest
        "bab2673cd00e70cefc3cc6baef4fec3f0397f62efe156a9ed3a197b8275fb12d",  # layer-1
        "c9717fde44c4af672be99002e0f596438617e528daeab978b6ff1f6c263a3e8b",  # layer-2
        "eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c",  # opa_linux_amd64_static
    },
    "presidio-analyzer": {
        "ae5f29b92d3751521ecc6e5d59b93167381488692c371f9816af72681d3592a9",  # presidio_analyzer 2.2.366
        "6bc31bbbec6dfaaedc1676dbc11dbda96fe22a2b5c400e9ebad113fec44a9dc6",  # annotated_doc 0.0.7
        "f072f4d804ea359e4eaf198b1af7a8b0943881a87f31bb764f8bf219bb9419e0",  # annotated_types 0.8.0
        "c66ae634e0b8228396b801741beb3294326d4b6102f7bba4041c0dfb58c29026",  # anyio 4.16.0
        "56438ff1007744c954e1badc6534752068cfc6dfca1ff65989ae06359a98b7b3",  # blis 1.3.4
        "58c2de0020aa90f4a2da7dfad161bf7b3b054c86a5f09fcedc0b2b740c109a9f",  # catalogue 2.0.10
        "7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f",  # certifi 2026.11.20
        "e5e4785d8a0adeadfbdf75f4efc357911842674651cbafd7e97f69b11ec3cbc6",  # charset_normalizer 3.5.3
        "8bb5376d2006950386f8c6427613334a2acadc5f559cb80e638d00b4df957e37",  # click 8.5.1
        "abcd7f54bcbb2fbb79c0e96b79241f08866760aee6276586882b3558672d571b",  # cloudpathlib 0.26.0
        "6c2e1ae87de7d989a79bdb62977eb9c43c28fb3371f3462492667eb0520e6796",  # confection 1.3.4
        "1213ff078e81b67972708097c55a2a7849ce4d046fe253671fe56d193c90eb8a",  # cymem 2.0.16
        "0f1ee9110f1af1516e3261b747b6b0e37329f441130399837c305e1d1344a091",  # filelock 4.6.1
        "63cf8bbe7522de3bf65932fda1d9c2772064ffb3dae62d55932da54b31cb6c86",  # h11 0.16.0
        "7efa2a2bb6ee1c499859276252e65083b7ac434f9781a96c9a6d7178b9eec252",  # httpcore2 2.18.1
        "72412b3d2491b60287ed0d261b197e3b1b884212a2054925cc486a8f3d878372",  # httpx2 2.18.1
        "31a31af1332d71003834bba75d6ace36b5c68932a27e803d745d3fb0e78988e4",  # idna 3.22
        "85ece4451f492d0c13c5dd7c13a64681a86afae63a5f347908daf103ce6d2f67",  # jinja2 3.1.6
        "54aabf22be5c222fb6267aa11bed4c616658c7cee1ba0dc9bd87a1e3258395ad",  # markdown_it_py 4.4.0
        "8e124f974786f831d6043728e38296969d3579db8896fe004682f5758e613581",  # markupsafe 3.0.4
        "84008a41e51615a49fc9966191ff91509e3c40b939176e643fd50a5c2196b8f8",  # mdurl 0.1.2
        "e043f2f67dde4d357459bedccf6222d61d50198adb4abf7a381cb086e91888b5",  # murmurhash 1.0.16
        "90f9849678c75fe7afa2d348ac842c168b0a4d3d61919687216dfc547976d853",  # numpy 2.4.6
        "81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2",  # packaging 26.4
        "2bfce602d4256317daedaf54749d09c37dca6013f2d35b6c640b763206f93b80",  # phonenumbers 9.0.45
        "8b8de3f58043070a354477995acdd98626ce43e4193c708ebd0f694e467f5155",  # preshed 3.0.13
        "653a2ad9f6d8858529c77c72717d0ea991d6c6837fe683246b2f4b2bbfc3fadc",  # pydantic 2.14.4
        "470bbc2495367f60d3ca849a8039e4c164701d10637e7743f4427d92651bdb6d",  # pydantic_core 2.50.5
        "2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9",  # pygments 2.21.0
        "16aa9de7f6e3f71936a4bd131b00fe968a35c5964ae7a2af6395c69686860426",  # pyyaml 6.0.5
        "dd1e49a1e6739678cf4769f1976e6795171313747e0210308da7a722b570b04b",  # regex 2026.12.10
        "2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0",  # requests 2.34.2
        "d0f5eb94353986d998f80ac63c7f146a307728be051d4d1cd390dbdb59c10fa2",  # requests_file 3.0.1
        "33bd4ef74232fb73fe9279a257718407f169c09b78a87ad3d296f548e27de0bb",  # rich 15.0.0
        "ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2",  # setuptools 84.2.1
        "7ecfff8f2fd72616f7481040475a65b2bf8af90a56c89140852d1120324e8686",  # shellingham 1.5.4
        "50b74ad007def98e23bc6b3a7d622b042ed7f02f6475aef300fb9b605ea7aaf3",  # smart_open 10.0.5
        "1720289889ed892d007f77112a64e63f1e1ab2d200a5bf4192651290cab13837",  # spacy 3.8.21
        "476e3bd0d05f8c339ed60f40986c07387c0a71479245d6d0f4298dbd52cda55f",  # spacy_legacy 3.0.12
        "196284c9c446cc0cdb944005384270d775fdeaf4f494d8e269466cfa497ef645",  # spacy_loggers 1.0.5
        "8f5537aae73b22399b00eab00c03e62a4001343fae94bef2753f30e50ba48b43",  # srsly 2.5.6
        "144853378e9b9f2f2d4f948193fbd41f25edd986d31f16559ea95a5ac2b525d2",  # thinc 10.0.0
        "7f02aed30bd3b6ad5717192eb859a39b20aafc7caf3917d9cf6cb00a58efb34f",  # tldextract 5.4.0
        "5420da0446299e28e4ffacbf567e78f76c304202c830ce2d8333284137ec592e",  # tqdm 4.70.2
        "9aaaedaefaf06d8b206278cf8b5012bc897f485a874503501e12d776df78951c",  # truststore 0.10.5
        "263ada9e3ccb6a12d5d40daaf0d1e7410d8fc34d1db6866fe75b3aecccb5e2de",  # typer 0.29.4
        "481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8",  # typing_extensions 4.16.0
        "bc210535442b39e1bf2805e0c7a17dfd6a4ace760c84c7f7d16245d23a6b1c39",  # typing_inspection 0.4.5
        "12e17a1ecf5a4b92c85b50e43c624b039033bf0ffadb98f77cd8e53fa57b0435",  # urllib3 2.8.1
        "f76e16e8f7e79f8c4c8be49b4024ac725713ab10cd7f19350ad18a8e3f71728c",  # wasabi 1.1.3
        "032e1df5a2d017689bbf1bc8e39cb33b521ea6eabf1f4c324ed02fcd961da884",  # weasel 1.1.0
        "092472b7b1494deef40dac5e9f6295013a9d51b112b5fbc4350f64dc2574e46a",  # wrapt 2.5.2
    },
}


def load(name):
    folder = ADOPTION / name
    return (json.loads((folder / "PROVIDER.json").read_text(encoding="utf-8")),
            json.loads((folder / "SBOM.cdx.json").read_text(encoding="utf-8")))


def when(text):
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))


def every_component(items):
    for c in items:
        yield c
        yield from every_component(c.get("components", []))


def bad_digests(value, key=""):
    """Every member named sha256 or digest, and every text that starts with sha256:, must be 64 lowercase hex."""
    if type(value) is dict:
        return [x for k, v in value.items() for x in bad_digests(v, k)]
    if type(value) is list:
        return [x for v in value for x in bad_digests(v, key)]
    if key == "digest" or type(value) is str and value.startswith("sha256:"):
        good = type(value) is str and value.startswith("sha256:") and HEX64.fullmatch(value[7:])
    elif key == "sha256":
        good = type(value) is str and HEX64.fullmatch(value)
    else:
        good = True
    return [] if good else [value]


def quarantine_problems(record):
    q = record["quarantine"]
    if set(q) != {"decisionRef", "exemption", "minimumDays", "policyItem", "source"}:
        return ["quarantine keys"]
    out = []
    if q["policyItem"] != "SUPPLY-QUARANTINE-001" or q["source"] != "OWNER_DECISION" or q["decisionRef"] != DECISION:
        out.append("quarantine source")
    if type(q["minimumDays"]) is not int or q["minimumDays"] < 7:
        return out + ["quarantine days"]
    e = q["exemption"]
    if e.get("kind") != "SECURITY_UPDATE":
        out.append("exemption kind")
    if type(e.get("used")) is not bool:
        return out + ["exemption used"]
    if set(e) != ({"kind", "used", "reason"} if e["used"] else {"kind", "used"}):
        out.append("exemption keys")
    if e["used"]:
        if type(e.get("reason")) is not str or not e["reason"].strip():
            out.append("exemption reason")
    else:
        wait = datetime.timedelta(days=q["minimumDays"])
        if any(when(a["uploadTime"]) + wait > when(record["pinnedAt"]) for a in record["closure"]):
            out.append("under age")
    return out


def filled(value):
    return type(value) is str and bool(value.strip())


def asked_groups(name, sbom):
    """The packages of each asked group, by purl, as the SBOM lists them."""
    top = [(c.get("purl", ""), [x.get("purl", "") for x in every_component(c.get("components", []))])
           for c in sbom["components"]]
    if name == "opa":
        return {"Go": [p for own, inner in top for p in [own] + inner if p.startswith("pkg:golang/")]}
    return {
        "wheels": [own for own, _ in top if own.startswith("pkg:pypi/")],
        "Rust crates that pydantic-core lists": [
            p for own, inner in top if own.startswith("pkg:pypi/pydantic-core@") for p in inner
            if p.startswith("pkg:cargo/")],
        "packages inside setuptools": [
            p for own, inner in top if own.startswith("pkg:pypi/setuptools@") for p in inner
            if p.startswith("pkg:pypi/")]}


def entry_problems(name, record, x, keys):
    """One entry. Only the entries of MAY_APPLY may be open, and only with what a later packet needs to check them."""
    if type(x) is not dict or not keys <= set(x) or set(x) - keys - BEFORE_USE \
            or x["verdict"] not in ("APPLIES", "DOES_NOT_APPLY", "NOT_RULED_OUT") \
            or not all(filled(x[k]) for k in keys - {"aliases"}):
        return ["advisory entry"]
    out = []
    allowed = MAY_APPLY[name].get((x["id"], x["component"]))
    if x["verdict"] == "DOES_NOT_APPLY":
        if set(x) != keys:
            out.append("advisory entry")
    else:
        if allowed is None:
            out.append("advisory applies")
        if not all(filled(x.get(k)) for k in BEFORE_USE) or not x["checkedBy"].startswith(CHECKED_BY):
            out.append("advisory before use")
        if record["selectable"] is not False:
            out.append("advisory while selectable")
    if allowed not in (None, x["verdict"]):
        out.append("advisory verdict")
    return out


def in_sbom(part, where, sbom):
    """A copied library stands in the SBOM inside its wheel, as a part of its own or as an open part with a version."""
    library, version = part.rsplit(" ", 1)
    return any(library.lower() in y["name"].lower() and y.get("version") == version
               for top in sbom["components"] if top.get("purl") == where for y in top.get("components", [])) \
        or any(p["name"] == "r09:open-part-version" and p["value"].startswith(part + ",")
               for top in sbom["components"] if top.get("purl") == where for p in top.get("properties", []))


def notice_problems(record, text):
    """The notice has one row for each entry that is open, with its state, and none for an entry that does not apply."""
    out = []
    for x in record["advisories"].get("copies", {"open": []})["open"]:
        rows = [[c.strip() for c in line.strip("|").split(" | ")] for line in text.split("\n")
                if line.startswith("| ") and x["id"] in line]
        if x["verdict"] == "DOES_NOT_APPLY":
            wanted = []
        else:
            wanted = [[x["component"].split("/", 1)[1].split("@")[0], x["part"], ", ".join([x["id"]] + x["aliases"]),
                       STATES[x["verdict"]], x["reachedBy"], x["conditionBeforeUse"]]]
        if rows != wanted:
            out.append(x["id"])
    return out


def copies_problems(name, record, sbom):
    """The libraries copied into the wheels: what was asked, one entry for each fault, and the marks in the SBOM."""
    c = record["advisories"]["copies"]
    if type(c) is not dict or set(c) != {"asked", "checkedAt", "open", "sources"} or not filled(c["checkedAt"]) \
            or any(type(c[k]) is not list or not c[k] for k in ("asked", "open", "sources")) \
            or not all(filled(x) for x in c["sources"]):
        return ["copies parts"]
    out = []
    if when(c["checkedAt"]) < when(record["pinnedAt"]):
        out.append("advisories before the pin")
    asked = {}
    for a in c["asked"]:
        if type(a) is not dict or set(a) - {"note"} != {"askedAs", "component", "notices", "part"} \
                or type(a["notices"]) is not list or not all(filled(a[k]) for k in ("askedAs", "component", "part")):
            return out + ["copies asked"]
        asked[a["part"], a["component"]] = set(a["notices"])
        if a.get("note") != (None if a["notices"] else NOTES.get(a["part"], NO_NOTICE)):
            out.append("copies note")
    if asked != ASKED_COPIES[name] or len(asked) != len(c["asked"]):
        out.append("copies asked")
    named, marks = [], set()
    for x in c["open"]:
        wrong = entry_problems(name, record, x, ENTRY | {"aliases", "part"})
        out += wrong
        if "advisory entry" in wrong:
            continue
        if type(x["aliases"]) is not list or not all(filled(i) for i in x["aliases"]):
            out.append("advisory entry")
            continue
        place = (x["part"], x["component"])
        by_reading = x["id"] in READ_COPIES.get(place, set())
        if x["id"] not in asked.get(place, set()) and not by_reading:
            out.append("advisory component")
        if set(x["aliases"]) != ALIASES.get(x["id"]):
            out.append("advisory names")
        if x["reason"].endswith(FROM_MEMORY) != by_reading:
            out.append("advisory from memory")
        named += [(i, x["part"], x["component"]) for i in [x["id"]] + x["aliases"]]
        if x["verdict"] != "DOES_NOT_APPLY":
            marks.add((x["component"], x["part"], x["id"], x["verdict"]))
    if len(named) != len(set(named)):
        out.append("advisory component")
    if not {(i, part, where) for named_by in (ASKED_COPIES[name], READ_COPIES)
            for (part, where), ids in named_by.items() for i in ids} <= set(named):
        out.append("advisory left out")
    if any(not in_sbom(part, where, sbom) for part, where in ASKED_COPIES[name]):
        out.append("copy not in the sbom")
    found = set()
    for top in sbom["components"]:
        for y in [top] + top.get("components", []):
            for p in y.get("properties", []):
                if p["name"] == "r09:advisories":
                    part = p["value"].split(": ")[0] if y is top else "%s %s" % (y["name"], y.get("version"))
                    found |= {(top["purl"], part) + m
                              for m in re.findall(r"([A-Z][\w-]+) (APPLIES|NOT_RULED_OUT)", p["value"])}
    if found != marks:
        out.append("advisory marks")
    return out


def advisory_problems(name, record, sbom):
    """The advisory check: what was asked, what the answer names, and what the check cannot see."""
    a = record["advisories"]
    more = {"copies"} if ASKED_COPIES[name] else set()
    if set(a) != {"checkedAt", "result", "sources"} | more \
            or not filled(a["checkedAt"]) or type(a["sources"]) is not list \
            or not a["sources"] or not all(filled(x) for x in a["sources"]):
        return ["advisories parts"]
    r = a["result"]
    if type(r) is not dict or set(r) != {"asked", "notSeen", "open"} or type(r["open"]) is not list \
            or type(r["notSeen"]) is not list or not r["notSeen"] or not all(filled(x) for x in r["notSeen"]):
        return ["advisories result"]
    out = []
    if when(a["checkedAt"]) < when(record["pinnedAt"]):
        out.append("advisories before the pin")
    asked = asked_groups(name, sbom)
    if r["asked"] != ASKED[name] or {g: len(set(p)) for g, p in asked.items()} != ASKED[name]:
        out.append("advisories asked")
    known = {p for some in asked.values() for p in some}
    seen = set()
    for x in r["open"]:
        wrong = entry_problems(name, record, x, ENTRY)
        out += wrong
        if "advisory entry" in wrong:
            continue
        if x["component"] not in known or (x["id"], x["component"]) in seen:
            out.append("advisory component")
        seen.add((x["id"], x["component"]))
    if not OPEN_ADVISORIES[name] <= seen:
        out.append("advisory left out")
    return out + (copies_problems(name, record, sbom) if more else [])


def problems(name, record, sbom):
    out = []
    module, version = MODULES[name]
    if (record["moduleId"], record["version"], record["role"]) != (module, version, "BASELINE"):
        out.append("identity")
    if record["selectable"] is not False or record["evidenceState"] != "PACKET_PUBLISHED":
        out.append("state")
    if record["platform"] != "linux/amd64":
        out.append("platform")
    if bad_digests(record):
        out.append("digest form anywhere")
    if record["mirror"] != MIRROR:
        out.append("mirror state")
    if type(record["signatures"]) is not str or not record["signatures"].startswith("not verified"):
        out.append("signatures")
    everything = json.dumps([record, sbom])
    if "[OPEN" in everything or "READY" in everything:
        out.append("open mark or READY")

    # The record's entries.
    closure = record["closure"]
    kinds = {}
    for a in closure:
        kinds[a.get("kind")] = kinds.get(a.get("kind"), 0) + 1
        if any(type(a.get(k)) is not str or not a[k].strip() for k in ENTRY_TEXT) or type(a.get("size")) is not int \
                or a["size"] < 1 or not a["licence"]["expression"].strip() or not a["licence"]["basis"].strip():
            out.append("entry field")
            continue
        if not HEX64.fullmatch(a["sha256"]) or a["plannedMirrorObject"] != "sha256/" + a["sha256"]:
            out.append("digest form")
        if a["kind"] == "wheel" and not a["fileName"].endswith(".whl"):
            out.append("not a wheel")
        if any(r["met"] is not True for r in a.get("requires", [])):
            out.append("requirement not met")
    if kinds != KINDS[name]:
        out.append("artifact kinds")
    if [a["fileName"] for a in closure].count(ROOTS[name]) != 1:
        out.append("root artifact")
    digests = [a["sha256"] for a in closure]
    if len(digests) != len(DIGESTS[name]) or set(digests) != DIGESTS[name]:
        out.append("record digests")

    # The SBOM: its top level is the record, both ways. What is inside an artifact is nested under it.
    if (sbom["bomFormat"], sbom["specVersion"], sbom["metadata"]["component"]["name"]) != ("CycloneDX", "1.6", module):
        out.append("sbom identity")
    top = sbom["components"]
    hashes = [h["content"] for c in top for h in c.get("hashes", []) if h["alg"] == "SHA-256"]
    if len(hashes) != len(top) or len(hashes) != len(DIGESTS[name]) or set(hashes) != DIGESTS[name]:
        out.append("sbom digests")
    if any([h["content"] for h in c.get("hashes", [])] != [c["bom-ref"]] for c in top):
        out.append("sbom hash")
    rows = {a["sha256"]: (a["fileName"], a["version"], [{"expression": a["licence"]["expression"]}]) for a in closure}
    if any(rows.get(c["bom-ref"]) != (c["name"], c["version"], c.get("licenses")) for c in top):
        out.append("sbom rows")
    if any(not (c.get("licenses") or [{}])[0].get("expression", "").strip() for c in every_component(top)):
        out.append("component without a licence")
    refs = [c["bom-ref"] for c in every_component(top)]
    if len(refs) != len(set(refs)):
        out.append("sbom reference used twice")

    if name == "opa":
        binary = record["image"]["binary"]
        asset = [a["sha256"] for a in closure if a["kind"] == "release-asset"]
        if binary["sha256"] != OPA_BINARY or asset != [OPA_BINARY] or binary["equalsReleaseAsset"] is not True:
            out.append("image binary")
        image = record["image"]
        if (image["installUnit"], image["linuxAmd64"], image["layers"]) != (
                "sha256:" + INDEX, "sha256:" + MANIFEST, ["sha256:" + x for x in LAYERS]) \
                or [[a["sha256"] for a in closure if a["kind"] == k] for k in ("oci-index", "oci-manifest",
                                                                               "oci-layer")] \
                != [[INDEX], [MANIFEST], LAYERS]:
            out.append("image block")
        if [(p["platform"], p["digest"]) for p in image["notPinned"]] != [("linux/arm64", "sha256:" + ARM64)] \
                or ARM64 in digests:
            out.append("unread platform pinned")
    else:
        lines = "".join("%s  %s\n" % (a["sha256"], a["fileName"]) for a in sorted(closure, key=lambda a: a["fileName"]))
        if hashlib.sha256(lines.encode("ascii")).hexdigest() != PRESIDIO_CLOSURE:
            out.append("closure digest")
        left_out = [x["name"] for x in record["requiredNotIncluded"]]
        rest = json.dumps([{k: v for k, v in record.items() if k != "requiredNotIncluded"}, sbom]).replace("-", "_")
        if left_out != [MODEL] or MODEL in rest:
            out.append("model")
        if any("sha256" in x for x in record["requiredNotIncluded"]):
            out.append("model digest")
        if {a["package"]: a["licence"]["expression"] for a in closure if a["package"] in EXPRESSIONS} != EXPRESSIONS:
            out.append("named expression")
        every = [x for a in closure for x in a["licence"]["open"]]
        if any(set(x) != OPEN_FIELDS or not all(filled(v) for v in x.values()) for x in every):
            out.append("open fields")
        classes = [[x.get("class") for x in a["licence"]["open"]] for a in closure]
        counts = [{k: c.count(k) for k in OPEN_PARTS} for c in classes]
        if counts != [a["licence"]["openCount"] for a in closure] or any(set(c) - set(OPEN_PARTS) for c in classes):
            out.append("open count")
        if {k: sum(c[k] for c in counts) for k in OPEN_PARTS} != OPEN_PARTS:
            out.append("open total")
        names = {a["package"] for a in closure}
        if not set(record["networkCapable"]) <= names or "presidio-anonymizer" in names:
            out.append("package lists")
    return out + advisory_problems(name, record, sbom) + quarantine_problems(record)


OPEN_PARTS_OF_AN_ENTRY = {"checkedBy": CHECKED_BY, "conditionBeforeUse": "x", "reachedBy": "x"}


class SafetyDossiersTest(unittest.TestCase):
    def spoiled(self, name, expected, change):
        record, sbom = copy.deepcopy(load(name))
        change(record, sbom)
        self.assertIn(expected, problems(name, record, sbom), name)

    def test_committed_files(self):
        for name in MODULES:
            self.assertEqual(problems(name, *load(name)), [], name)

    def test_file_form(self):
        for name in MODULES:
            for file in ("PROVIDER.json", "SBOM.cdx.json", "NOTICE.md"):
                raw = (ADOPTION / name / file).read_bytes()
                text = raw.decode("utf-8")
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf") or b"\r" in raw or "[OPEN" in text, file)
                self.assertTrue(text.endswith("\n") and not text.endswith("\n\n"), file)
                if file.endswith(".json"):
                    self.assertEqual(text, json.dumps(json.loads(text), indent=1, sort_keys=True) + "\n", file)

    def test_notice_names_every_artifact(self):
        for name in MODULES:
            text = (ADOPTION / name / "NOTICE.md").read_text(encoding="utf-8")
            for a in load(name)[0]["closure"]:
                self.assertIn("| %s | %s |" % (a["fileName"], a["licence"]["expression"]), text)
            self.assertEqual(notice_problems(load(name)[0], text), [], name)

    def test_spoiled_notice(self):
        text = (ADOPTION / "presidio-analyzer" / "NOTICE.md").read_text(encoding="utf-8")
        record = load("presidio-analyzer")[0]
        for ident, _ in MAY_APPLY["presidio-analyzer"]:
            line = [x for x in text.split("\n") if x.startswith("| ") and ident in x][0]
            for new in ("", line + "\n" + line, line.replace(" | applies | ", " | does not apply | ")
                        .replace(" | cannot be ruled out | ", " | does not apply | ")):
                with self.subTest(ident=ident):
                    self.assertEqual(notice_problems(record, text.replace(line, new)), [ident])

    def test_exemption_with_a_reason_passes(self):
        for name in MODULES:
            record, sbom = copy.deepcopy(load(name))
            record["quarantine"]["exemption"].update(used=True, reason="advisory named here")
            record["closure"][0]["uploadTime"] = record["pinnedAt"]
            self.assertEqual(problems(name, record, sbom), [], name)

    def test_spoiled_quarantine(self):
        def exemption(**values):
            return lambda record, sbom: record["quarantine"]["exemption"].update(values)

        def days(value):
            return lambda record, sbom: record["quarantine"].update(minimumDays=value)

        def young(record, sbom):
            record["closure"][-1]["uploadTime"] = record["pinnedAt"]

        for name in MODULES:
            for expected, change in (
                    ("exemption used", exemption(used="false")), ("exemption used", exemption(used=0)),
                    ("exemption kind", exemption(kind="OTHER")), ("exemption reason", exemption(used=True)),
                    ("exemption reason", exemption(used=True, reason=7)),
                    ("exemption reason", exemption(used=True, reason="  ")), ("quarantine days", days(6)),
                    ("quarantine days", days(True)), ("quarantine days", days("7")), ("under age", young),
                    ("quarantine source", lambda record, sbom: record["quarantine"].update(decisionRef="x"))):
                with self.subTest(name=name, expected=expected):
                    self.spoiled(name, expected, change)

    def test_spoiled_artifacts(self):
        def longer(record, sbom):
            a = record["closure"][0]
            for c in sbom["components"]:
                if c["bom-ref"] == a["sha256"]:
                    c["bom-ref"] = c["hashes"][0]["content"] = a["sha256"] + "0"
            a["sha256"] += "0"
            a["plannedMirrorObject"] += "0"

        def no_root(record, sbom):
            root = [a for a in record["closure"] if a["fileName"] in ROOTS.values()][0]
            record["closure"].remove(root)
            sbom["components"] = [c for c in sbom["components"] if c["bom-ref"] != root["sha256"]]

        def extra_component(record, sbom):
            c = copy.deepcopy(sbom["components"][0])
            c["bom-ref"] = c["hashes"][0]["content"] = "0" * 64
            sbom["components"].append(c)

        def lost_component(record, sbom):
            del sbom["components"][0]

        def other_licence(record, sbom):
            record["closure"][0]["licence"]["expression"] = "Zlib"

        def swapped_hashes(record, sbom):
            one, two = sbom["components"][:2]
            one["hashes"], two["hashes"] = two["hashes"], one["hashes"]

        def platform(record, sbom):
            record["platform"] = "linux/arm64"

        def licence_file(record, sbom):
            record["closure"][0]["licence"]["files"] = [{"member": "LICENSE", "sha256": "0" * 65, "size": 1}]

        def no_licence(record, sbom):
            sbom["components"][0]["licenses"] = []

        def selectable(record, sbom):
            record["selectable"] = True

        def mirrored(record, sbom):
            record["mirror"]["state"] = "DONE"

        def signed(record, sbom):
            record["signatures"] = "verified"

        def mark(record, sbom):
            record["signatures"] = "[OPEN H0]"

        for name in MODULES:
            for expected, change in (
                    ("digest form", longer), ("record digests", longer), ("sbom digests", longer),
                    ("root artifact", no_root), ("record digests", no_root), ("sbom digests", extra_component),
                    ("sbom rows", extra_component), ("sbom digests", lost_component), ("sbom rows", other_licence),
                    ("component without a licence", no_licence), ("state", selectable), ("mirror state", mirrored),
                    ("signatures", signed), ("open mark or READY", mark), ("sbom hash", swapped_hashes),
                    ("platform", platform), ("digest form anywhere", licence_file),
                    ("digest form anywhere", longer)):
                with self.subTest(name=name, expected=expected, change=change.__name__):
                    self.spoiled(name, expected, change)

    def test_spoiled_advisories(self):
        def member(**values):
            return lambda record, sbom: record["advisories"].update(values)

        def result(**values):
            return lambda record, sbom: record["advisories"]["result"].update(values)

        def entry(**values):
            def change(record, sbom):
                purls = [c.get("purl", "") for c in sbom["components"]]
                purl = [p for p in purls if p.startswith(("pkg:golang/", "pkg:pypi/"))][0]
                x = {"component": purl, "id": "EXAMPLE-1", "reason": "the affected part is not here",
                     "verdict": "DOES_NOT_APPLY"}
                record["advisories"]["result"]["open"].append(dict(x, **values))
            return change

        def twice(record, sbom):
            entry()(record, sbom)
            record["advisories"]["result"]["open"] *= 2

        for name in MODULES:
            record, sbom = copy.deepcopy(load(name))
            entry()(record, sbom)
            self.assertEqual(problems(name, record, sbom), [], name)
            for expected, change in (
                    ("advisories result", member(result="")), ("advisories result", member(result={})),
                    ("advisories parts", member(sources=[])), ("advisories parts", member(checkedAt=" ")),
                    ("advisories parts", member(note="more")), ("advisories result", result(notSeen=[])),
                    ("advisories result", result(open="none")), ("advisories asked", result(asked={"Go": 1})),
                    ("advisories before the pin", member(checkedAt="2026-12-23T00:00:00Z")),
                    ("advisory entry", entry(reason=" ")), ("advisory entry", entry(verdict="no")),
                    ("advisory entry", entry(applies=False)), ("advisory entry", entry(verdict=False)),
                    ("advisory component", entry(component="pkg:golang/example.org/other@v1.0.0")),
                    ("advisory component", twice), ("advisory applies", entry(verdict="APPLIES")),
                    ("advisory applies", entry(verdict="NOT_RULED_OUT", **OPEN_PARTS_OF_AN_ENTRY))):
                with self.subTest(name=name, expected=expected):
                    self.spoiled(name, expected, change)

    def test_spoiled_copies(self):
        name = "presidio-analyzer"
        ids = [i for i, _ in MAY_APPLY[name]]
        unsure = "DEBIAN-CVE-2026-44842"

        def find(record, ident):
            return [x for x in record["advisories"]["copies"]["open"] if x["id"] == ident][0]

        def put(ident, **values):
            return lambda record, sbom: find(record, ident).update(values)

        def cut(ident, *keys):
            def change(record, sbom):
                for k in keys:
                    del find(record, ident)[k]
            return change

        def closed(ident):
            def change(record, sbom):
                cut(ident, *BEFORE_USE)(record, sbom)
                find(record, ident)["verdict"] = "DOES_NOT_APPLY"
            return change

        def further(**values):
            def change(record, sbom):
                x = dict(find(record, ids[0]), id="EXAMPLE-1", aliases=[], **values)
                record["advisories"]["copies"]["open"].append(x)
            return change

        def asked(start, **values):
            return lambda record, sbom: [a for a in record["advisories"]["copies"]["asked"]
                                         if a["part"].startswith(start)][0].update(values)

        def member(**values):
            return lambda record, sbom: record["advisories"]["copies"].update(values)

        def both(*changes):
            def change(record, sbom):
                for c in changes:
                    c(record, sbom)
            return change

        def no_mark(record, sbom):
            for c in every_component(sbom["components"]):
                c["properties"] = [p for p in c["properties"] if p["name"] != "r09:advisories"]

        def all_closed(record, sbom):
            for i in ids:
                closed(i)(record, sbom)

        def selectable(value):
            return lambda record, sbom: record.update(selectable=value)

        def gone(record, sbom):
            del record["advisories"]["copies"]

        def none_open(record, sbom):
            record["advisories"]["copies"]["open"] = []

        def no_part(part):
            def change(record, sbom):
                library, version = part.rsplit(" ", 1)
                for top in sbom["components"]:
                    top["components"] = [y for y in top.get("components", []) if y.get("version") != version
                                         or library.lower() not in y["name"].lower()]
                    top["properties"] = [p for p in top["properties"] if not p["value"].startswith(part + ",")]
            return change

        def one_name_less(ident):
            return lambda record, sbom: find(record, ident)["aliases"].pop()

        def one_name_more(ident):
            return lambda record, sbom: find(record, ident)["aliases"].append("EXAMPLE-2")

        mended, read = "GHSA-fh56-85cw-5pq6", "CVE-2019-20478"
        cases = [
            # a: only the four exact ids may be open.
            ("advisory applies", further()), ("advisory applies", further(verdict="NOT_RULED_OUT")),
            ("advisory applies", put(mended, verdict="APPLIES", **OPEN_PARTS_OF_AN_ENTRY)),
            ("advisory applies", put(ids[0], component=PYYAML)),
            # b: "cannot be ruled out" is a value of its own.
            ("advisory verdict", closed(unsure)), ("advisory verdict", put(unsure, verdict="APPLIES")),
            ("advisory verdict", put(ids[0], verdict="NOT_RULED_OUT")), ("advisory entry", put(unsure, applies=False)),
            ("advisory entry", put(unsure, verdict=False)), ("advisory entry", cut(unsure, "verdict")),
            # f: what the record says where the list named nothing.
            ("copies note", asked("ruamel", note=NO_NOTICE)), ("copies note", asked("click", note="no fault")),
            ("copies note", asked("ujson", note=NO_NOTICE)),
            # e: the entry found by reading keeps its words, and no other entry has them.
            ("advisory from memory", put(ids[0], reason=FROM_MEMORY)),
            ("advisory from memory", put(read, reason="It does not apply.")),
            ("advisory applies", put(read, verdict="APPLIES", **OPEN_PARTS_OF_AN_ENTRY)),
            ("advisory left out", lambda r, s: r["advisories"]["copies"]["open"].remove(find(r, read))),
            # the rest of the block
            ("copies asked", asked("click", notices=["EXAMPLE-1"])),
            ("copies asked", asked("ujson", part="ujson 5.13.0")),
            ("copies parts", member(open=[])), ("copies parts", member(sources=[])), ("advisories parts", gone),
            ("advisories before the pin", member(checkedAt="2026-12-23T00:00:00Z")),
            ("advisory left out", lambda r, s: r["advisories"]["copies"]["open"].remove(find(r, ids[0]))),
            ("advisory left out", put(mended, aliases=[])),
            ("advisory component", put(mended, aliases=["PYSEC-2026-1057"])),
            ("advisory component", put(mended, part="msgpack 1.1.0")), ("advisory entry", put(mended, aliases="x")),
            ("advisory marks", no_mark), ("advisory marks", all_closed)]
        cases += [("advisory names", one_name_more(i)) for i in ALIASES]
        cases += [("advisory names", one_name_less(i)) for i in ALIASES if ALIASES[i]]
        cases += [("copy not in the sbom", no_part(part)) for part, _ in ASKED_COPIES[name]]
        for i in ids:
            cases.append(("advisory verdict", closed(i)))
            # c: an open entry needs all three.
            for key in sorted(BEFORE_USE):
                cases += [("advisory before use", cut(i, key)), ("advisory before use", put(i, **{key: " "}))]
            cases.append(("advisory before use", put(i, checkedBy="a later packet")))
        # d: nothing in the entries makes a selectable record pass.
        for value in (True, 1, "false", None):
            cases += [("state", selectable(value)), ("advisory while selectable", selectable(value)),
                      ("state", both(all_closed, no_mark, selectable(value))),
                      ("state", both(none_open, selectable(value))),
                      ("state", both(gone, selectable(value)))]
        for number, (expected, change) in enumerate(cases):
            with self.subTest(number=number, expected=expected):
                self.spoiled(name, expected, change)
        self.spoiled("opa", "advisories parts", lambda r, s: r["advisories"].update(copies={}))

    def test_spoiled_opa(self):
        def other_platform(record, sbom):
            pin = [a for a in record["closure"] if a["kind"] == "oci-manifest"][0]
            digest = record["image"]["notPinned"][0]["digest"].split(":")[1]
            for c in sbom["components"]:
                if c["bom-ref"] == pin["sha256"]:
                    c["bom-ref"] = c["hashes"][0]["content"] = digest
            pin.update(sha256=digest, plannedMirrorObject="sha256/" + digest)

        self.spoiled("opa", "unread platform pinned", other_platform)
        self.spoiled("opa", "record digests", other_platform)

        def image(**values):
            return lambda record, sbom: record["image"].update(values)

        arm = "sha256:" + ARM64
        for expected, change in (
                ("image block", image(installUnit="sha256:" + "0" * 64)), ("image block", image(linuxAmd64=arm)),
                ("image block", image(installUnit="sha256:latest")), ("image block", image(layers=[])),
                ("digest form anywhere", image(installUnit="sha256:latest")), ("image block", other_platform),
                ("unread platform pinned", image(notPinned=[])),
                ("unread platform pinned", image(notPinned=[{"platform": "linux/arm64",
                                                             "digest": "sha256:" + "0" * 64}]))):
            with self.subTest(expected=expected):
                self.spoiled("opa", expected, change)
        self.spoiled("opa", "image binary", lambda r, s: r["image"]["binary"].update(sha256="0" * 64))

    def test_spoiled_presidio(self):
        def model_as_artifact(record, sbom):
            model = record["requiredNotIncluded"].pop()
            record["closure"].append(dict(record["closure"][0], fileName=model["name"], package=model["name"]))

        def sdist(record, sbom):
            record["closure"][0]["fileName"] = "presidio_analyzer-2.2.366.tar.gz"

        def model_elsewhere(record, sbom):
            record["advisories"]["result"]["notSeen"].append("the model en-core-web-lg")

        def cut_expression(record, sbom):
            for a in record["closure"]:
                if a["package"] == "numpy":
                    a["licence"]["expression"] = "BSD-3-Clause"
            for c in sbom["components"]:
                if c["name"].startswith("numpy-"):
                    c["licenses"] = [{"expression": "BSD-3-Clause"}]

        def advisory_gone(record, sbom):
            del record["advisories"]["result"]["open"][0]

        def advisory_renamed(record, sbom):
            record["advisories"]["result"]["open"][0]["id"] = "RUSTSEC-2026-0001"

        def with_open(record):
            return [a["licence"]["open"] for a in record["closure"] if a["licence"]["open"]][0]

        def open_entry_gone(record, sbom):
            del with_open(record)[0]

        def open_class_changed(record, sbom):
            x = with_open(record)[0]
            x["class"] = "TRACE" if x["class"] == "CODE" else "CODE"

        def open_fields_cut(record, sbom):
            x = with_open(record)[0]
            with_open(record)[0] = {"class": x["class"]}

        def open_field(key, value):
            return lambda record, sbom: with_open(record)[0].update({key: value})

        self.spoiled("presidio-analyzer", "open fields", open_fields_cut)
        for key in sorted(OPEN_FIELDS) + ["note"]:
            with self.subTest(expected="open fields", key=key):
                self.spoiled("presidio-analyzer", "open fields", open_field(key, " "))
        for expected in ("open count", "open total"):
            for change in (open_entry_gone, open_class_changed):
                with self.subTest(expected=expected, change=change.__name__):
                    self.spoiled("presidio-analyzer", expected, change)
        self.spoiled("presidio-analyzer", "named expression", cut_expression)
        self.spoiled("presidio-analyzer", "advisory left out", advisory_gone)
        self.spoiled("presidio-analyzer", "advisory left out", advisory_renamed)
        self.spoiled("presidio-analyzer", "model", model_as_artifact)
        self.spoiled("presidio-analyzer", "model", model_elsewhere)
        self.spoiled("presidio-analyzer", "not a wheel", sdist)
        self.spoiled("presidio-analyzer", "closure digest", sdist)


if __name__ == "__main__":
    unittest.main()
