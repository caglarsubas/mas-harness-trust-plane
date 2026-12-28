"""Probes by the adapter's author. They run after the sealed set, in the same run, and are no part of the set.

They say nothing about the set's verdicts. Each policy here is one that our bundle maker refuses; it is packed past the
maker to show what the engine would have done with it. WANTED was written before the engine was ever started. The
maker's rule stays, however a probe ends: one that ends otherwise only shows how much depends on the rule.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from planeon_trust.common.canonical import canonical_json
from planeon_trust.common.engine_bundle import EngineBundleError, _archive

from tests.engine import run_opa_engine as runner, vectors


OTHER = "sha256:" + "0" * 64
MISMATCH = "OPA_POLICY_MISMATCH"
# "attempts" counts what reaches a listener on loopback; "none" proves something only if the control has "some".
WANTED: dict[str, dict[str, object]] = {
    "control: a plain http.send": {"maker": "refused", "starts": True, "attempts": "some", "right digest": "DENIED", "other digest": MISMATCH},
    "a comment between http and .send": {"maker": "refused", "starts": False, "attempts": "none"},
    "a schema annotation with an address": {"maker": "refused", "starts": True, "attempts": "none", "right digest": "ALLOWED", "other digest": MISMATCH},
    "another revision under the bundle's own name": {"maker": "refused", "starts": True, "attempts": "none", "other digest": MISMATCH},
    "another revision under another bundle's name": {"maker": "refused", "starts": True, "attempts": "none", "other digest": MISMATCH},
}
# The forms that the reader of review round 2 brought past the maker of that time. Each stands where a condition stands.
# ADDRESS becomes the listener's own, SHOWN is what a print would write into the engine's log.
SENT = '({"method": "get", "url": "ADDRESS"})'
SHOWN = "probe text 7c1"
_CALLED = {"maker": "refused", "starts": True, "attempts": "some", "right digest": "DENIED", "other digest": MISMATCH}
_REACHED = {"maker": "refused", "starts": True, "attempts": "none", "right digest": "ALLOWED", "other digest": MISMATCH}
_NOT_READ = {"maker": "refused", "starts": False, "attempts": "none"}
FORMS: dict[str, tuple[str, dict[str, object]]] = {
    "round 2: (http).send": (f"(http).send{SENT}.status_code == 200", _CALLED),
    'round 2: (http)["send"]': (f'(http)["send"]{SENT}.status_code == 200', _CALLED),
    "round 2: ( http ).send": (f"( http ).send{SENT}.status_code == 200", _CALLED),
    "round 2: ((http)).send": (f"((http)).send{SENT}.status_code == 200", _CALLED),
    "round 2: a comment inside the brackets": (f"(http # a comment\n\t).send{SENT}.status_code == 200", _CALLED),
    'round 2: a text with $"': (f'$"{{(http).send{SENT}.status_code}}" == "200"', _CALLED),
    "round 2: match_schema with an escape": ('json["match\\u005fschema"]({}, {"$ref": "ADDRESS"})[0]', _CALLED),
    "round 2: verify_schema with an escape": ('json["verify\\u005fschema"]({"$ref": "ADDRESS"})[0]', _CALLED),
    "round 2: (net).lookup_ip_addr": ('"127.0.0.1" in (net).lookup_ip_addr("127.0.0.1")', _REACHED),
    "round 2: (opa).runtime": ("is_object((opa).runtime())", _REACHED),
    "round 2: (print)": (f'(print)("{SHOWN}")', {**_REACHED, "printed": True}),
    'round 2: internal["print"]': (f'internal["print"]([{{"{SHOWN}"}}])', {**_REACHED, "printed": True}),
    "a dot behind a word of the language": (f"not.http.send{SENT}", _NOT_READ),
}
PACKAGES = {"round 2: package (system)": "package (system)", 'round 2: package["system"]': 'package["system"]'}
WANTED.update({name: wanted for name, (_, wanted) in FORMS.items()} | {name: _NOT_READ for name in PACKAGES})
ALLOW, DENY = ({"allowed": allowed, "reasonCode": reason, "obligations": [], "ttlSeconds": 0} for allowed, reason in ((True, "ALLOW"), (False, "DEFAULT_DENY")))
RULES = f"package planeon.authz\n\ndefault decision := {json.dumps(DENY)}\n\n"
VIEW = f"decision := {json.dumps(ALLOW)} if input.action == \"view\"\n"


def content(name: str, address: str, bundle: str) -> tuple[bytes, str]:
    """data.json and the one module of a probe."""
    if name in FORMS:
        return b"{}", f"{RULES}decision := {json.dumps(ALLOW)} if {{\n\t{FORMS[name][0].replace('ADDRESS', address)}\n}}\n"
    if name in PACKAGES:
        return b"{}", (RULES + VIEW).replace("package planeon.authz", PACKAGES[name])
    call = lambda send: f"{RULES}decision := {json.dumps(ALLOW)} if {{\n\t{send}({{\"method\": \"get\", \"url\": \"{address}\"}}).status_code == 200\n}}\n"
    revision = lambda place: json.dumps({"system": {"bundles": {place: {"manifest": {"revision": OTHER, "roots": [""]}}}}}).encode()
    return {
        "control: a plain http.send": (b"{}", call("http.send")),
        "a comment between http and .send": (b"{}", call("http # a comment\n\t.send")),
        "a schema annotation with an address": (b"{}", f"{RULES}# METADATA\n# scope: rule\n# schemas:\n#   - input: {{\"$ref\": \"{address}\"}}\n{VIEW}"),
        "another revision under the bundle's own name": (revision(bundle), RULES + VIEW),
        "another revision under another bundle's name": (revision("another"), RULES + VIEW),
    }[name]


def play(name: str, program: Sequence[str], folder: Path) -> dict[str, Any]:
    counter, engine, bundle = runner.LeaveCounter(), runner.Engine(program, folder), folder / "bundle.tar.gz"
    try:
        data, module = content(name, f"http://127.0.0.1:{counter.proxy.port}/", str(bundle))
        policy = vectors.Policy((("policy.rego", module.encode()),), data)
        shown: dict[str, Any] = {"maker": "made", "starts": True}
        try:
            runner.bundle_of(policy)
        except EngineBundleError:
            shown["maker"] = "refused"
        manifest = canonical_json({"revision": policy.digest, "rego_version": 1, "roots": [""]})
        bundle.write_bytes(_archive([(".manifest", manifest), ("data.json", data), *policy.modules]))
        try:
            engine.start_with(runner.chart_start_line(bundle), environment=counter.environment())
        except runner.RunRefused:
            if not engine.starts:  # something else is in the way, and the engine was not even tried
                raise
            shown.update(starts=False, log=engine.log().read_bytes()[-2000:].decode("utf-8", "replace"))
        else:
            session = runner.Session()
            for word, digest in (("right digest", policy.digest), ("other digest", OTHER)):
                question = {"organizationId": "acme.one", "subjectId": "user-1", "action": "view", "resource": {"kind": "harness", "id": "one"}, "attributes": {}, "mutation": False}
                answer = session.ask({**question, "policyDigest": digest}, digest)
                shown[word] = answer.get("refused") or ("ALLOWED" if answer["allowed"] else "DENIED")
            shown["exchanges"] = session.record
        time.sleep(0.1)
        shown["count"] = counter.count()
        shown["attempts"] = "some" if shown["count"] else "none"
        shown["printed"] = engine.starts > 0 and SHOWN.encode() in engine.log().read_bytes()
        return shown
    finally:
        engine.stop()
        counter.close()


def _maker_takes(code: str) -> bool:
    try:
        runner.bundle_of(vectors.Policy((("policy.rego", f"package planeon.authz\n\n{code}\n".encode()),), b"{}"))
    except EngineBundleError:
        return False
    return True


def built_ins(program: Sequence[str], folder: Path) -> dict[str, Any]:
    """The engine's own list of its functions, and which of those that answer differently from time to time our maker lets pass."""
    done = subprocess.run(
        [*program, "capabilities", "--current"], cwd=folder, stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
        env={"HOME": str(folder), "PATH": "/usr/bin:/bin"},
    )
    if done.returncode:
        raise ValueError(f"end code {done.returncode}: {done.stderr[-500:].decode('utf-8', 'replace')}")
    listed = json.loads(done.stdout)["builtins"]
    changing = sorted(item["name"] for item in listed if item.get("nondeterministic"))
    return {
        "names": sorted(item["name"] for item in listed), "changing": changing,
        "changingAndNotRefused": [name for name in changing if _maker_takes(f"x := {name}(1)")],
    }


def _guarded(action: Any, *arguments: Any) -> dict[str, Any]:
    with runner.new_folder() as folder:
        try:
            return action(*arguments, Path(folder))
        except (Exception, runner.RunRefused) as exc:
            return {"void": f"{type(exc).__name__}: {exc}"}


def write(out: Path, program: Sequence[str], engine: str) -> None:
    probes = {}
    for name, wanted in WANTED.items():
        shown = _guarded(play, name, program)
        probes[name] = {"wanted": wanted, "asWanted": all(shown.get(word) == value for word, value in wanted.items()), "shown": shown}
    document: Mapping[str, Any] = {
        "about": "probes by the adapter's author, no part of the sealed set and of its verdicts", "engine": engine,
        "wantedIn": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), "probes": probes, "builtIns": _guarded(built_ins, program),
    }
    out.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")
