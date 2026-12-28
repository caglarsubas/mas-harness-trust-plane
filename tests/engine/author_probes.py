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
from planeon_trust.common.engine_bundle import FORBIDDEN, EngineBundleError, _archive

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
ALLOW, DENY = ({"allowed": allowed, "reasonCode": reason, "obligations": [], "ttlSeconds": 0} for allowed, reason in ((True, "ALLOW"), (False, "DEFAULT_DENY")))
RULES = f"package planeon.authz\n\ndefault decision := {json.dumps(DENY)}\n\n"
VIEW = f"decision := {json.dumps(ALLOW)} if input.action == \"view\"\n"


def content(name: str, address: str, bundle: str) -> tuple[bytes, str]:
    """data.json and the one module of a probe."""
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
        return shown
    finally:
        engine.stop()
        counter.close()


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
        "changingAndNotRefused": [name for name in changing if FORBIDDEN.search(f"{name}(") is None],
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
