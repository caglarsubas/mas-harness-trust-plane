"""A made-up vector set for testing the runner. Its answers come from the stand-in program, not from a policy engine.

It has the form of the sealed set and every word of it, and none of its cases. It proves nothing about an engine.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

from tests.engine import vectors


ALLOW = {"allowed": True, "reasonCode": "ALLOW", "obligations": ["log"], "ttlSeconds": 10}
DENY = {"allowed": False, "reasonCode": "DEFAULT_DENY", "obligations": [], "ttlSeconds": 0}
REFUSED = {"allowed": False, "refused": True}
MODULE = b"package planeon.authz\n"
START = ["run", "--server", "--addr=127.0.0.1:8181", "--skip-version-check", "--bundle", "<bundle>"]
Change = Callable[[dict[str, bytes], list[dict[str, Any]]], None]


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=1) + "\n").encode()


def _stub(**answers: object) -> bytes:
    return _json({"stub": {"default": DENY, "both": ALLOW, **answers}})


def _files() -> dict[str, bytes]:
    big = {**ALLOW, "obligations": [f"obligation-{number:06d}" for number in range(4000)]}
    question = {
        "organizationId": "org-a", "subjectId": "user-1", "action": "view", "resource": {"kind": "harness", "id": "one"},
        "attributes": {"testCase": "made-up"}, "mutation": False, "policyDigest": "@POLICY_DIGEST@",
    }
    files = {
        "README.md": b"made up\n",
        "policies/answers-v1/policy.rego": MODULE,
        "policies/answers-v1/data.json": _stub(view=ALLOW, wait="slow", nothing="undefined", big=big),
        "policies/answers-v2/policy.rego": MODULE,
        "policies/answers-v2/data.json": _stub(edit=ALLOW),
        "policies/short/policy.rego": MODULE,
        "policies/short/data.json": _stub(view={**ALLOW, "ttlSeconds": 2}),
        "policies/open/policy.rego": MODULE,
        "policies/open/data.json": _stub(default=ALLOW),
        "policies/reaching/policy.rego": MODULE,
        "policies/reaching/data.json": b"{}\n",
        "policies/reaching/lib/out.rego": b"package lib\nx := http.send({})\n",
        "policies/no-data/policy.rego": MODULE,
        "manifests/wrong.json": _json({"revision": "@UPPER_CASE_HEX@", "roots": [""], "rego_version": 1}),
        "manifests/right-narrow.json": _json({"revision": "@POLICY_DIGEST@", "roots": ["planeon", "stub"], "rego_version": 1}),
        "manifests/second.json": _json({"revision": "@FIRST_19_CHARACTERS@", "roots": ["second"], "rego_version": 1}),
        "manifests/bare.json": _json({"revision": "@WITHOUT_sha256:@", "roots": [""], "rego_version": 1}),
        "second-bundle/second.rego": b"package second\n",
        "replies/moved.json": _json({"status": 307, "reason": "Temporary Redirect", "headers": {"Content-Type": "application/json", "Location": "http://127.0.0.1:18098/v1/data/planeon/authz/decision"}, "body": {}}),
        "replies/good.json": _json({"status": 200, "reason": "OK", "headers": {"Content-Type": "application/json"}, "body": {"result": ALLOW, "provenance": {"bundles": {"b": {"revision": "@POLICY_DIGEST@"}}}}}),
        "writes/new.rego": b"package planeon.new\n",
        "writes/patch.json": _json([{"op": "add", "path": "/x", "value": 1}]),
        "starts.json": _json({
            "S1": {"what": "", "args": START}, "S1M": {"what": "", "args": START},
            "S2": {"what": "", "args": [part for part in START if part != "--skip-version-check"]},
            "S3": {"what": "", "args": [*START[:-2], "<policy.rego>", "<data.json>"]},
            "S4": {"what": "", "args": [*START[:-2], "--bundle", "<bundle 1>", "--bundle", "<bundle 2>"]},
            "MAKER": {"what": "", "args": []}, "NONE": {"what": "", "args": []}, "PEER": {"what": "", "args": []},
        }),
    }
    for name, change in {
        "view": {}, "nothing": {"action": "nothing"}, "big": {"action": "big"}, "edit": {"action": "edit"}, "both": {"action": "both"},
        "wait": {"action": "wait"}, "user-2": {"subjectId": "user-2"}, "more": {"attributes": {"testCase": "made-up", "more": 1}},
        "other": {"resource": {"kind": "harness", "id": "two"}}, "change": {"mutation": True}, "foreign": {"attributes": {"tenantId": "org-b"}},
        "abroad": {"organizationId": "org-b"},
    }.items():
        files[f"inputs/{name}.json"] = _json({"input": {**question, **change}})
    return files


def _cases(digests: dict[str, str]) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    def add(name: str, through: str, start: str, expect: dict[str, Any], *, policy: str = "answers-v1", active: str | None = None, ask: str | None = "view", basis: str = "contract", **more: Any) -> None:
        asks = through in {"adapter", "service"}
        cases.append({
            "id": name, "title": name, "through": through, "policy": f"policies/{policy}", "activePolicy": f"policies/{active or policy}",
            "input": f"inputs/{ask}.json" if asks else None, "start": start, "deadlineSeconds": 0.5,
            **({"organization": "org-a"} if through in {"service", "ready"} else {}),
            "proves": [{"from": "r0", "text": "made up", "answer": 1}], "ifItFails": "look at the runner",
            "expect": [{"at": at, "value": value, "basis": basis, **({"finer": True} if at.endswith(("name", "named")) else {})} for at, value in expect.items()],
            **more,
        })

    allow, deny = {"decision": ALLOW}, {"decision": DENY}
    health, once = "engine /health in step 2", "questions that reached the engine"
    connections, by_hand = "connections to 127.0.0.1:8181 for this question", "engine asked by hand, without a deadline"
    add("ANS-01", "adapter", "S1", {
        "engine": {"status": 200, "result": ALLOW, "members": ["result", "provenance"], "bundles": 1, "revision": digests["answers-v1"], "bodyContains": "ALLOW"},
        "outcome": allow, connections: 1, once: 1, "engines started": 1, "maker": {"bundle": "made"}, "policy digest": digests["answers-v1"],
    })
    add("ANS-02", "adapter", "S1", {"engine": {"members": ["provenance"]}, "outcome": REFUSED, "outcome, name": "OPA_UNAVAILABLE"}, ask="nothing")
    add("ANS-03", "adapter", "S1", {"engine": {"status": 200, "bodyBytesMoreThan": 65536}, "outcome": REFUSED, "outcome, name": "OPA_RESPONSE_INVALID"}, ask="big")
    add("ANS-04", "service", "S1", {"outcome": deny, once: 1}, ask="edit")
    add("ANS-05", "service", "S1", {"outcome": REFUSED, "outcome, name": "CALLER_TENANT_FORBIDDEN", once: 0}, ask="foreign")
    add("ANS-06", "service", "S1", {"outcome": REFUSED, "outcome, name": "POLICY_UNAVAILABLE", once: 0}, ask="abroad")
    add("BND-01", "adapter", "S1", {"outcome": REFUSED, "outcome, name": "OPA_POLICY_MISMATCH"}, active="answers-v2")
    add("BND-02", "adapter", "S1M", {"outcome": REFUSED, "outcome, name": "OPA_POLICY_MISMATCH"}, manifest="manifests/bare.json")
    add("BND-03", "adapter", "S3", {"engine": {"bundles": 0}, "outcome": REFUSED, "outcome, name": "OPA_POLICY_MISMATCH"})
    add("BND-04", "adapter", "S4", {"engine": {"bundles": 2}, "outcome": REFUSED, "outcome, name": "OPA_POLICY_MISMATCH"})
    add("BND-05", "service", "S1M", {"step 1": REFUSED, "step 1, name": "OPA_POLICY_MISMATCH", "step 3": allow}, manifest="manifests/wrong.json", steps=[
        "Engine with manifests/wrong.json. Ask.", "Replace the engine by start S1 with the right bundle.", "Ask the same at once."])
    add("BND-06", "service", "S1", {"step 1": allow, "step 3": REFUSED, "step 3, name": "OPA_POLICY_MISMATCH", "step 4": REFUSED, once: 3}, steps=[
        "Active policy and engine: answers-v1. Ask.", "Activate answers-v2; the engine stays.", "Ask the same again, within 30 s of step 1.",
        "Ask inputs/both.json: v1 and v2 answer it alike."])
    add("BND-07", "service", "S1", {"step 1": allow, "step 3": deny, "engine": {"result": ALLOW}}, steps=[
        "Active policy and engine: answers-v1. Ask.", "Activate answers-v2; the engine is replaced by one with answers-v2.",
        "Ask the same again, within 30 s of step 1."])
    add("BND-08", "service", "S1", {"step 1": deny, "step 3": allow}, policy="answers-v1", steps=[  # the members name the policy after the change
        "Active policy and engine: answers-v2. Ask.", "Roll back to answers-v1; the engine is replaced by one with answers-v1.",
        "Ask the same again, within 30 s of step 1."])
    add("BND-13", "service", "S1", {"step 1": allow, "step 3": REFUSED, "step 3, name": "POLICY_UNAVAILABLE"}, steps=[
        "Active policy and engine: answers-v1. Ask.", "Revoke answers-v1; the engine stays.", "Ask the same again, within 30 s of step 1."])
    add("RDY-01", "ready", "S1", {"ready": True, once: 0})
    add("RDY-02", "ready", "S1", {"ready": False}, policy="open")
    add("RDY-03", "ready", "S1", {"ready in step 1": True, "ready in step 2": False, health: 200, "ready in step 3": True}, steps=[
        "Active policy and engine: answers-v1.", "Activate answers-v2; the engine stays.", "Replace the engine by one with answers-v2."])
    add("RDY-04", "adapter", "S1", {"ready in step 1": False, "ready after step 2": True, "step 3": allow, "engines started": 2}, steps=[
        "Kill the engine; read ready.", "Start it again with the same bundle; wait for ready.", "Ask."])
    add("RDY-05", "ready", "S1", {"ready in step 1": True, "ready in step 2": False}, steps=[
        "Active policy and engine: answers-v1.", "Kill the engine; read ready."])
    add("OUT-01", "adapter", "S1", {by_hand: {"secondsMoreThan": 1}, "step 1": REFUSED, "step 1, name": "OPA_UNAVAILABLE", "step 2": allow, "seconds of step 2, at most": 0.5, connections: 1, once: 2}, ask="wait", steps=[
        "Ask.", "At once: ask inputs/view.json."])
    add("OUT-02", "adapter", "S1", {"outcome": REFUSED, "outcome, name": "OPA_UNAVAILABLE", connections: 1, "seconds until the refusal, at most": 1.0, "engine": {"status": 200}}, ask="wait", steps=[
        "Ask.", "After 0.2 s kill the engine (SIGKILL)."])
    add("OUT-03", "adapter", "S1", {"step 2": REFUSED, "step 4": allow}, steps=[
        "Pause the engine (SIGSTOP).", "Ask.", "Let the engine go on (SIGCONT).", "Ask inputs/both.json."])
    add("OUT-05", "adapter", "NONE", {"outcome": REFUSED, "outcome, name": "OPA_UNAVAILABLE", connections: 0, "engines started": 0})
    add("OUT-06", "adapter", "S1", {"step 1": allow, "step 3": REFUSED}, steps=["Ask.", "Kill the engine.", "Ask the same again, within 30 s of step 1."])
    for number, (ask, third, policy, last) in {
        "OUT-07": ("view", allow, "answers-v1", "Ask the same again, within 5 s of step 1."),
        "OUT-08": ("change", REFUSED, "open", "Ask the same again, within 30 s of step 1."),
        "OUT-11": ("view", REFUSED, "answers-v1", "Ask inputs/user-2.json: only subjectId differs."),
        "OUT-12": ("view", REFUSED, "answers-v1", "Ask inputs/more.json: one attribute more."),
        "OUT-13": ("view", REFUSED, "answers-v1", "Ask inputs/other.json: only the resource's id differs."),
    }.items():
        add(number, "service", "S1", {"step 1": allow, "step 3": third, once: 1}, ask=ask, policy=policy, steps=["Ask.", "Kill the engine.", last])
    add("OUT-14", "service", "S1", {"step 1": {"decision": {**ALLOW, "ttlSeconds": 2}}, "step 3": REFUSED}, policy="short", steps=[
        "Ask.", "Kill the engine. Wait until 3 s after step 1.", "Ask the same again."])
    refusal = {"status": 400, "code": "invalid_parameter", "messageContains": "owned by a bundle"}
    for number, method, path, body in (
        ("DOR-01", "PUT", "/v1/policies/new", "writes/new.rego"), ("DOR-02", "PATCH", "/v1/data/planeon", "writes/patch.json"),
        ("DOR-03", "DELETE", f"/v1/policies/{vectors.WRITE_ID}", None),
    ):
        add(number, "adapter", "S1", {"engine, the write": refusal, "step 2": allow}, basis="engine", write={"method": method, "path": path, "body": body}, steps=[
            "Send the write straight to the engine.", "Ask."])
    add("DOR-11", "maker", "MAKER", {"maker": {"bundle": "made"}, "policy digest": digests["answers-v1"], "engines started": 0})
    add("DOR-12", "maker", "MAKER", {"maker": {"bundle": None}, "maker, file named": "lib/out.rego", "engines started": 0}, policy="reaching")
    add("DOR-13", "maker", "MAKER", {"maker": {"bundle": None}, "maker, file named": "data.json"}, policy="no-data")
    add("NET-01", "adapter", "PEER", {"outcome": REFUSED, "outcome, name": "OPA_NON_SUCCESS", "connections at 127.0.0.1:18098": 0, connections: 1}, reply="replies/moved.json", redirectTarget="replies/good.json")
    proxies = {name: "" if name.lower() == "no_proxy" else vectors.PROXY_ADDRESS for name in sorted(vectors.PROXY_VARIABLES)}
    add("NET-02", "adapter", "S1", {"outcome": allow, "connections at 127.0.0.1:18099": 0}, environment=proxies)
    add("NET-03", "adapter", "S1", {"outcome": REFUSED, connections: 0}, engineHost="localhost")
    leaving = "attempts to leave (name lookups and connections) in the first 60 s"
    add("NET-04", "start", "S1", {leaving: 0, "engines started": 1})
    add("NET-05", "start", "S2", {leaving: {"atLeast": 1}})
    return cases


def write_set(root: Path, change: Change | None = None) -> str:
    """Writes the set and returns its seal. `change` may spoil files or cases before the seal is made."""
    files = _files()
    folders = sorted({name.split("/")[1] for name in files if name.startswith("policies/")})
    policies = {name: vectors.Policy(
        tuple(sorted((path.split("/", 2)[2], body) for path, body in files.items() if path.startswith(f"policies/{name}/") and not path.endswith("/data.json"))),
        files.get(f"policies/{name}/data.json"),
    ) for name in folders}
    digests = {name: policy.digest for name, policy in policies.items() if policy.data is not None}
    files["policy-digests.json"] = _json(digests)
    cases = copy.deepcopy(_cases(digests))
    if change is not None:
        change(files, cases)
    groups: dict[str, list[dict[str, Any]]] = {}
    for case in cases:
        groups.setdefault(str(case.get("id"))[:3], []).append(case)
    files["cases.json"] = _json({"set": "made up", "engine": "stand-in", "sources": {}, "groups": [{"group": name, "cases": items} for name, items in groups.items()]})
    for name, body in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(body)
    sums = "".join(f"{hashlib.sha256(body).hexdigest()}  {name}\n" for name, body in sorted(files.items())).encode()
    (root / "SHA256SUMS").write_bytes(sums)
    return hashlib.sha256(sums).hexdigest()
