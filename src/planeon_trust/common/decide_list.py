"""policy:decideList: one decision about one person for 1 to 129 rows, under one policy. No answer is kept."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .canonical import digest_bytes, digest_json
from .decision import OUTBOX_SCHEMA, SHORT_PERSON_ID
from .json_io import JsonContractError, load_json_bytes, require_object
from .opa import OpaClient, OpaDenied
from .policy import PolicyDenied, PolicyManager
from .storage import AtomicMemoryStore, StorageDenied


MAXIMUM_BODY_BYTES = 1_048_576
MAXIMUM_ROWS = 129
OWN_LIMIT_SECONDS = 4.0
KEPT_FOR_THE_ANSWER = 0.1
SHORTEST_QUESTION = 0.05
LONGEST_LIFE = 30
ACTIONS = frozenset({"knowledge.retrieval.search", "knowledge.retrieval.resolve", "knowledge.retrieval.confirm"})
SEARCH, CLASS, DOCUMENT = "knowledge.search", "knowledge.source-class", "knowledge.document"
MEMBERS = {SEARCH: {"kind"}, CLASS: {"kind", "attributes"}, DOCUMENT: {"kind", "id", "attributes"}}
CLASSIFICATIONS = frozenset({"PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"})
CONNECTORS = frozenset({"FILE", "HTTP", "POSTGRESQL", "EVENT"})
_NAME = re.compile("[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}")
_WORKLOAD = re.compile("workload\\.[0-9a-f]{64}")
_KEY = re.compile("[!-~]{32,512}")  # visible ASCII; a key that is sent twice is refused before it is compared
_TIME_LEFT = re.compile("[1-9][0-9]{0,5}")


class CallerUnknown(PermissionError):
    """One refusal for all: whoever calls does not learn what was wrong."""


class NoAnswer(RuntimeError):
    """There is no complete answer to this call. The text is one closed word for the log."""


def _published(value: object) -> bytes:
    """RFC 8785 for texts, lists and objects. canonical_json writes a letter outside ASCII as an escape and does not fit here."""
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _digest(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def short_person_id(organization_id: str, issuer: str, subject_id: str) -> str:
    return "person." + hashlib.sha256(_published([organization_id, issuer, subject_id])).hexdigest()


@dataclass(frozen=True, slots=True)
class KnownCaller:
    """The one program that may say for whom it asks. Provisional: a shared key stands where the cluster's token will stand."""

    workload_id: str
    key: str = field(repr=False)

    def __post_init__(self) -> None:
        if _WORKLOAD.fullmatch(self.workload_id) is None or _KEY.fullmatch(self.key) is None:
            raise ValueError("the caller's id or key has not the closed form")


@dataclass(frozen=True, slots=True)
class _Row:
    kind: str
    resource_id: str
    attributes: dict[str, object]
    question_digest: str


def _names(value: object, most: int) -> None:
    if not isinstance(value, list) or not 1 <= len(value) <= most or not all(isinstance(item, str) and _NAME.fullmatch(item) for item in value):
        raise JsonContractError("a list of names has not the closed form")
    if value != sorted(set(value)):
        raise JsonContractError("names stand in ascending order, each once")


def _row(raw: object) -> _Row:
    kind = raw.get("kind") if isinstance(raw, dict) else None
    if not isinstance(kind, str) or kind not in MEMBERS:
        raise JsonContractError("unknown row")
    row = require_object(raw, fields=MEMBERS[kind], label="row")
    attributes: dict[str, object] = {}
    if kind != SEARCH:
        attributes = require_object(row["attributes"], fields={"classification", "residency", "connectorKind", "readerGroups"}, label="attributes")
        for name, words in (("classification", CLASSIFICATIONS), ("connectorKind", CONNECTORS)):
            if not isinstance(attributes[name], str) or attributes[name] not in words:
                raise JsonContractError(f"{name} is outside the closed words")
        _names(attributes["residency"], 32)
        _names(attributes["readerGroups"], 16)
    resource_id = row["id"] if kind == DOCUMENT else _digest(_published(attributes))
    if not isinstance(resource_id, str) or not 1 <= len(resource_id) <= 200:
        raise JsonContractError("a document's id is a text of 1 to 200 characters")
    try:
        return _Row(kind, resource_id, attributes, _digest(_published(row)))
    except UnicodeEncodeError as exc:  # half of a surrogate pair
        raise JsonContractError("a document's id is no text") from exc


def read_question(body: bytes) -> tuple[str, list[_Row]]:
    document = require_object(load_json_bytes(body, maximum=MAXIMUM_BODY_BYTES), fields={"action", "rows"}, label="question")
    action, raw = document["action"], document["rows"]
    if not isinstance(action, str) or action not in ACTIONS or not isinstance(raw, list) or not 1 <= len(raw) <= MAXIMUM_ROWS:
        raise JsonContractError("action or rows are outside the closed form")
    rows = [_row(item) for item in raw]
    if len({row.question_digest for row in rows}) != len(rows) or [row.kind for row in rows].count(SEARCH) != 1:
        raise JsonContractError("each row stands once, and knowledge.search in every call")
    return action, rows


def _milliseconds(value: datetime, *, up: bool) -> datetime:
    over = value.microsecond % 1000
    return value + timedelta(microseconds=1000 - over if up and over else -over)


def _written(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03}Z"


class DecideListService:
    def __init__(
        self,
        *,
        policies: PolicyManager,
        store: AtomicMemoryStore,
        organization_id: str,
        caller: KnownCaller,
        engine: Callable[[float], OpaClient] = lambda seconds: OpaClient(timeout_seconds=seconds),
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        steady: Callable[[], float] = time.monotonic,
    ) -> None:
        self._policies = policies
        self._store = store
        self._organization = organization_id
        self._caller = caller
        self._engine = engine
        self._clock = clock
        self._steady = steady

    def person(self, headers: Iterable[tuple[bytes, bytes]]) -> str:
        """The person for whom the known caller asks. The raw header lines are counted: two of one name are refused."""
        lines = [(name.lower(), value.decode("latin-1")) for name, value in headers]
        keys = [value for name, value in lines if name == b"planeon-workload-token"]
        persons = [value for name, value in lines if name == b"planeon-asked-by"]
        known = len(keys) == 1 and hmac.compare_digest(keys[0].encode("latin-1"), self._caller.key.encode("ascii"))
        if not known or len(persons) != 1 or SHORT_PERSON_ID.fullmatch(persons[0]) is None or any(name == b"authorization" for name, _ in lines):
            raise CallerUnknown("caller is not known")
        return persons[0]

    def end_of_call(self, headers: Iterable[tuple[bytes, bytes]], *, arrived: float | None) -> float:
        """On the steady clock, counted from the end of the request's head. The caller may shorten the limit, never lengthen it."""
        given = [value.decode("latin-1") for name, value in headers if name.lower() == b"planeon-time-left-ms"]
        limit = OWN_LIMIT_SECONDS
        if given:
            if len(given) != 1 or _TIME_LEFT.fullmatch(given[0]) is None or int(given[0]) > 600_000:
                raise JsonContractError("Planeon-Time-Left-Ms has not the closed form")
            limit = min(limit, int(given[0]) / 1000)
        return (self._steady() if arrived is None else arrived) + limit

    def decide(self, person_id: str, body: bytes, *, end: float) -> dict[str, object]:
        action, rows = read_question(body)
        began = self._clock()
        evaluated = _milliseconds(began, up=True)
        try:
            policy = self._policies.active(self._organization, now=began.replace(microsecond=0))
            judged = [self._judge(row, person_id, action, policy.policy_digest, end) for row in rows]
            if self._policies.active(self._organization, now=self._clock().replace(microsecond=0)).policy_digest != policy.policy_digest:
                raise NoAnswer("POLICY_CHANGED")
        except PolicyDenied as exc:
            raise NoAnswer(exc.reason_code) from exc
        except OpaDenied as exc:
            raise NoAnswer(exc.reason_code) from exc
        at = next(number for number, row in enumerate(rows) if row.kind == SEARCH)
        if not judged[at][0]:
            judged = [item if number == at else (False, "SEARCH_NOT_ALLOWED", 0) for number, item in enumerate(judged)]
        life = min((seconds for yes, _, seconds in judged if yes), default=LONGEST_LIFE)
        expires = _milliseconds(min(policy.expires_at, evaluated + timedelta(seconds=life)), up=False)
        reply = {
            "decisionId": f"decision.{uuid.uuid4().hex}",
            "organizationId": self._organization,
            "personId": person_id,
            "statedBy": self._caller.workload_id,
            "policyDigest": policy.policy_digest,
            "requestDigest": digest_bytes(body),
            "evaluatedAt": _written(evaluated),
            "expiresAt": _written(expires),
            "rows": [{"questionDigest": row.question_digest, "allowed": yes, "reasonCode": reason} for row, (yes, reason, _) in zip(rows, judged, strict=True)],
        }
        self._still_in_time(began, expires, end)
        self._keep(reply, action, judged[at][:2])
        self._still_in_time(began, expires, end)
        return reply

    def _still_in_time(self, began: datetime, expires: datetime, end: float) -> None:
        if self._steady() >= end or not began <= self._clock() < expires:
            raise NoAnswer("TIME_IS_OVER")

    def _judge(self, row: _Row, person_id: str, action: str, policy_digest: str, end: float) -> tuple[bool, str, int]:
        seconds = min(1.0, end - self._steady() - KEPT_FOR_THE_ANSWER)
        if seconds < SHORTEST_QUESTION:
            raise NoAnswer("TIME_IS_OVER")
        answer = self._engine(seconds).evaluate(
            {
                "organizationId": self._organization, "subjectId": person_id, "action": action,
                "resource": {"kind": row.kind, "id": row.resource_id}, "attributes": row.attributes, "mutation": False, "policyDigest": policy_digest,
            },
            policy_digest=policy_digest,
        )
        if answer.allowed and answer.obligations:
            return False, "OBLIGATIONS_NOT_SUPPORTED", 0
        if answer.allowed and answer.ttl_seconds == 0:
            return False, "NO_TIME_ALLOWED", 0
        return answer.allowed, answer.reason_code, answer.ttl_seconds

    def _keep(self, reply: Mapping[str, object], action: str, search: tuple[bool, str]) -> None:
        """One record for the call. It holds digests and reasons: no document's id and no attribute."""
        rows, number = reply["rows"], str(reply["decisionId"]).split(".", 1)[1]
        reasons = list(dict.fromkeys(row["reasonCode"] for row in rows))
        shared = {
            "organizationId": self._organization, "decisionId": reply["decisionId"], "personId": reply["personId"], "callerId": self._caller.workload_id,
            "statedBy": self._caller.workload_id, "action": action, "requestDigest": reply["requestDigest"], "policyDigest": reply["policyDigest"], "reasonCode": search[1],
        }
        decision = {
            **shared, "allowed": search[0], "questionDigests": [row["questionDigest"] for row in rows], "reasons": reasons,
            "rowReasons": [reasons.index(row["reasonCode"]) for row in rows], "evaluatedAt": reply["evaluatedAt"], "expiresAt": reply["expiresAt"],
        }
        audit = {**shared, "auditId": f"audit.{number}", "outcome": "ALLOW" if search[0] else "DENY", "recordedAt": reply["evaluatedAt"]}
        outbox = {
            "schemaVersion": OUTBOX_SCHEMA, "eventId": f"outbox.{number}", "eventType": "planeon.trust.policy-decision.recorded.v1alpha1",
            "classification": "INTERNAL_DECISION_METADATA_NOT_PUBLIC_LIFECYCLE_CLOUDEVENT", "organizationId": self._organization,
            "aggregateId": reply["decisionId"], "aggregateDigest": digest_json(decision), "recordedAt": reply["evaluatedAt"],
        }
        try:
            self._store.record(decision, audit, outbox)
        except StorageDenied as exc:
            raise NoAnswer("AUDIT_COMMIT_FAILED") from exc
