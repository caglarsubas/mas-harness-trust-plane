"""Checks a person's access token by the rules of TRUST-PERSON-TOKEN-001, and the registry that names its issuer.

The rules are judged from top to bottom and the first broken row gives the name of the refusal. Nothing here asks the
network: keys come from the registry alone, and a key or an address in a token is never followed. The check of the jti
is no protection against replay: a copied token works until it ends.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import unicodedata
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Mapping, NoReturn

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .canonical import CanonicalError, b64url_decode


REGISTRY_SCHEMA = "harness.planeon.ai/oidc-tenant-registry/v1alpha2"
ALGORITHMS = {"RS256": "RSA", "ES256": "EC", "EdDSA": "OKP"}
TOKEN_TYPES = ("at+jwt", "JWT")
SERVICES = frozenset({
    "bundle-verifier", "otel-collector", "operator", "policy-decision", "sandbox-runner", "fleet-sync-agent", "guardrail-service",
    "usage-ledger", "governance-service", "domain-service", "registry-service", "inference-api", "connector-controller",
    "memory-service", "control-web", "ingest-worker", "retrieval-service", "protocol-gateway", "evidence-service",
    "profile-compiler-worker", "index-worker", "orchestration-api", "decision-service", "assurance-worker", "tool-broker",
    "orchestration-worker", "ai-gateway", "experience-gateway",
})
MAXIMUM_TOKEN_CHARACTERS = 16384
MAXIMUM_HEADER_BYTES = 4096
MAXIMUM_CLAIMS_BYTES = 8192
MAXIMUM_REGISTRY_BYTES = 1048576
MAXIMUM_JTI_CLAIMS = 16384
ED25519_PRIME = 2**255 - 19
ED25519_D = -121665 * pow(121666, -1, ED25519_PRIME) % ED25519_PRIME
P256_PRIME = 2**256 - 2**224 + 2**192 + 2**96 - 1
# https, a host of plain letters, perhaps a port, perhaps a path; visible ASCII without "?" and "#"
ISSUER_FORM = re.compile(r"https://[A-Za-z0-9._-]+(:[0-9]{1,5})?(/[!\"$->@-~]*)?")
MAXIMUM_IDENTIFIER_CHARACTERS = 200
MAXIMUM_LEVELS = 64
MAXIMUM_DIGITS = 4300
GREATEST_TIME = 9007199254740991
STANDARD_CLAIMS = frozenset({"iss", "aud", "sub", "iat", "nbf", "exp", "jti"})
# Each makes a token good for less than its audience says: only with a key, or only for the things it lists. Nothing here checks that.
LIMITING_CLAIMS = frozenset({"cnf", "authorization_details"})
MAXIMUM_NAMES_SAID = 256
ISSUER_FIELDS = frozenset({
    "issuer", "organizationId", "tenantClaim", "tenantValue", "allowedAlgorithms", "tokenType", "audiences", "clientIds",
    "audiencesForPersonsOnly", "clockSkewSeconds", "maximumTokenLifetimeSeconds", "jwks",
})
_NOT_WHOLE = object()  # stands for a number with a point or an exponent, and for minus zero
_LOG = logging.getLogger(__name__)


class TokenRefused(PermissionError):
    def __init__(self, reason_code: str) -> None:
        super().__init__(f"access token refused: {reason_code}")
        self.reason_code = reason_code


class RegistryRefused(ValueError):
    reason_code = "REGISTRY_REFUSED"

    def __init__(self) -> None:
        super().__init__(self.reason_code)


class _Unreadable(ValueError):
    """The text is not strict JSON within the contract's limits."""


@dataclass(frozen=True, slots=True)
class CheckedPerson:
    organization_id: str
    subject_id: str
    issuer: str
    token_identity_digest: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class IssuerEntry:
    issuer: str
    organization_id: str
    tenant_claim: str
    tenant_value: str
    allowed_algorithms: frozenset[str]
    token_type: str
    audiences: Mapping[str, str]
    client_ids: frozenset[str]
    clock_skew_seconds: int
    maximum_token_lifetime_seconds: int
    keys: Mapping[str, tuple[str, Any]]


def _counted(text: str) -> None:
    if sum(sign.isdigit() for sign in text) > MAXIMUM_DIGITS:
        raise _Unreadable


def _whole(text: str) -> object:
    _counted(text)
    return _NOT_WHOLE if text == "-0" else int(text)


def _not_whole(text: str) -> object:
    _counted(text)
    return _NOT_WHOLE


def _no_json(text: str) -> NoReturn:
    raise _Unreadable


def _members_once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(pairs)) != len(pairs):
        raise _Unreadable
    return dict(pairs)


def _read(raw: bytes, maximum: int) -> Any:
    """Strict JSON: UTF-8, no member twice, at most 64 levels, and no half of a surrogate pair in any text."""
    if len(raw) > maximum:
        raise _Unreadable
    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_members_once, parse_int=_whole, parse_float=_not_whole, parse_constant=_no_json
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise _Unreadable from None
    level = [value]
    for depth in range(MAXIMUM_LEVELS + 2):
        texts = [item for item in level if isinstance(item, str)]
        texts += [name for item in level if isinstance(item, dict) for name in item]
        if any("\ud800" <= sign <= "\udfff" for text in texts for sign in text):
            raise _Unreadable
        holders = [item for item in level if isinstance(item, (dict, list))]
        if not holders:
            return value
        if depth >= MAXIMUM_LEVELS:
            break
        level = [child for item in holders for child in (item.values() if isinstance(item, dict) else item)]
    raise _Unreadable


def _is_identifier(value: object) -> bool:
    """1 to 200 characters without white space and control characters. Signs of no width pass."""
    return (
        isinstance(value, str)
        and 1 <= len(value) <= MAXIMUM_IDENTIFIER_CHARACTERS
        and not any(sign.isspace() or unicodedata.category(sign) == "Cc" or "\ud800" <= sign <= "\udfff" for sign in value)
    )


def _is_whole(value: object, least: int, greatest: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and least <= value <= greatest


def _is_text(value: object) -> bool:
    return isinstance(value, str) and value != ""


def _number(value: object) -> int:
    """One spelling: no zero byte before the number."""
    raw = b64url_decode(value, field="key")
    if raw[:1] in (b"", b"\x00"):
        raise ValueError
    return int.from_bytes(raw, "big")


def _is_sound_ed25519(raw: bytes) -> bool:
    """A point of the curve, in its one spelling, and none of the eight weak points."""
    y = int.from_bytes(raw, "little") % 2**255
    square = y * y % ED25519_PRIME
    above, below = (square - 1) % ED25519_PRIME, (ED25519_D * square + 1) % ED25519_PRIME
    on_curve = y < ED25519_PRIME and pow(above * below, (ED25519_PRIME - 1) // 2, ED25519_PRIME) == 1  # no root: no point; 0: a weak one
    return on_curve and y != 0 and (ED25519_D * square * square + 2 * square - 1) % ED25519_PRIME != 0


def _load_key(raw: object, allowed: frozenset[str]) -> tuple[str, str, Any]:
    """kid, alg and the key itself; ValueError if it is not one of the three forms."""
    if not isinstance(raw, dict) or not isinstance(raw.get("alg"), str) or raw["alg"] not in allowed:
        raise ValueError
    alg = raw["alg"]
    own = {"RS256": {"n", "e"}, "ES256": {"crv", "x", "y"}, "EdDSA": {"crv", "x"}}[alg]
    if set(raw) != {"kty", "kid", "use", "alg"} | own or raw["kty"] != ALGORITHMS[alg] or raw["use"] != "sig" or not _is_text(raw["kid"]):
        raise ValueError
    if alg == "RS256":
        modulus, exponent = _number(raw["n"]), _number(raw["e"])
        if modulus.bit_length() < 2048 or modulus % 2 == 0 or exponent < 3 or exponent % 2 == 0:
            raise ValueError
        return raw["kid"], alg, rsa.RSAPublicNumbers(exponent, modulus).public_key()
    x = b64url_decode(raw["x"], field="key", size=32)
    if alg == "ES256":
        y = b64url_decode(raw["y"], field="key", size=32)
        point = int.from_bytes(x, "big"), int.from_bytes(y, "big")
        if raw["crv"] != "P-256" or max(point) >= P256_PRIME:
            raise ValueError
        return raw["kid"], alg, ec.EllipticCurvePublicNumbers(*point, ec.SECP256R1()).public_key()
    if raw["crv"] != "Ed25519" or not _is_sound_ed25519(x):
        raise ValueError
    return raw["kid"], alg, ed25519.Ed25519PublicKey.from_public_bytes(x)


def _refuse_registry(reason: str) -> NoReturn:
    _LOG.error("the registry of issuers is refused: %s", reason)
    raise RegistryRefused from None


def _load_issuer(item: object) -> IssuerEntry:
    if not isinstance(item, dict) or set(item) != ISSUER_FIELDS:
        _refuse_registry("an entry does not have exactly the contract's fields")

    def need(good: bool, name: str) -> None:
        if not good:
            _refuse_registry(f"{name} is not acceptable")

    def texts(name: str) -> frozenset[str]:
        value = item[name]
        need(isinstance(value, list) and bool(value) and all(map(_is_text, value)) and len(set(value)) == len(value), name)
        return frozenset(value)

    issuer = item["issuer"]
    need(_is_identifier(issuer) and ISSUER_FORM.fullmatch(issuer) is not None, "issuer")
    for name in ("organizationId", "tenantClaim", "tenantValue"):
        need(_is_identifier(item[name]), name)
    need(item["tenantClaim"] not in STANDARD_CLAIMS, "tenantClaim")
    algorithms = texts("allowedAlgorithms")
    need(algorithms <= set(ALGORITHMS), "allowedAlgorithms")
    need(item["tokenType"] in TOKEN_TYPES, "tokenType")
    need(item["audiencesForPersonsOnly"] is True, "audiencesForPersonsOnly")
    need(_is_whole(item["clockSkewSeconds"], 0, 120), "clockSkewSeconds")
    need(_is_whole(item["maximumTokenLifetimeSeconds"], 60, 3600), "maximumTokenLifetimeSeconds")
    clients, audiences = texts("clientIds"), item["audiences"]
    need(isinstance(audiences, dict) and bool(audiences) and set(audiences) <= SERVICES and all(map(_is_text, audiences.values())), "audiences")
    need(len(set(audiences.values())) == len(audiences) and not clients & set(audiences.values()), "audiences")
    jwks, keys = item["jwks"], {}
    need(isinstance(jwks, dict) and set(jwks) == {"keys"} and isinstance(jwks["keys"], list) and bool(jwks["keys"]), "jwks")
    for raw in jwks["keys"]:
        try:
            kid, alg, key = _load_key(raw, algorithms)
        except (ValueError, CanonicalError):
            _refuse_registry("a key is not acceptable")
        need(kid not in keys, "a kid that stands twice")
        keys[kid] = (alg, key)
    return IssuerEntry(
        issuer=issuer,
        organization_id=item["organizationId"],
        tenant_claim=item["tenantClaim"],
        tenant_value=item["tenantValue"],
        allowed_algorithms=algorithms,
        token_type=item["tokenType"].lower(),
        audiences=MappingProxyType(dict(audiences)),
        client_ids=clients,
        clock_skew_seconds=item["clockSkewSeconds"],
        maximum_token_lifetime_seconds=item["maximumTokenLifetimeSeconds"],
        keys=MappingProxyType(keys),
    )


def load_registry(raw: object) -> Mapping[str, IssuerEntry]:
    if not isinstance(raw, dict) or set(raw) != {"schemaVersion", "issuers"}:
        _refuse_registry("it does not have exactly the contract's fields")
    if raw["schemaVersion"] != REGISTRY_SCHEMA:
        _refuse_registry("its version is not the contract's")
    if not isinstance(raw["issuers"], list) or not raw["issuers"]:
        _refuse_registry("it names no issuer")
    entries: dict[str, IssuerEntry] = {}
    for item in raw["issuers"]:
        entry = _load_issuer(item)
        if entry.issuer in entries:
            _refuse_registry("an issuer stands twice")
        if any(entry.organization_id == known.organization_id for known in entries.values()):
            _refuse_registry("an organization stands twice")
        entries[entry.issuer] = entry
    return MappingProxyType(entries)


def load_registry_file(path: Path) -> Mapping[str, IssuerEntry]:
    try:
        with open(path, "rb") as stream:
            raw = _read(stream.read(MAXIMUM_REGISTRY_BYTES + 1), MAXIMUM_REGISTRY_BYTES)
    except OSError:
        _refuse_registry("its file cannot be read")
    except _Unreadable:
        _refuse_registry("its file is not strict JSON")
    return load_registry(raw)


class JtiOwners:
    """One jti of an issuer belongs to one user while the claiming token lives. Bounded, and forgotten at a restart."""

    def __init__(self, maximum_entries: int = MAXIMUM_JTI_CLAIMS) -> None:  # fewer in tests only
        if not _is_whole(maximum_entries, 1, MAXIMUM_JTI_CLAIMS):
            raise ValueError("the bound of the jti store is invalid")
        self._maximum = maximum_entries
        self._claims: OrderedDict[tuple[str, str], tuple[str, int]] = OrderedDict()
        self._lock = threading.Lock()

    def claim(self, issuer: str, jti: str, subject: str, end: int, now: int) -> bool:
        """False if the jti belongs to somebody else. Of two tokens of one user the later end counts."""
        with self._lock:
            owner, until = self._claims.get((issuer, jti), (subject, 0))
            if until > now and owner != subject:
                return False
            if (issuer, jti) not in self._claims and len(self._claims) >= self._maximum:
                for key in [key for key, (_, ended) in self._claims.items() if ended <= now]:
                    del self._claims[key]
                if len(self._claims) >= self._maximum:
                    self._claims.popitem(last=False)
            self._claims[(issuer, jti)] = (subject, max(end, until))
            self._claims.move_to_end((issuer, jti))
            return True


def _signature_is_good(alg: str, key: Any, signed: bytes, signature: bytes) -> bool:
    try:
        if alg == "RS256":
            key.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
        elif alg == "ES256":
            if len(signature) != 64:
                return False
            pair = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
            key.verify(pair, signed, ec.ECDSA(hashes.SHA256()))
        else:
            key.verify(signature, signed)
    except (InvalidSignature, ValueError):
        return False
    return True


def _names_type(value: object, wanted: str) -> bool:
    return isinstance(value, str) and value.isascii() and value.lower().removeprefix("application/") == wanted


def _split(token: object) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    """Header, claims, signed part and signature; the rows on form, sizes, levels and digits."""
    if not isinstance(token, str) or len(token) > MAXIMUM_TOKEN_CHARACTERS or token.count(".") != 2:
        raise _Unreadable
    first, second, third = token.split(".")
    try:
        header = _read(b64url_decode(first, field="header"), MAXIMUM_HEADER_BYTES)
        claims = _read(b64url_decode(second, field="claims"), MAXIMUM_CLAIMS_BYTES)
        signature = b64url_decode(third, field="signature") if third else b""
    except CanonicalError:
        raise _Unreadable from None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise _Unreadable
    return header, claims, f"{first}.{second}".encode("ascii"), signature


class AccessTokenVerifier:
    """The check for one service, which knows its own name from its program."""

    def __init__(self, registry: Mapping[str, IssuerEntry], *, service: str, owners: JtiOwners | None = None) -> None:
        if service not in SERVICES:
            raise ValueError("the program's own name is no service of the catalogue")
        self._registry = registry
        self._service = service
        self._owners = owners if owners is not None else JtiOwners()
        self._said: frozenset[str] = frozenset()
        self._saying = threading.Lock()  # each connection is judged in a thread of its own

    def verify(self, token: object, *, now: datetime) -> CheckedPerson:
        if now.tzinfo is None:
            raise ValueError("now must be timezone aware")
        clock = int(now.timestamp() // 1)
        try:
            header, claims, signed, signature = _split(token)
        except _Unreadable:
            raise TokenRefused("TOKEN_MALFORMED") from None

        def need(good: bool, name: str) -> None:
            if not good:
                raise TokenRefused(name)

        need({"iss", "aud", "sub", "iat", "exp"} <= set(claims), "TOKEN_MALFORMED")
        entry = self._registry.get(claims["iss"]) if isinstance(claims["iss"], str) else None
        if entry is None:
            raise TokenRefused("ISSUER_UNKNOWN")
        need(entry.tenant_claim in claims, "TOKEN_MALFORMED")
        need(_names_type(header.get("typ"), entry.token_type) and "crit" not in header, "TOKEN_MALFORMED")
        need(not LIMITING_CLAIMS & set(claims), "TOKEN_MALFORMED")
        alg, kid = header.get("alg"), header.get("kid")
        need(isinstance(alg, str) and alg in entry.allowed_algorithms, "ALGORITHM_DENIED")
        own_alg, key = entry.keys.get(kid, (None, None)) if isinstance(kid, str) else (None, None)
        need(own_alg is None or own_alg == alg, "ALGORITHM_DENIED")
        need(own_alg is not None, "SIGNER_UNKNOWN")
        need(_signature_is_good(alg, key, signed, signature), "SIGNATURE_INVALID")
        self._need_audience(entry, claims["aud"], need)
        need(_is_identifier(claims["sub"]), "TOKEN_MALFORMED")
        need("jti" not in claims or _is_identifier(claims["jti"]), "TOKEN_MALFORMED")
        tenant = claims[entry.tenant_claim]
        need(isinstance(tenant, str) and tenant == entry.tenant_value, "TENANT_MISMATCH")
        begins = [claims[name] for name in ("iat", "nbf") if name in claims]
        issued, end = claims["iat"], claims["exp"]
        need(all(_is_whole(value, 0, GREATEST_TIME) for value in (*begins, end)), "TOKEN_LIFETIME_INVALID")
        need(0 < end - issued <= entry.maximum_token_lifetime_seconds, "TOKEN_LIFETIME_INVALID")
        need(max(begins) <= clock + entry.clock_skew_seconds, "TOKEN_NOT_YET_VALID")
        need(end > clock, "TOKEN_EXPIRED")
        if "jti" in claims:
            need(self._owners.claim(entry.issuer, claims["jti"], claims["sub"], end, clock), "TOKEN_IDENTITY_CONFLICT")
        self._say_new_names(entry, claims)
        return CheckedPerson(
            organization_id=entry.organization_id,
            subject_id=claims["sub"],
            issuer=entry.issuer,
            token_identity_digest="sha256:" + hashlib.sha256(entry.issuer.encode("utf-8") + b"\x00" + signed).hexdigest(),
            expires_at=datetime.fromtimestamp(end, timezone.utc),
        )

    def _say_new_names(self, entry: IssuerEntry, claims: Mapping[str, Any]) -> None:
        """The names of claims that nothing here uses, each once and never a value, for whoever knows what the provider means by them."""
        with self._saying:
            new = sorted(set(claims) - STANDARD_CLAIMS - {entry.tenant_claim} - self._said)[:max(0, MAXIMUM_NAMES_SAID - len(self._said))]
            self._said |= set(new)
        if new:
            _LOG.info("an accepted token has claims that are not used: %s", json.dumps([name[:100] for name in new]))

    def _need_audience(self, entry: IssuerEntry, value: object, need: Callable[[bool, str], None]) -> None:
        """This service and none of our others. Strangers may stand beside it."""
        named = [value] if isinstance(value, str) else value
        need(isinstance(named, list) and all(isinstance(item, str) for item in named), "AUDIENCE_MISMATCH")
        own = entry.audiences.get(self._service)
        ours = (set(entry.audiences.values()) | entry.client_ids) - {own}
        need(own is not None and own in named and not ours & set(named), "AUDIENCE_MISMATCH")
