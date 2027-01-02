"""TRUST-PERSON-TOKEN-001: the rules for access tokens and the registry, row by row, with keys and tokens made here."""

from __future__ import annotations

import base64
import copy
import hashlib
import itertools
import json
import random
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from planeon_trust.common.access_token import (
    SERVICES, AccessTokenVerifier, JtiOwners, RegistryRefused, TokenRefused, load_registry, load_registry_file,
)

ISSUER, OTHER = "https://idp.example.test/realms/one", "https://idp.example.test/realms/two"
NOW = datetime(2026, 9, 1, 12, 5, 0, tzinfo=timezone.utc)
T = int(NOW.timestamp())
ED, ED_OTHER = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
EC = ec.generate_private_key(ec.SECP256R1())
RSA = rsa.generate_private_key(65537, 2048)
GREATEST = 9007199254740991
POINTS = (  # of P-256, each with one coordinate that fits into 32 bytes also with the field's prime added
    (5, 31468013646237722594854082025316614106172411895747863909393730389177298123724),
    (0, 46263761741508638697010950048709651021688891777877937875096931459006746039284),
    (97336249849781499110478751644944710685832846615753941840897971642720016261591, 5),
)


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def number(value: int, size: int = 0) -> str:
    return b64(value.to_bytes(size or (value.bit_length() + 7) // 8, "big"))


def ed_key(key, kid="ed"):
    return {"kty": "OKP", "kid": kid, "use": "sig", "alg": "EdDSA", "crv": "Ed25519", "x": b64(key.public_key().public_bytes_raw())}


def ec_key(kid="ec"):
    point = EC.public_key().public_numbers()
    return {"kty": "EC", "kid": kid, "use": "sig", "alg": "ES256", "crv": "P-256", "x": number(point.x, 32), "y": number(point.y, 32)}


def rsa_key(key=RSA, kid="rs"):
    numbers = key.public_key().public_numbers()
    return {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": number(numbers.n), "e": number(numbers.e)}


def entry(**changes):
    result = {
        "issuer": ISSUER, "organizationId": "org-1", "tenantClaim": "tenant", "tenantValue": "one",
        "allowedAlgorithms": ["EdDSA", "ES256", "RS256"], "tokenType": "at+jwt",
        "audiences": {"policy-decision": "aud-policy", "usage-ledger": "aud-usage"}, "clientIds": ["console"],
        "audiencesForPersonsOnly": True, "clockSkewSeconds": 30, "maximumTokenLifetimeSeconds": 600,
        "jwks": {"keys": [ed_key(ED), ec_key(), rsa_key()]},
    }
    result.update(changes)
    return result


def registry(*entries):
    return {"schemaVersion": "harness.planeon.ai/oidc-tenant-registry/v1alpha2", "issuers": list(entries) or [entry()]}


def second(**changes):
    return entry(**{"issuer": OTHER, "organizationId": "org-2", "tenantValue": "two", "jwks": {"keys": [ed_key(ED_OTHER)]}, **changes})


HEADER = {"typ": "at+jwt", "alg": "EdDSA", "kid": "ed"}
CLAIMS = {"iss": ISSUER, "aud": "aud-policy", "sub": "alice", "tenant": "one", "iat": T - 60, "exp": T + 240}
GONE = object()


def merged(base, changes):
    result = {**base, **changes}
    return {name: value for name, value in result.items() if value is not GONE}


def sign(signed: str, alg="EdDSA", key=ED) -> bytes:
    data = signed.encode("ascii")
    if alg == "ES256":
        r, s = decode_dss_signature(EC.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return RSA.sign(data, padding.PKCS1v15(), hashes.SHA256()) if alg == "RS256" else key.sign(data)


def raw_token(header: bytes, claims: bytes, alg="EdDSA", key=ED) -> str:
    signed = f"{b64(header)}.{b64(claims)}"
    return f"{signed}.{b64(sign(signed, alg, key))}"


def token(header=None, key=ED, **claims) -> str:
    head = merged(HEADER, header or {})
    alg = head.get("alg") if head.get("alg") in ("ES256", "RS256") else "EdDSA"
    return raw_token(json.dumps(head).encode(), json.dumps(merged(CLAIMS, claims)).encode(), alg, key)


def claims_text(**changes) -> str:
    return json.dumps(merged(CLAIMS, changes))


class Case(unittest.TestCase):
    def verifier(self, *entries, service="policy-decision", owners=None):
        return AccessTokenVerifier(load_registry(registry(*entries)), service=service, owners=owners)

    def reason(self, value, *, now=NOW, verifier=None):
        """The refusal's name, or None for an accepted token."""
        try:
            (verifier or self.verifier()).verify(value, now=now)
        except TokenRefused as refused:
            return refused.reason_code
        return None

    def expect(self, reason, value, **more):
        self.assertEqual(self.reason(value, **more), reason)


class TokenListTests(Case):
    def test_an_accepted_token_gives_the_person_its_end_and_nothing_else(self):
        for alg, kid in (("EdDSA", "ed"), ("ES256", "ec"), ("RS256", "rs")):
            with self.subTest(alg=alg):
                value = token({"alg": alg, "kid": kid})
                person = self.verifier().verify(value, now=NOW)
                self.assertEqual((person.organization_id, person.subject_id, person.issuer), ("org-1", "alice", ISSUER))
                self.assertEqual(person.expires_at, NOW + timedelta(seconds=240))
                self.assertEqual(set(person.__slots__), {"organization_id", "subject_id", "issuer", "token_identity_digest", "expires_at"})

    def test_the_form(self):
        good = token()
        head, body, end = good.split(".")
        for value in (None, 7, b"x", "", ".", "..", head, f"{head}.{body}", good + ".", good + ".x", f".{body}.{end}", f"{head}..{end}",
                      good + "=", f"{head}=.{body}.{end}", good.replace(".", ".\n", 1), good + "\n", " " + good, f"{head}.{body}.*", f"{head}.{body}.ü",
                      f"{head}+.{body}.{end}", f"{head}.{body}/.{end}", f"{head}.{body}.a"):
            with self.subTest(value=str(value)[-20:]):
                self.expect("TOKEN_MALFORMED", value)
        for header, claims in ((b"[]", claims_text().encode()), (b'"a"', b"{}"), (json.dumps(HEADER).encode(), b"[]"), (json.dumps(HEADER).encode(), b"null"),
                               (json.dumps(HEADER).encode(), b""), (b"", claims_text().encode())):
            self.expect("TOKEN_MALFORMED", raw_token(header, claims))

    def test_the_text_of_the_two_objects_is_read_strictly(self):
        header, claims = json.dumps(HEADER), claims_text()
        for bad in (claims.encode() + b"x", claims.encode() + b"{}", b"\xef\xbb\xbf" + claims.encode(), claims.encode("utf-16"), claims.encode()[:-1] + b', "a": "\xff"}',
                    claims[:-1].encode() + b', "sub": "alice"}', claims[:-1].encode() + b', "x": {"a": 1, "a": 1}}', claims[:-1].encode() + b', "x": NaN}',
                    claims[:-1].encode() + b', "x": -Infinity}', claims[:-1].encode() + b', "x": "\\ud800"}', claims[:-1].encode() + b', "\\udfff": 1}',
                    claims[:-1].encode() + b', "x": [{"y": ["\\ud83d"]}]}', claims[:-1].encode() + b', "x": 01}', claims[:-1].encode() + b", 'x': 1}"):
            with self.subTest(bad=bad[-24:]):
                self.expect("TOKEN_MALFORMED", raw_token(header.encode(), bad))
        self.expect("TOKEN_MALFORMED", raw_token(header[:-1].encode() + b', "kid": "ed"}', claims.encode()))
        self.expect("TOKEN_MALFORMED", raw_token(header[:-1].encode() + b', "x": "\\ud800"}', claims.encode()))
        for good in (b" \t\r\n" + claims.encode() + b"\n ", claims[:-1].encode() + b', "x": "\\ud83d\\ude00"}', claims[:-1].encode() + ', "é": "ü"}'.encode()):
            self.expect(None, raw_token(header.encode(), good))

    def test_sizes_levels_and_digits_at_their_limits(self):
        header, claims = json.dumps(HEADER), claims_text()
        pad = lambda text, size: text[:-1] + ', "p": "' + "x" * (size - len(text) - 9) + '"}'
        self.assertEqual(len(pad(claims, 8192)), 8192)
        self.expect(None, raw_token(pad(header, 4096).encode(), claims.encode()))
        self.expect("TOKEN_MALFORMED", raw_token(pad(header, 4097).encode(), claims.encode()))
        self.expect(None, raw_token(header.encode(), pad(claims, 8192).encode()))
        self.expect("TOKEN_MALFORMED", raw_token(header.encode(), pad(claims, 8193).encode()))
        head, body, _ = token().split(".")
        room = 16384 - len(head) - len(body) - 2
        self.expect("SIGNATURE_INVALID", f"{head}.{body}." + "A" * (room - room % 4))
        self.expect("TOKEN_MALFORMED", f"{head}.{body}." + "A" * (room - room % 4 + 4))
        inside = lambda value: claims[:-1].encode() + b', "x": ' + value + b"}"
        for opening, closing in ((b"[", b"]"), (b'{"a":', b"}")):
            core = b"" if opening == b"[" else b"1"
            self.expect(None, raw_token(header.encode(), inside(opening * 63 + core + closing * 63)))
            self.expect("TOKEN_MALFORMED", raw_token(header.encode(), inside(opening * 64 + core + closing * 64)))
        self.expect("TOKEN_MALFORMED", raw_token(header.encode(), b"[" * 8000))
        for few, many in ((b"9" * 4300, b"9" * 4301), (b"1." + b"0" * 4299, b"1." + b"0" * 4300), (b"-" + b"9" * 4300, b"-" + b"9" * 4301), (b"1e" + b"0" * 4299, b"1e" + b"0" * 4300)):
            self.expect(None, raw_token(header.encode(), inside(few)))
            self.expect("TOKEN_MALFORMED", raw_token(header.encode(), inside(many)))

    def test_base64url_has_one_spelling(self):
        letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        for place, blank in ((0, b""), (0, b" "), (1, b""), (1, b" "), (2, b"")):
            header, claims = json.dumps(HEADER).encode(), claims_text().encode()
            header, claims = header + blank * (place == 0), claims + blank * (place == 1)
            parts = raw_token(header, claims).split(".")
            if len(parts[place]) % 4 == 0:
                continue
            self.expect(None, ".".join(parts))
            parts[place] = parts[place][:-1] + letters[letters.index(parts[place][-1]) + 1]
            self.expect("TOKEN_MALFORMED", ".".join(parts))

    def test_every_needed_claim(self):
        for name in ("iss", "aud", "sub", "tenant", "iat", "exp"):
            with self.subTest(name=name):
                self.expect("TOKEN_MALFORMED", token(**{name: GONE}))
        self.expect("ISSUER_UNKNOWN", token(iss="https://idp.example.test/none", tenant=GONE))
        self.expect("TOKEN_MALFORMED", token(iss="https://idp.example.test/none", exp=GONE))

    def test_the_issuer(self):
        for value in (ISSUER + "/", ISSUER.upper(), ISSUER + " ", "", None, 1, [ISSUER], {"a": ISSUER}, OTHER):
            self.expect("ISSUER_UNKNOWN", token(iss=value))
        self.expect("ISSUER_UNKNOWN", token({"typ": "nothing", "alg": "none"}, iss=OTHER))

    def test_the_type(self):
        for value in ("at+jwt", "AT+JWT", "application/at+jwt", "Application/At+Jwt"):
            self.expect(None, token({"typ": value}))
        for value in (GONE, None, "", "JWT", 1, ["at+jwt"], "application/application/at+jwt", "at+jwt ", "x/at+jwt", "application/"):
            self.expect("TOKEN_MALFORMED", token({"typ": value}))
        plain = self.verifier(entry(tokenType="JWT"))
        self.expect(None, token({"typ": "application/jwt"}), verifier=plain)
        self.expect("TOKEN_MALFORMED", token(), verifier=plain)

    def test_crit_and_other_header_fields(self):
        for value in (None, [], ["b64"], False):
            self.expect("TOKEN_MALFORMED", token({"crit": value}))
        self.expect(None, token({"jwk": ed_key(ED_OTHER), "jku": "https://bad.example.test", "x5c": [], "x5u": None, "b64": False, "cty": 1}))
        self.expect("SIGNATURE_INVALID", token({"jwk": ed_key(ED_OTHER)}, key=ED_OTHER))

    def test_a_claim_that_limits_the_token_is_refused_whatever_it_says(self):
        for name in ("cnf", "authorization_details"):
            for value in ({"jkt": "x"}, [{"type": "x"}], [], {}, "", None, False):
                with self.subTest(name=name, value=value):
                    self.expect("TOKEN_MALFORMED", token(**{name: value}))
            self.expect(None, token({name: {}}))  # in the header it is one of the other fields
            self.expect(None, token(more={name: {}}))

    def test_the_names_of_unused_claims_are_said_once_and_never_a_value(self):
        log, verifier = "planeon_trust.common.access_token", self.verifier()
        with self.assertNoLogs(log, "INFO"):
            verifier.verify(token(jti="secret-1", nbf=T), now=NOW)
            self.expect("TOKEN_EXPIRED", token(azp="secret", exp=T - 1), verifier=verifier)
        with self.assertLogs(log, "INFO") as logged:
            verifier.verify(token(azp="secret", roles=["secret"], **{"a\nb": "secret", "n" * 300: 1}), now=NOW)
        self.assertEqual(len(logged.records), 1)
        text = logged.records[0].getMessage()
        self.assertTrue(text.endswith(json.dumps(["a\nb", "azp", "n" * 100, "roles"])), text)
        for hidden in ("secret", "alice", "\n"):
            self.assertNotIn(hidden, text)
        with self.assertNoLogs(log, "INFO"):
            verifier.verify(token(azp="other", roles=[]), now=NOW)
        with self.assertLogs(log, "INFO") as logged:
            verifier.verify(token(azp="other", scope="secret"), now=NOW)
            for start in range(0, 600, 200):
                verifier.verify(token(**{f"name-{number}": 0 for number in range(start, start + 200)}), now=NOW)
        self.assertTrue(logged.records[0].getMessage().endswith('["scope"]'))
        self.assertEqual(sum(len(json.loads(record.getMessage().split(": ", 1)[1])) for record in logged.records), 256 - 4)

    def test_first_tokens_at_one_moment_say_a_name_once(self):
        class Slow(frozenset):
            def __len__(self):  # the others come while the first one counts
                time.sleep(0.05)
                return super().__len__()

        verifier = self.verifier()
        verifier._said = Slow()
        with self.assertLogs("planeon_trust.common.access_token", "INFO") as logged, ThreadPoolExecutor(8) as pool:
            for asked in [pool.submit(verifier.verify, token(azp="x"), now=NOW) for _ in range(8)]:
                self.assertEqual(asked.result().subject_id, "alice")
        self.assertEqual(len(logged.records), 1)

    def test_the_algorithm_and_the_key(self):
        for value in (GONE, None, "none", "HS256", "eddsa", "ES512", 1, ["EdDSA"], ""):
            self.expect("ALGORITHM_DENIED", token({"alg": value}))
        head, body, _ = token({"alg": "none"}).split(".")
        self.expect("ALGORITHM_DENIED", f"{head}.{body}.")
        self.expect("ALGORITHM_DENIED", token({"alg": "ES256"}))
        self.expect("SIGNER_UNKNOWN", token({"alg": "ES256", "kid": "none"}))
        self.expect("SIGNER_UNKNOWN", token({"alg": "ES256", "kid": GONE}))
        self.expect("ALGORITHM_DENIED", token({"alg": GONE, "kid": GONE}))
        only = self.verifier(entry(allowedAlgorithms=["ES256"], jwks={"keys": [ec_key()]}))
        self.expect("ALGORITHM_DENIED", token(), verifier=only)
        for value in (GONE, None, "ED", "ed ", "", 1, ["ed"]):
            self.expect("SIGNER_UNKNOWN", token({"kid": value}))

    def test_the_signature(self):
        head, body, end = token().split(".")
        raw = base64.urlsafe_b64decode(end + "==")
        for value in ("", b64(b"\0" * 64), b64(b"x"), b64(raw[:-1] + bytes([raw[-1] ^ 1]))):  # the last byte is 0 already in one of 16 signatures
            self.expect("SIGNATURE_INVALID", f"{head}.{body}.{value}")
        changed = b64(claims_text(sub="mallory").encode())
        self.expect("SIGNATURE_INVALID", f"{head}.{changed}.{end}")
        self.expect("SIGNATURE_INVALID", token(key=ED_OTHER))
        for alg, kid in (("ES256", "ec"), ("RS256", "rs")):
            head, body, end = token({"alg": alg, "kid": kid}).split(".")
            for value in ("", b64(b"\0" * 64), b64(b"\0" * 256), b64(b"\xff" * 64), b64(b"\0" * 63)):
                self.expect("SIGNATURE_INVALID", f"{head}.{body}.{value}")

    def test_an_es256_signature_has_one_length(self):
        head, body, end = token({"alg": "ES256", "kid": "ec"}).split(".")
        raw = base64.urlsafe_b64decode(end + "==")
        self.expect(None, f"{head}.{body}.{b64(raw)}")
        self.expect("SIGNATURE_INVALID", f"{head}.{body}.{b64(raw[:32] + bytes(1) + raw[32:])}")

    def test_the_audience(self):
        for value in ("aud-policy", ["aud-policy"], ["account", "aud-policy", ""], ["aud-policy", "aud-policy"]):
            self.expect(None, token(aud=value))
        for value in (None, "", [], "account", "AUD-POLICY", 1, {"aud-policy": 1}, ["aud-policy", 1], ["aud-policy", None], [["aud-policy"]],
                      ["aud-policy", "aud-usage"], ["aud-policy", "console"], "aud-usage", "console"):
            with self.subTest(value=value):
                self.expect("AUDIENCE_MISMATCH", token(aud=value))
        both = self.verifier(entry(), second(audiences={"policy-decision": "aud-policy", "usage-ledger": "foreign"}, clientIds=["foreign-client"]))
        self.expect(None, token(aud=["aud-policy", "foreign", "foreign-client"]), verifier=both)

    def test_a_service_without_a_row_starts_and_refuses_every_person(self):
        self.expect("AUDIENCE_MISMATCH", token(), verifier=self.verifier(service="governance-service"))
        self.expect("AUDIENCE_MISMATCH", token(aud=[]), verifier=self.verifier(service="governance-service"))
        half = self.verifier(entry(), second(audiences={"governance-service": "aud-gov"}), service="governance-service")
        self.expect("AUDIENCE_MISMATCH", token(aud="aud-gov"), verifier=half)
        self.expect(None, token(iss=OTHER, aud="aud-gov", tenant="two", key=ED_OTHER), verifier=half)
        self.expect("SIGNATURE_INVALID", token(key=ED_OTHER), verifier=half)
        with self.assertRaises(ValueError):
            self.verifier(service="policy-decison")

    def test_the_subject_and_the_form_of_the_jti(self):
        for value in ("a", "a" * 200, "\U0001f600" * 200, "a\u200bb", "é"):
            self.expect(None, token(sub=value, jti=value))
        for value in ("", "a" * 201, "a b", "a\u00a0b", "a\u3000", "\x00", "a\n", "\x7f", "\x85", None, 1, ["a"], {}):
            self.expect("TOKEN_MALFORMED", token(sub=value))
            self.expect("TOKEN_MALFORMED", token(jti=value))
        self.expect(None, token(jti=GONE))

    def test_the_tenant_claim_is_one_text(self):
        for value in ("two", "One", "one ", "", None, 1, True, ["one"], {"one": {"id": "1"}}, {}, []):
            self.expect("TENANT_MISMATCH", token(tenant=value))

    def test_the_times(self):
        for name in ("iat", "exp", "nbf"):
            for text in ("null", "true", "false", "-0", "-1", f"{T}.0", f"{T}e0", "1E9", f'"{T}"', "[]", str(GREATEST + 1), "9" * 4300):
                with self.subTest(name=name, text=text[:20]):
                    claims = claims_text(**{name: "HERE"}).replace('"HERE"', text)
                    self.expect("TOKEN_LIFETIME_INVALID", raw_token(json.dumps(HEADER).encode(), claims.encode()))
        self.expect("TOKEN_LIFETIME_INVALID", token(exp=GREATEST))
        self.expect("TOKEN_NOT_YET_VALID", token(nbf=GREATEST))
        self.expect(None, token(nbf=0))

    def test_life_begin_and_end_at_their_limits(self):
        for iat, exp, reason in ((T - 60, T + 540, None), (T - 60, T + 541, "TOKEN_LIFETIME_INVALID"), (T, T, "TOKEN_LIFETIME_INVALID"), (T + 5, T + 4, "TOKEN_LIFETIME_INVALID"),
                                 (T + 30, T + 60, None), (T + 31, T + 60, "TOKEN_NOT_YET_VALID"), (T - 60, T + 1, None), (T - 60, T, "TOKEN_EXPIRED"), (T - 60, T - 1, "TOKEN_EXPIRED")):
            with self.subTest(iat=iat - T, exp=exp - T):
                self.expect(reason, token(iat=iat, exp=exp))
        self.expect(None, token(nbf=T + 30))
        self.expect("TOKEN_NOT_YET_VALID", token(nbf=T + 31))
        self.expect(None, token(exp=T + 1), now=NOW + timedelta(milliseconds=999))
        self.expect("TOKEN_EXPIRED", token(exp=T + 1), now=NOW + timedelta(seconds=1))
        self.expect("TOKEN_NOT_YET_VALID", token(iat=T + 31, exp=T + 60), now=NOW + timedelta(milliseconds=999))
        self.expect(None, token(), now=NOW.astimezone(timezone(timedelta(hours=8))))
        with self.assertRaises(ValueError):
            self.reason(token(), now=NOW.replace(tzinfo=None))

    def test_other_claims_pass_and_are_not_kept(self):
        person = self.verifier().verify(token(azp="console", roles=["admin"], realm_access={"roles": ["x"]}, organizationId="org-9", kind="WORKLOAD"), now=NOW)
        self.assertEqual(person.organization_id, "org-1")
        self.assertNotIn("admin", repr(person))

    def test_the_first_broken_row_gives_the_name(self):
        rows = [
            ("TOKEN_MALFORMED", {}, {"exp": GONE}), ("ISSUER_UNKNOWN", {}, {"iss": "https://idp.example.test/none"}), ("TOKEN_MALFORMED", {"typ": "x"}, {}),
            ("TOKEN_MALFORMED", {"crit": []}, {}), ("TOKEN_MALFORMED", {}, {"cnf": {}}), ("ALGORITHM_DENIED", {"alg": "none"}, {}), ("SIGNER_UNKNOWN", {"kid": "x"}, {}), ("SIGNATURE_INVALID", None, {}),
            ("AUDIENCE_MISMATCH", {}, {"aud": []}), ("TOKEN_MALFORMED", {}, {"sub": ""}), ("TOKEN_MALFORMED", {}, {"jti": ""}), ("TENANT_MISMATCH", {}, {"tenant": "x"}),
            ("TOKEN_LIFETIME_INVALID", {}, {"iat": True}), ("TOKEN_LIFETIME_INVALID", {}, {"exp": T + 9999}), ("TOKEN_NOT_YET_VALID", {}, {"nbf": T + 99}), ("TOKEN_EXPIRED", {}, {"exp": T - 1}),
        ]
        tried = 0
        for (first, head1, body1), (_, head2, body2) in itertools.combinations(rows, 2):
            if set(body1) & set(body2):
                continue
            header = {**(head1 or {}), **(head2 or {})}
            bad = head1 is None or head2 is None
            with self.subTest(first=first, header=str(header), claims=str({**body1, **body2})):
                self.expect(first, token(header, key=ED_OTHER if bad else ED, **{**body1, **body2}))
            tried += 1
        self.assertGreater(tried, 95)

    def test_no_text_of_a_token_stands_in_a_refusal(self):
        for value in (token(sub="secret name"), token(aud="secret-aud"), "secret"):
            with self.assertRaises(TokenRefused) as caught:
                self.verifier().verify(value, now=NOW)
            self.assertNotIn("secret", f"{caught.exception!r} {caught.exception}")
            self.assertIsNone(caught.exception.__cause__)
            self.assertTrue(caught.exception.__suppress_context__ or caught.exception.__context__ is None)

    def test_no_bytes_make_another_error_than_a_refusal(self):
        chance, verifier, good = random.Random(6), self.verifier(), token()
        for _ in range(3000):
            text = list(good)
            for _ in range(chance.randint(1, 4)):
                text[chance.randrange(len(text))] = chance.choice("ABCxyz019-_.=")
            self.reason("".join(text), verifier=verifier)
        values = [None, True, 0, -1, 1.5, "", "x", [], {}, [[]], {"a": None}, "\U0001f600", GREATEST + 1, 10 ** 400]
        for _ in range(1500):
            header = {name: chance.choice(values) for name in HEADER if chance.random() < 0.3}
            claims = {name: chance.choice(values) for name in (*CLAIMS, "jti", "nbf") if chance.random() < 0.3}
            self.reason(token(header, **claims), verifier=verifier)


class DigestTests(Case):
    def digest(self, value, **more):
        return self.verifier(**more).verify(value, now=NOW).token_identity_digest

    def test_the_recipe(self):
        value = token(jti="7")
        signed = value.rsplit(".", 1)[0]
        self.assertEqual(self.digest(value), "sha256:" + hashlib.sha256(ISSUER.encode() + b"\0" + signed.encode()).hexdigest())

    def test_it_names_the_token_and_not_the_jti_or_the_signature(self):
        self.assertNotEqual(self.digest(token(jti="7")), self.digest(token(jti="7", exp=T + 239)))
        self.assertNotEqual(self.digest(token()), self.digest(token(exp=T + 239)))
        signed = token({"alg": "ES256", "kid": "ec"}).rsplit(".", 1)[0]
        one, two = (f"{signed}.{b64(sign(signed, 'ES256'))}" for _ in range(2))
        self.assertNotEqual(one, two)
        self.assertEqual(self.digest(one), self.digest(two))


class JtiOwnerTests(Case):
    def test_one_jti_belongs_to_one_user_until_the_token_ends(self):
        verifier = self.verifier()
        self.expect(None, token(jti="7"), verifier=verifier)
        self.expect(None, token(jti="7"), verifier=verifier)
        self.expect("TOKEN_IDENTITY_CONFLICT", token(jti="7", sub="bob"), verifier=verifier)
        self.expect(None, token(jti="8", sub="bob"), verifier=verifier)
        late = {"jti": "7", "sub": "bob", "iat": T + 200, "exp": T + 400}
        self.expect("TOKEN_IDENTITY_CONFLICT", token(**late), now=NOW + timedelta(seconds=239), verifier=verifier)
        self.expect(None, token(**late), now=NOW + timedelta(seconds=240), verifier=verifier)

    def test_the_later_end_counts(self):
        for ends in ((T + 100, T + 200), (T + 200, T + 100)):
            verifier = self.verifier()
            for exp in ends:
                self.expect(None, token(jti="7", exp=exp), verifier=verifier)
            bob = token(jti="7", sub="bob", iat=T + 100, exp=T + 400)
            self.expect("TOKEN_IDENTITY_CONFLICT", bob, now=NOW + timedelta(seconds=199), verifier=verifier)
            self.expect(None, bob, now=NOW + timedelta(seconds=200), verifier=verifier)

    def test_only_an_accepted_token_claims(self):
        verifier = self.verifier()
        for bad in (token(jti="7", exp=T - 1), token(jti="7", key=ED_OTHER), token(jti="7", aud="x"), token(jti="7", tenant="x")):
            self.assertIsNotNone(self.reason(bad, verifier=verifier))
        self.expect(None, token(jti="7", sub="bob"), verifier=verifier)

    def test_two_issuers_may_use_one_jti(self):
        verifier = self.verifier(entry(), second())
        self.expect(None, token(jti="7"), verifier=verifier)
        self.expect(None, token(jti="7", sub="bob", iss=OTHER, tenant="two", key=ED_OTHER), verifier=verifier)

    def test_each_accepted_token_of_the_user_makes_the_claim_the_newest(self):
        verifier = self.verifier(owners=JtiOwners(2))
        for jti, end in (("1", 240), ("2", 240), ("1", 200), ("3", 240)):
            self.expect(None, token(jti=jti, exp=T + end), verifier=verifier)
        self.expect("TOKEN_IDENTITY_CONFLICT", token(jti="1", sub="bob"), verifier=verifier)
        self.expect(None, token(jti="2", sub="bob"), verifier=verifier)

    def test_the_store_holds_16384_claims(self):
        owners = JtiOwners()
        for index in range(16384):
            self.assertTrue(owners.claim(ISSUER, str(index), "alice", 100, 1))
        self.assertFalse(owners.claim(ISSUER, "0", "bob", 100, 1))
        self.assertTrue(owners.claim(ISSUER, "0", "alice", 100, 1))
        self.assertFalse(owners.claim(ISSUER, "1", "bob", 100, 1))
        self.assertTrue(owners.claim(ISSUER, "more", "alice", 100, 1))
        self.assertFalse(owners.claim(ISSUER, "2", "bob", 100, 1))
        self.assertTrue(owners.claim(ISSUER, "1", "bob", 100, 1))

    def test_a_full_store_loses_the_ended_claims_first_and_then_the_oldest(self):
        verifier = self.verifier(owners=JtiOwners(2))
        self.expect(None, token(jti="1"), verifier=verifier)
        self.expect(None, token(jti="2", exp=T + 10), verifier=verifier)
        later = NOW + timedelta(seconds=10)
        self.expect(None, token(jti="3"), now=later, verifier=verifier)
        self.expect("TOKEN_IDENTITY_CONFLICT", token(jti="1", sub="bob"), now=later, verifier=verifier)
        self.expect(None, token(jti="4"), now=later, verifier=verifier)
        self.expect("TOKEN_IDENTITY_CONFLICT", token(jti="3", sub="bob"), now=later, verifier=verifier)
        self.expect(None, token(jti="1", sub="bob"), now=later, verifier=verifier)
        for size in (0, -1, True, 16385):
            with self.assertRaises(ValueError):
                JtiOwners(size)


class RegistryTests(Case):
    def refused(self, raw):
        with self.assertLogs("planeon_trust.common.access_token", "ERROR") as logged, self.assertRaises(RegistryRefused) as caught:
            load_registry(raw)
        self.assertEqual(caught.exception.reason_code, "REGISTRY_REFUSED")
        return " ".join(logged.output)

    def test_the_whole_form(self):
        load_registry(registry())
        for raw in (None, [], {}, {**registry(), "extra": 1}, {**registry(), "issuers": []}, {**registry(), "issuers": {}}, {"issuers": [entry()]},
                    {**registry(), "schemaVersion": "harness.planeon.ai/oidc-tenant-registry/v1alpha1"}, {**registry(), "issuers": [entry(), 1]}):
            self.refused(raw)
        for name in entry():
            short = entry()
            del short[name]
            self.refused(registry(short))
        self.refused(registry(entry(extra=1)))

    def test_every_value(self):
        bad = {
            "issuer": ["https://\u00fcber.example.test", "https://idp.example.test/\u00fc", "https://alice\u0040idp.example.test", "https://alice:x\u0040idp.example.test/a", "https://:443", "https://:443/a", "https://idp.example.test:",
                       "https://idp.example.test:x", "https://idp.example.test:123456", "https://[::1]/a", "https://idp.example.test\\a", "https://idp%2eexample.test", "", "http://idp.example.test", "HTTPS://idp.example.test", "https:///realms", ISSUER + "/?x", ISSUER + "?x", ISSUER + "#x", ISSUER + " x", "https://", None, "https://" + "a" * 200],
            "organizationId": ["", "a b", "a\n", "a" * 201, None, 1], "tenantValue": ["", "a b", "\x00", None, ["one"]],
            "tenantClaim": ["", "a b", None, "iss", "aud", "sub", "iat", "nbf", "exp", "jti"],
            "allowedAlgorithms": [[], ["none"], ["HS256"], ["EdDSA", "EdDSA"], "EdDSA", None, [["EdDSA"]], ["EdDSA"]], "tokenType": ["jwt", "AT+JWT", "", None, ["JWT"]],
            "audiences": [{}, [], None, {"policy-decison": "a"}, {"policy-decision": ""}, {"policy-decision": None}, {"policy-decision": ["a", "b"]},
                          {"policy-decision": "a", "usage-ledger": "a"}, {"policy-decision": "console"}, {1: "a"}],
            "clientIds": [[], [""], [None], ["a", "a"], "console", ["x", "aud-policy"]], "audiencesForPersonsOnly": [False, None, 1, "true", [True]],
            "clockSkewSeconds": [-1, 121, True, 1.0, "1", None], "maximumTokenLifetimeSeconds": [59, 3601, True, 60.0, None],
        }
        for name, values in bad.items():
            for value in values:
                with self.subTest(name=name, value=str(value)[:30]):
                    self.refused(registry(entry(**{name: value})))
        for name, values in {"clockSkewSeconds": [0, 120], "maximumTokenLifetimeSeconds": [60, 3600], "clientIds": [["a b", "x" * 201]],
                             "audiences": [{service: f"a {service}" for service in SERVICES}], "tokenType": ["JWT"],
                             "issuer": ["https://idp.example.test:8443", "https://idp.example.test:8443/a:b@c", "https://IDP_1.example.test/%C3%BC/", "https://idp"]}.items():
            for value in values:
                load_registry(registry(entry(**{name: value})))

    def test_the_keys(self):
        weak, point = rsa.generate_private_key(65537, 1024), {**ec_key(), "y": number(1, 32)}
        for keys in ([], [None], [ed_key(ED), ed_key(ED_OTHER)], [{**ed_key(ED), "kid": ""}], [{**ed_key(ED), "use": "enc"}], [{**ed_key(ED), "d": "x"}], [{**ed_key(ED), "kty": "EC"}],
                     [{**ed_key(ED), "alg": "ES256"}], [{**ed_key(ED), "crv": "X25519"}], [{**ed_key(ED), "x": "AA"}], [{**ed_key(ED), "x": ed_key(ED)["x"] + "="}], [{**ec_key(), "x": "A" * 42}],
                     [point], [rsa_key(weak)], [{**rsa_key(), "e": "AA"}], [{**rsa_key(), "e": "Ag"}], [{**rsa_key(), "e": "AQ"}], [{**rsa_key(), "e": "BA"}], [{**ed_key(ED), "x": "A" * 42 + "B"}], [{**rsa_key(), "n": 5}], [{**rsa_key(), "kid": 5}]):
            with self.subTest(keys=str(keys)[:80]):
                self.refused(registry(entry(jwks={"keys": keys})))
        for jwks in (None, [], {"keys": {}}, {"keys": [ed_key(ED)], "extra": 1}):
            self.refused(registry(entry(jwks=jwks)))
        self.refused(registry(entry(allowedAlgorithms=["ES256"], jwks={"keys": [ec_key(), ed_key(ED)]})))

    def test_a_slash_at_the_end_of_an_issuer_is_a_letter(self):
        for own, other in ((ISSUER, ISSUER + "/"), (ISSUER + "/", ISSUER)):
            verifier = self.verifier(entry(issuer=own))
            self.expect(None, token(iss=own), verifier=verifier)
            self.expect("ISSUER_UNKNOWN", token(iss=other), verifier=verifier)
        both = self.verifier(entry(), second(issuer=ISSUER + "/"))
        self.expect(None, token(), verifier=both)
        self.expect(None, token(iss=ISSUER + "/", tenant="two", key=ED_OTHER), verifier=both)
        self.expect("SIGNATURE_INVALID", token(iss=ISSUER + "/"), verifier=both)

    def test_two_issuers(self):
        self.refused(registry(entry(), entry(organizationId="org-2")))
        for value in ("two", "one"):
            with self.subTest(tenantValue=value):
                self.assertIn("an organization stands twice", self.refused(registry(entry(), second(organizationId="org-1", tenantValue=value))))
        load_registry(registry(entry(), second(tenantValue="one")))
        load_registry(registry(entry(), second(jwks={"keys": [ed_key(ED_OTHER, "ed")]})))

    def test_the_reason_is_logged_without_values(self):
        text = self.refused(registry(entry(tenantValue="secret value")))
        self.assertIn("tenantValue", text)
        self.assertNotIn("secret", text)

    def test_a_key_has_one_spelling_and_can_be_used(self):
        prime, numbers = 2**256 - 2**224 + 2**192 + 2**96 - 1, RSA.public_key().public_numbers()
        zero = lambda value: b64(b"\0" + value.to_bytes((value.bit_length() + 7) // 8, "big"))
        for key in ({**rsa_key(), "n": number(numbers.n + 1)}, {**rsa_key(), "n": zero(numbers.n)}, {**rsa_key(), "e": zero(numbers.e)}, {**rsa_key(), "e": "AAAD"},
                    {**ec_key(), "x": number(prime, 32)}, {**ec_key(), "y": number(prime, 32)}, {**ec_key(), "x": number(prime + 5, 32)}, {**ec_key(), "y": number(2**256 - 1, 32)}):
            with self.subTest(key=str(key)[-60:]):
                self.refused(registry(entry(jwks={"keys": [key]})))

    def test_the_same_point_with_the_prime_added_is_refused(self):
        prime = 2**256 - 2**224 + 2**192 + 2**96 - 1
        for x, y in POINTS:
            load_registry(registry(entry(jwks={"keys": [{**ec_key(), "x": number(x, 32), "y": number(y, 32)}]})))
            x, y = (x + prime, y) if x < y else (x, y + prime)
            self.refused(registry(entry(jwks={"keys": [{**ec_key(), "x": number(x, 32), "y": number(y, 32)}]})))

    def test_an_ed25519_key_is_a_sound_point_since_one_signature_would_fit_every_message_under_a_weak_one(self):
        prime = 2**255 - 19
        eight = 2707385501144840649318225287225658788936804267575313519463743609750303402022
        weak, no_point, second_spelling = [0, 1, prime - 1, eight, prime - eight], [2, 7], [prime + more for more in range(19)]
        for y in (value + sign for value in weak + no_point + second_spelling for sign in (0, 2**255)):
            with self.subTest(y=y):
                self.refused(registry(entry(jwks={"keys": [{**ed_key(ED), "x": b64(y.to_bytes(32, "little"))}]})))
        for _ in range(200):
            load_registry(registry(entry(jwks={"keys": [ed_key(ed25519.Ed25519PrivateKey.generate())]})))

    def test_a_number_with_too_many_digits_refuses_the_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "registry.json"
            path.write_text(json.dumps(registry()).replace('"clockSkewSeconds": 30', '"clockSkewSeconds": ' + "9" * 4301), "utf-8")
            with self.assertLogs("planeon_trust.common.access_token", "ERROR") as logged, self.assertRaises(RegistryRefused):
                load_registry_file(path)
            self.assertIn("strict JSON", logged.output[0])

    def test_the_size_of_a_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path, text = Path(folder) / "registry.json", json.dumps(registry())
            path.write_text(text + " " * (1048576 - len(text)), "utf-8")
            load_registry_file(path)
            path.write_text(text + " " * (1048577 - len(text)), "utf-8")
            with self.assertLogs("planeon_trust.common.access_token", "ERROR"), self.assertRaises(RegistryRefused):
                load_registry_file(path)

    def test_a_file_is_read_strictly(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "registry.json"
            path.write_text(json.dumps(registry()), "utf-8")
            self.assertEqual(set(load_registry_file(path)), {ISSUER})
            text = json.dumps(registry())
            for bad in (text[:-1] + ', "issuers": []}', text.replace('"clockSkewSeconds": 30', '"clockSkewSeconds": 30.0'), text.replace('"clockSkewSeconds": 30', '"clockSkewSeconds": -0'), "", text + "x"):
                path.write_text(bad, "utf-8")
                with self.assertLogs("planeon_trust.common.access_token", "ERROR"), self.assertRaises(RegistryRefused):
                    load_registry_file(path)
            with self.assertLogs("planeon_trust.common.access_token", "ERROR"), self.assertRaises(RegistryRefused):
                load_registry_file(Path(folder) / "none.json")

    def test_a_later_change_of_the_input_changes_nothing(self):
        raw = registry()
        loaded = load_registry(raw)
        kept = copy.deepcopy(raw)
        raw["issuers"][0]["audiences"]["policy-decision"] = "other"
        raw["issuers"][0]["clientIds"].append("account")
        self.assertNotEqual(raw, kept)
        AccessTokenVerifier(loaded, service="policy-decision").verify(token(aud=["aud-policy", "account"]), now=NOW)


if __name__ == "__main__":
    unittest.main()
