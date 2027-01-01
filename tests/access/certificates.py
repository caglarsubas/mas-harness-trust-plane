"""Certificates that live for an hour, for trying TLS out. The keys are new in each run and are never kept."""

from __future__ import annotations

import ssl
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import NameOID

NAME = "planeon-policy-decision"


class Authority:
    """One made-up authority, with the certificates that it gives out."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        folder.mkdir(parents=True)
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"made-up authority {folder.name}")])
        self.file = folder / "ca.crt"
        self.file.write_bytes(self._sign(self._name, self._key.public_key(), x509.BasicConstraints(ca=True, path_length=0), []))

    def _sign(self, subject: x509.Name, key: ec.EllipticCurvePublicKey, basic: x509.BasicConstraints, names: list[x509.GeneralName]) -> bytes:
        at = datetime.now(timezone.utc)
        usage = x509.KeyUsage(
            digital_signature=not basic.ca, key_cert_sign=basic.ca, crl_sign=basic.ca, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False,
        )
        own = self._key.public_key()
        built = (
            x509.CertificateBuilder().subject_name(subject).issuer_name(self._name).public_key(key).serial_number(x509.random_serial_number())
            .not_valid_before(at - timedelta(minutes=5)).not_valid_after(at + timedelta(hours=1))
            .add_extension(basic, critical=True).add_extension(usage, critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(own), critical=False)
        )
        if names:
            built = built.add_extension(x509.SubjectAlternativeName(names), critical=False)
        return built.sign(self._key, hashes.SHA256()).public_bytes(Encoding.PEM)

    def give(self, what: str, *, name: str = NAME, password: bytes | None = None) -> dict[str, str]:
        """The two settings of a program. The certificate is for the name and for this machine's own addresses."""
        key = ec.generate_private_key(ec.SECP256R1())
        names = [x509.DNSName(name), x509.IPAddress(ip_address("127.0.0.1")), x509.IPAddress(ip_address("::1"))]
        certificate, secret = self.folder / f"{what}.crt", self.folder / f"{what}.key"
        certificate.write_bytes(self._sign(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]), key.public_key(), x509.BasicConstraints(ca=False, path_length=None), names))
        secret.touch(mode=0o600)
        secret.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(password) if password else NoEncryption()))
        return {"tlsCertificateFile": str(certificate), "tlsKeyFile": str(secret)}

    def caller(self, *, latest: ssl.TLSVersion | None = None) -> ssl.SSLContext:
        """What a caller needs that trusts this authority alone."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=str(self.file))
        context.set_alpn_protocols(["http/1.1"])
        if latest is not None:
            context.maximum_version = latest
        return context
