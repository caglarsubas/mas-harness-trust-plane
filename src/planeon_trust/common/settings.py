"""The settings of policy-decision: the folder that PLANEON_SETTINGS_DIR names, and in it settings.json, one flat object.

oidcRegistryFile, policyArtifactFile, policyKeysetFile    needed
listenAddress                                             an address in numbers; 127.0.0.1 if it is not set
callPort, healthPort                                      8443 and 8080
tlsCertificateFile, tlsKeyFile                            both or none; TLS 1.3 for calls. Without them it listens on 127.0.0.1 alone
requestSeconds                                            10 and at most 10; how long a caller may take for the handshake and to send its question
callerId, callerKeyFile                                   both or none: the one program that may ask policy:decideList for a person,
                                                          and the file with its key. Provisional, and without them the route
                                                          is not there.

A file with a key is closed to others, and its group may only read it: that is how a cluster gives it to a program.

A file is named by its place from the folder on, or by its whole path. Everything is read once: a new certificate needs a new
start. No setting can turn TLS off for another address. The policy engine is asked at 127.0.0.1:8181, a fixed address.
"""

from __future__ import annotations

import ipaddress
import os
import ssl
from pathlib import Path
from typing import Any, Mapping

from .json_io import JsonContractError, load_regular_json


VARIABLE = "PLANEON_SETTINGS_DIR"
LOOPBACK = "127.0.0.1"
FILES = ("oidcRegistryFile", "policyArtifactFile", "policyKeysetFile")
PAIRS = (("tlsCertificateFile", "tlsKeyFile"), ("callerId", "callerKeyFile"))
NUMBERS = {"callPort": (8443, 1024, 65535), "healthPort": (8080, 1024, 65535), "requestSeconds": (10, 1, 10)}
TEXTS = (*FILES, "listenAddress", *(name for pair in PAIRS for name in pair))


class StartRefused(RuntimeError):
    """One sentence with the setting's name and never its value."""


def read_settings(environment: Mapping[str, str]) -> dict[str, Any]:
    if not environment.get(VARIABLE):
        raise StartRefused(f"{VARIABLE} is not set")
    try:
        folder = Path(environment[VARIABLE]).resolve()
        given = load_regular_json((folder / "settings.json").resolve(), maximum=65536)
    except (JsonContractError, OSError, RuntimeError, ValueError) as exc:
        raise StartRefused(f"the folder of {VARIABLE} holds no usable settings.json") from exc
    return check_settings(given, folder)


def check_settings(given: object, folder: Path) -> dict[str, Any]:
    if not isinstance(given, dict):
        raise StartRefused("settings.json must be an object")
    if unknown := [number for number, name in enumerate(given, 1) if name not in NUMBERS and name not in TEXTS]:
        raise StartRefused(f"settings.json has an unknown member, number {unknown[0]}")  # its name could be a secret in the wrong place
    settings: dict[str, Any] = {}
    for name, (default, lowest, highest) in NUMBERS.items():
        value = given.get(name, default)
        if type(value) is not int or not lowest <= value <= highest:
            raise StartRefused(f"{name} must be a whole number from {lowest} to {highest}")
        settings[name] = value
    if settings["callPort"] == settings["healthPort"]:
        raise StartRefused("callPort and healthPort must differ")
    for name in TEXTS:
        if name in given and (not isinstance(given[name], str) or not given[name] or "\0" in given[name]):
            raise StartRefused(f"{name} must be a text")
        settings[name] = _file(folder, name, given[name]) if name in given and name.endswith("File") else given.get(name)
    for name in FILES:
        if settings[name] is None:
            raise StartRefused(f"{name} is not set")
    for one, other in PAIRS:
        if (settings[one] is None) != (settings[other] is None):
            raise StartRefused(f"{one} and {other} are set together or not at all")
    settings["listenAddress"] = address = given.get("listenAddress", LOOPBACK)
    if not _is_address(address):
        raise StartRefused("listenAddress must be an address in numbers")
    if address != LOOPBACK and settings["tlsKeyFile"] is None:
        raise StartRefused(f"listenAddress needs tlsCertificateFile and tlsKeyFile: without TLS only {LOOPBACK} is possible")
    return settings


def _file(folder: Path, name: str, value: str) -> Path:
    """A cluster hands files out as links, and json_io follows none. So the links are followed here, once."""
    try:
        return (folder / value).resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise StartRefused(f"{name} names no usable place") from exc


def _is_address(value: str) -> bool:
    """A name would first have to be looked up, and could lead to another place than was meant."""
    try:
        return "%" not in value and str(ipaddress.ip_address(value)) == value
    except ValueError:
        return False


def read_secret(place: Path, name: str) -> bytes:
    """The one reader of every file with a key. It looks at the mode of the file that it has open, not of the name."""
    try:
        with open(place, "rb") as file:
            if os.fstat(file.fileno()).st_mode & 0o037:
                raise StartRefused(f"{name} must be closed to others, and its group may only read it")
            return file.read(65536)
    except OSError as exc:
        raise StartRefused(f"{name} cannot be read") from exc


def tls_context(settings: Mapping[str, Any]) -> ssl.SSLContext | None:
    """TLS 1.3 and nothing older."""
    if settings["tlsKeyFile"] is None:
        return None
    read_secret(settings["tlsKeyFile"], "tlsKeyFile")  # for its mode: the library takes a key by its place alone
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.num_tickets = 0  # every question has a connection of its own, and none takes up an earlier one
    context.set_alpn_protocols(["http/1.1"])
    try:
        context.load_cert_chain(settings["tlsCertificateFile"], settings["tlsKeyFile"], password=lambda: "")  # a key with a password is refused, not asked for
    except (OSError, ValueError) as exc:
        raise StartRefused("tlsCertificateFile and tlsKeyFile are no usable certificate with its key") from exc
    return context
