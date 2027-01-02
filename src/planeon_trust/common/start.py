"""Puts policy-decision together from its settings (settings.py) and starts it."""

from __future__ import annotations

import logging
import os
import sys
from datetime import datetime, timezone
from typing import Any, Mapping

from .access_token import AccessTokenVerifier, load_registry_file
from .asgi import PolicyAsgiApp
from .cache import DecisionCache
from .decide_list import DecideListService, KnownCaller
from .decision import DecisionService
from .listener import serve
from .opa import OpaClient
from .policy import PolicyDenied, PolicyManager
from .settings import StartRefused, read_secret, read_settings, tls_context
from .storage import AtomicMemoryStore


SETTING_REFUSED, PORT_REFUSED = 64, 65  # how the program ends if it cannot start
_LOG = logging.getLogger("policy-decision")


def _caller(settings: Mapping[str, Any]) -> KnownCaller | None:
    if settings["callerId"] is None:
        return None
    key = read_secret(settings["callerKeyFile"], "callerKeyFile")
    try:
        return KnownCaller(settings["callerId"], key.decode("ascii").removesuffix("\n"))
    except ValueError as exc:
        raise StartRefused("callerId or callerKeyFile is not usable") from exc


def make_app(settings: Mapping[str, Any], *, now: datetime) -> PolicyAsgiApp:
    """The engine is not asked here: it may come later than this program, and until then the answer is no."""
    try:
        registry = load_registry_file(settings["oidcRegistryFile"])
    except (ValueError, TypeError) as exc:
        raise StartRefused("oidcRegistryFile names no usable registry of sign-in services") from exc
    cache = DecisionCache()
    policies = PolicyManager(cache.clear)
    try:
        policy = policies.activate(settings["policyArtifactFile"], settings["policyKeysetFile"], now=now)
    except PolicyDenied as exc:
        raise StartRefused(f"the policy is refused: {exc.reason_code}") from exc
    if len(registry) != 1:
        raise StartRefused("the registry must name exactly one sign-in service")
    if {issuer.organization_id for issuer in registry.values()} != {policy.organization_id}:
        raise StartRefused("the registry and the policy must both be for the same one organization")
    store = AtomicMemoryStore()
    service = DecisionService(identity=AccessTokenVerifier(registry, service="policy-decision"), policies=policies, opa=OpaClient(), cache=cache, store=store)
    caller = _caller(settings)
    many = None if caller is None else DecideListService(policies=policies, store=store, organization_id=policy.organization_id, caller=caller)
    return PolicyAsgiApp(service, readiness_organization_id=policy.organization_id, decide_list=many)


def main(environment: Mapping[str, str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(name)s %(message)s")
    try:
        settings = read_settings(os.environ if environment is None else environment)
        tls = tls_context(settings)
        app = make_app(settings, now=datetime.now(timezone.utc).replace(microsecond=0))
        serve(
            app, address=settings["listenAddress"], call_port=settings["callPort"], health_port=settings["healthPort"],
            request_seconds=settings["requestSeconds"], tls=tls, started=lambda: _say(app, tls is not None),
        )
    except StartRefused as exc:
        print(f"policy-decision did not start: {exc}", file=sys.stderr)
        return SETTING_REFUSED
    except OSError as exc:
        print(f"policy-decision cannot listen: {exc.strerror}", file=sys.stderr)
        return PORT_REFUSED
    return 0


def _say(app: PolicyAsgiApp, with_tls: bool) -> None:
    _LOG.info("listening, %s; health has its own port, without TLS", "calls with TLS 1.3 alone" if with_tls else "calls WITHOUT TLS on this machine's own address")
    _LOG.info("decisions are kept in memory and are lost at the end")
    _LOG.info("policy:decideList is %s", "off" if app.decide_list is None else "on, for one caller known by a PROVISIONAL shared key")
