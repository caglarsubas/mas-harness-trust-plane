# Planeon MAS Harness Trust Plane

Offline-first, modular trust and lifecycle services for the Planeon enterprise
multi-agent platform. This repository owns the security/safety,
governance/AgentOps, observability/FinOps, and evaluation/assurance harnesses as
independently selectable capabilities.

TRUST-001 provides the dependency-minimal foundation:

- locally configured OIDC verification with server-derived tenant identity;
- signed, tenant-bound policy activation and explicit last-known-good state;
- a loopback-only OPA decision adapter and fail-closed local client;
- metadata-only bounded caching and atomic decision/audit/outbox recording;
- PostgreSQL role, RLS, least-privilege, and append-only migration authority;
- an install-inert Helm chart requiring operator-supplied immutable images and
  existing Secret references; and
- signed, deny-all-outbound, credential-free self-hosted verification.

## Commands

```console
make prefetch
make policy-vectors
make security
make zero-bill
```

The prefetch target only verifies the preinstalled digest-locked toolchain. It
never downloads or installs a dependency. OPA, PostgreSQL, OIDC, Kubernetes,
OpenShift, and image execution are not claimed by offline unit evidence; their
deployment/runtime/security/assurance states remain `NOT_RUN_ENV_UNAVAILABLE`.

The chart in `mas-harness-distribution` is the one for installing the `policy-decision` program;
`deploy/helm/policy-decision` here does not fit the program's settings and is not used for it.

## The policy-decision program

`services/policy-decision/app.py` reads `settings.json` in the folder that `PLANEON_SETTINGS_DIR`
names; `src/planeon_trust/common/settings.py` lists its members.

- Calls: `listenAddress` and `callPort`, with TLS 1.3 alone. Without a certificate it listens on
  `127.0.0.1` and nowhere else.
- Health: `healthPort` at the same address, always without TLS, with `GET /health/live` and
  `GET /health/ready` alone. The network rules must keep it for the cluster's own node.
- It ends with 64 for a wrong setting and with 65 for a port that it cannot have.
- At most 64 connections at a time on each port, 10 seconds for a question to arrive, and 65,536
  bytes for its head. Callers that say nothing can hold all places for that time; the closed network
  is what holds against it.

Still to come, and needed before a release: mutual TLS, after the cluster's own token for a
program. Until then a caller is known by its token or its key, and nothing here is mutually
authenticated.
