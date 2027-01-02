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
- The registry of sign-in services has the form `oidc-tenant-registry/v1alpha2` and names exactly one
  service. guardrail-service and usage-ledger still read `v1alpha1`: they need a file of their own.
- A person's token may have claims that the program does not use. It writes their names once into its
  log, never a value. A token with `cnf` or `authorization_details` is refused.
- A scope in a token limits nothing here, and neither does a limit under any other name: the token
  counts for all that the policy allows the person. So no scope of the sign-in service may mean "less
  than the person" for this service. Go through the names of the claims in one real token before the
  installation and after each change at the sign-in service; the names in the log help with that.
- It ends with 64 for a wrong setting and with 65 for a port that it cannot have.
- At most 64 connections at a time on each port, 10 seconds for a question to arrive, and 65,536
  bytes for its head. Callers that say nothing can hold all places for that time; the closed network
  is what holds against it.

A registry of the form `v1alpha1` is refused at the start. To change one for this program:

1. `schemaVersion` becomes `harness.planeon.ai/oidc-tenant-registry/v1alpha2`.
2. `audiences` becomes an object from a service's name to its audience, such as
   `{"policy-decision": "policy-decision", "experience-gateway": "experience-gateway"}`. Name every
   service of ours for which this sign-in service makes tokens: only a named one is refused beside
   this one. No audience may be the id of a client in `clientIds`: the program does not start with it.
3. `clientIds` is new: the list of the clients with which a person signs in.
4. `tokenType` is new: `JWT` or `at+jwt`, as the sign-in service writes it in the `typ` of the token's header.
5. `audiencesForPersonsOnly` is new and must be `true`: the administrator of the sign-in service states
   that it gives tokens with these audiences to persons only, never to programs, and that it writes the
   organization's claim into persons' tokens alone. No token proves that.

All other members stay, and so does `settings.json`. Change the file together with the program. Each
key in `jwks` has exactly `kty`, `kid`, `use` with `sig`, `alg` and the parts of its kind (`n` and `e`
for RSA). A sign-in service often shows more: leave out further members such as `x5c` and `x5t`, and
every key that is for encryption, or the program does not start.

Still to come, and needed before a release: mutual TLS, after the cluster's own token for a
program. Until then a caller is known by its token or its key, and nothing here is mutually
authenticated.
