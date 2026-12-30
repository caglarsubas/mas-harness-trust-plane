# Vector set r2 for TRUST-SAFE-OPA-001 (OPA 1.23.3 as a sidecar)

2026-12-28 10:38:20 +0800 Author: Build-R12-ConformanceLabs. Comes after set r1 60ccdf53.
Sources: EXTRACT-OPA-CONTRACT.r0.md 562fd66b and ANSWERS-OPA-CONTRACT.r0.md d0313bc9, which goes before it.
No line of the adapter, its tests or the lane-work of Build-R09 was read. No engine was run and no engine has parsed
the Rego files: they are written from knowledge of the language only.

## Files
- `cases.json`: all cases, by group. `starts.json`: the start lines that a case names.
- `policies/<name>/`: the Rego files and `data.json` of one policy. `policy-digests.json`: its digest by answer 11,
  computed by the author; the packer must come to the same.
- `inputs/`: one engine request body a file. `manifests/`, `writes/`, `replies/`, `second-bundle/`: what a case names.
- `NOT-IN-THIS-SET.r1.md`: what this set does not show, with the expectation.
- `SHA256SUMS`: the seal over every other file.

## How to read a case
- `through` says where to ask: `adapter`; `service` (with a token made for the input's organizationId and subjectId, and
  the question made of action, resource, attributes and mutation); `ready` (the ready check); `maker`; `start`.
- `organization` stands in every case with `through` `service` or `ready`, and in no other: the organization whose
  policy the service holds as active, written as in the inputs. The runner sets the service up for it. The token is
  still made from the input: in ORG-04 the two differ on purpose. A case with steps keeps one organization throughout.
- `policy` is what the engine holds, `activePolicy` what the service holds. They differ only on purpose.
- `expect` is a list and every line must hold. `at` says where it is seen.
- `{"decision": {...}}` through the adapter: equal in all four members. Through the service: allowed, reasonCode and
  obligations are compared, ttlSeconds is not, for the contract does not say what a kept answer shows there.
- `{"allowed": false, "refused": true}`: no decision by the policy. The line `..., name` with `finer: true` is the
  second, finer check. If only a finer line fails, report it by itself; the first check still counts.
- `basis`: `contract` = the extract or the answers say it; `engine` = it rests on my knowledge of the engine;
  `reading` = a tolerance or reading of mine, with a note.
- `@POLICY_DIGEST@` in an input, a manifest or a reply is the digest of `activePolicy`. `@FIRST_19_CHARACTERS@`,
  `@UPPER_CASE_HEX@` ("sha256:" stays as it is) and `@WITHOUT_sha256:@` are made from it. The runner puts them in and
  changes nothing else. A reply file gives status, headers and body; the listener adds Content-Length.

## Rules for the runner
1. Every case starts with a new adapter or service and a new engine; steps say what changes. One engine at a time.
2. A line `at: engine` is checked on the engine's own bytes. If it fails, the case is VOID and goes to the hub: my
   knowledge of the engine was wrong. The same holds for `basis: engine` on another line.
3. A refusal counts only if the question reached the engine or the peer, seen there. If not, the case is VOID. This
   does not apply where nothing listens (OUT-05, step 3 of OUT-07 to OUT-14), where 0 is expected, and to BND-13.
4. OUT-06 to OUT-14 count only if step 1 gave its answer, and step 3 comes after the engine is seen to be gone.
5. NET-04 counts only with NET-05: the control must see something.
6. The mark `testCase` is in every question and no policy looks at it. The policies decide by `action`.
7. No expected answer is edited. A wrong one goes back to the author with the reason and comes again as a new set.

## Against set r1
One new member in 24 cases of `cases.json`: `organization`, for the form gave a runner no place to know it from.
Besides that only this README and `SHA256SUMS` differ. No expected value, other member, file or order changed; so the
member `set` in `cases.json` and the name of `NOT-IN-THIS-SET.r1.md` still say r1.

## Against set r0
- `allow` is now `allowed`, an allow has the reasonCode ALLOW, every input has the seven members, and every policy has
  a data.json.
- Gone: one policy for two organizations (r0 ORG-04 to 07), the cancelled call (r0 OUT-03), http.send against a
  network wall (r0 DOR-07 to 09). In their place: another organization is refused, and the maker makes no bundle.
- New: the maker's rule, order by code point, the limits of answer 3, kept answers, ready, forbidden member names.

## Small points left open; no case waits for them
- Q-A. Answer 7 refuses `net` "followed by a dot or a square bracket", and then "a variable called `net`". Is a variable
  `net` without dot or bracket refused? No case; DOR-17 uses it with a bracket.
- Q-B. The result is a bare true, no object: which of the names? FRM-32 checks only that it is refused.
- Q-C. A question after the policy is revoked: is it POLICY_UNAVAILABLE? BND-13 checks only that it is refused.
- Q-D. Which ttlSeconds does the service show for a kept answer: the policy's, or the rest of the time? Not compared.
