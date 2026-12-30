# The one real run of the pinned policy engine (TRUST-SAFE-OPA-001)

On 28 December 2026 at 10:59:29 UTC the pinned Linux file of Open Policy Agent 1.23.3 was tried against a sealed set
of 109 cases, once, on one rented machine. **109 cases passed, 0 failed and 0 were void. No question that the policy
forbids was allowed.**

Everything that this page rests on lies in this folder or in the code that it names, but for one sentence of the last
paragraph. [README.md](README.md) has the one command that checks it.

## What was run

| What | Value |
|---|---|
| Engine | `opa_linux_amd64_static`, 1.23.3, sha256 `eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c` |
| Cases | `set/`; the sha256 of `set/SHA256SUMS` is its seal, |
| | `fad0288be1461f51078eb726ef0b9856d6b47ad4a9769156b5d040401a0da1de` |
| Record | `run/record.json`, sha256 `4149d530b9511df274be83d3d1b8b379f091ebe54de863ea3b4dbf85615b6fa3` |
| Code | commit `33d708f5c9b944cd2df0d4484eac3efb194ecab9`, tree `e71b81ea32b86ba28773ab1bbb626b2557fd54ac` |
| Code that decides | 54 files with one digest, `10ff31c5fa38ed844c73ff29c47881a73d57918f9c45947cde310f7a76c4c20f` |
| Fixed before the start | set, engine, commit, tree and code, in `approved/expect-run.json` |
| Machine | Linux x86_64, 4 processors, CPython 3.12.3; the rest is in `run/machine.json` |

- **Sealed** means that the author of the cases wrote down the expected answers before the run. By their own accounts
  that author had not read the code, and the author of the code had not read the cases.
- **The cases are open now.** They cannot be used again as questions that the code's author does not know.
- **The commit of the run.** main takes the pull request as one new commit, so the commit of the run, 33d708f, is
  found in the pull request. On main the digest over the 54 files of the code is still 10ff31c5, once
  `approved/ENGINE.json` is put in the place of `adoption/opa/ENGINE.json`, for as long as nobody changes one of these
  files there or adds one in their folders, which README.md names.
- **No service program ran.** The runner built the decision service as an object in its own process, with a store in
  memory and with keys, tokens and signed policies that it made itself. There was no HTTP front, no database and no
  real issuer. 24 cases used this object. 21 of them asked it a question, and in 14 of these the engine was asked too;
  the other three only asked it whether it is ready (BND-15 to BND-17). In every other case the adapter, the bundle
  maker or the start was used directly.

## The cases

| Group | Cases | What they ask |
|---|---|---|
| ANS | 9 | allow, deny, no answer, and policies that fail while they are evaluated |
| FRM | 32 | the form of a decision: order, limits, types, size |
| BND | 17 | whether the answer comes from the active policy: revision, change, rollback, revocation, ready check |
| ORG | 11 | two organizations: whose policy, whose token, forbidden member names |
| OUT | 14 | the engine slow, killed, paused or gone, and answers from memory |
| DOR | 20 | writes to the engine, and policies that would reach out of it |
| NET | 6 | proxy, redirects, attempts to leave, the engine's address |

All 109 verdicts are in `run/verdicts-running.txt`, one line a case. The questions, the expected answers and the
sentences that each case rests on are in `set/cases.json`.

## What it shows

**The adapter and the engine**
- 109 sealed cases were played. 80 of them asked the pinned Linux file of the engine through the adapter of that
  commit. The rest looked at the maker (DOR-07 to DOR-19), the start (NET-04, NET-05), the ready check (BND-15 to
  BND-17) and at refusals before the engine (ORG-04 to ORG-10, NET-06), two of them were answered by a listener of our
  own in the engine's place (NET-02, NET-03), and one was asked while nothing listened (OUT-05). All 80 ended as their
  author had written down before, the names of the refusals included, but for two things: the reason code of an allow,
  which the service does not give, and the seconds that a decision is good for, which the record does not have. See
  "An allow has no reason code" and "Not compared" below.
- In 90 cases the engine was started with the chart's line but for the path of the bundle; in 6 of these the bundle
  had a manifest of its own (BND-02 to BND-06, BND-14). Three other start lines were used on purpose, once each:
  without `--skip-version-check` (NET-05), without a bundle (BND-07) and with two bundles (BND-08). It is the line
  only: not the pod's user, limits or mounts.
- The adapter uses no proxy from the environment (NET-01), and it did not follow the redirects of the set (NET-02,
  NET-03).

**Nothing leaves**
- Idle and asked nothing but whether it is up, with a listener as its proxy, the engine made no attempt to leave in
  the first 60 seconds (NET-04). Without `--skip-version-check` it made at least one (NET-05): it asked for
  `api.github.com:443`. A name lookup, a datagram and a connection past the proxy are counted too; before the start
  one of each was made on purpose, and the counters saw all three. A connection to another port of the machine itself
  is not counted.
- While it ran with our bundle, the engine refused the six writes that were tried (DOR-01 to DOR-06).
- The policies of the set that use a function which leaves the engine get no bundle from our maker, and the refusal
  names the file (DOR-07 to DOR-09, DOR-11, DOR-12, DOR-15). The same holds for the one that reads the engine's
  environment (DOR-10). The maker also refuses a policy that has such a name only in a comment or a text (DOR-13,
  DOR-14), or for a harmless use (DOR-16, DOR-17). Words that only look similar pass (DOR-20).
- A policy that reaches out is stopped by our maker, not by the engine. The engine's own query interface is open to
  any program on the pod's loopback.

**Failure and tenants**
- In the outage and binding cases, with the engine killed, paused, started again or holding another policy, no
  question ended with a wrong yes.
- If the engine is down, slow or holds an old policy, the answer is no. Only a question that changes nothing and that
  was allowed shortly before may be answered from memory. The answer from memory was tried once, less than a tenth of
  a second after the first (OUT-06). That it ends was tried once, after three seconds (OUT-07). The contract's limit
  of 30 seconds was not tried.
- The adapter stops waiting at its deadline. That was tried twice, with half a second (OUT-01, OUT-03). The code sets
  one second unless somebody sets another; no case ran with that.
- A question whose token belongs to another organization than the policy's (ORG-04), or that has a member with one of
  the five forbidden names (ORG-05 to ORG-10), is refused through the service before the engine is asked. Another
  organization's name as an ordinary value is not refused (ORG-11).
- A caller that cancels, and two tenants with two policies at the same time, have no case. Two organizations with the
  same files have the same digest.

**For the gates** of harness-onion, `architecture/research-adoption.json`, commonGates

| Gate | Shown | Not shown |
|---|---|---|
| G3, real engine | the engine's file as a second program on one machine | no pod ran |
| G4, three modes | one: the engine as a second program beside our service's code, | the other two modes |
| | which ran inside the test program | |
| G5, no egress | idle for 60 seconds the engine made no attempt | see "Nothing leaves" |
| G6, failure and tenants | see "Failure and tenants" | see there |
| G7, Linux profile | the engine's part: start without a network, restart (OUT-04), | the pod |
| | change from policy v1 to v2 (BND-09) and back (BND-12) | |

## The code author's own probes

They lie apart, in `run/author-probes.json`, and count for no verdict.
- **25 probes were made, and one went otherwise than its author wanted.** "A dot behind a word of the language":
  wanted was no start and a parse error. Seen was no start and `rego_type_error: undefined function not.http.send`.
  The engine can read this policy but does not know the function. Our maker refuses this policy anyway.
- **Six probes only show that the engine did not start.** Four logs name a parse error, one more did by the runner's
  own note (its text is not here), and one is the probe above.
- **Changing functions.** The engine lists 207 functions and calls eleven of them changing. Our maker lets six of
  these pass: `io.jwt.decode_verify`, `io.jwt.encode_sign`, `io.jwt.encode_sign_raw`, `rand.intn`, `time.now_ns`,
  `uuid.rfc4122`.

## What the verdicts rest on

The 109 cases have 297 expected lines.

| Lines | Rest on | |
|---|---|---|
| 187 | bytes in the record | anybody can work them out again |
| 28 | the bundle maker | `replay/read_record.py` plays it again |
| 58 | the service's own word | nothing in the record contradicts it |
| 19 | the runner's counters | 13 on engine starts, 3 on connections to a listener, |
| | | 2 on attempts to leave, and the outcome of NET-06 |
| 5 | the runner's clock | |

- **An allow has no reason code in the service.** The set wants `ALLOW`; the service answers `null`
  (`src/planeon_trust/common/decision.py`). The runner writes `ALLOW` in its place, before it compares and before it
  records, so the record does not show the `null`. 14 of the 58 lines rest on that, in 13 cases: BND-09, BND-10,
  BND-12 to BND-14, ORG-11, OUT-06 to OUT-08, OUT-10 to OUT-13.
- **Not compared:** `ttlSeconds`, the seconds that a decision is good for, when the question went through the service.
  17 of the 58 lines name a value for it. `set/README.md` says that it is not to be compared there, and the record
  does not have what the service gave.
- **NET-06, the engine's address given as localhost:** the adapter cannot be built for that address. So nothing was
  asked, and the refusal in the record, `ENDPOINT_REFUSED`, is written by the runner.
- **31 of the 58 lines have nothing beside the service's word,** for in that step no question reached an engine. In 16
  the service asked nobody (BND-13, ORG-04 to ORG-10, OUT-06). In 15 it tried, but no engine ran any more (OUT-06 to
  OUT-13). OUT-06 stands in both: its ready check tried, and its second answer came from memory.
- 8 of the 187 are a count of zero questions that reached the engine. They rest on there being no entry.
- **A second question by hand.** In 55 cases the runner itself sent the same bytes once more to the same engine
  process. The 56 lines about the engine's own answer are judged on that second one, not on the adapter's.
- **Exchanges.** The record has 106 questions of the adapter, those of the ready checks among them: 93 went to an
  engine, 2 to our own listener, and 11 to nobody. The adapter's reading of all of them can be played again. In 13 the
  failure itself is the runner's word: 11 connections refused and 2 answers that came too late (OUT-01, OUT-03). The
  one that was cut off (OUT-02) is worked out from its bytes.
- **`OPA_RESPONSE_INVALID`** is the name of the refusal in 20 cases, and each of them wants it: FRM-01, FRM-04 to
  FRM-10, FRM-13, FRM-14, FRM-16, FRM-19 to FRM-21, FRM-24, FRM-26, FRM-27, FRM-29 to FRM-31. In FRM-31 the answer was
  longer than 64 KiB, and the adapter stopped reading it.

## What it does not show

- **The pod:** not from the image, not with the pod's user, limits and mounts; no install, upgrade or recovery in a
  cluster. The signatures of the engine's files were not verified.
- **Chance, and many at once.** The adapter or the service asked one question at a time, and no case was played twice.
  Nothing is shown about questions that come together, nor about how often an answer would come out otherwise.
- **The default deadline** of one second, and the limit of 30 seconds for an answer from memory.
- **The deadline of a case** does not stand in the record. The runner's code takes it from the set, and it shows only
  in the times of the two cases that reached theirs.
- **The time limit of a question that the runner asked by hand** stands in the record, but `replay/read_record.py`
  does not compare it.
- **The service's own audit entry,** and the seconds that a decision of the service, from memory or not, is good for.
- **The bundles that the engine was given.** The record has only the revision that the engine names in its answers.
- **The engine's own log.** The runner keeps it only for a void case, and there is none.
- **A paused engine.** A question to it counts as arrived; whether the engine read it is not known.
- **The engine's file for the Mac.** It met no sealed case, only the made-up ones of `tests/engine/made_up_set.py`.
- What the set itself leaves out: `set/NOT-IN-THIS-SET.r1.md`. More points are under `notShown` in
  `adoption/opa/ENGINE.json`.

**One file is not here.** `run/RESULTS.sha256` names `texts-apart.json`; it did not come home, and the machine is
gone. The runner put texts with an address into it. Only one place in the files here points to it, the log of one of
the author's probes; the runner's note on that log stands beside it, in `run/author-probes.json`. A copy in which
`http://` is cut out of the log exists and is not here either: with these seven characters put back it has the digest
in RESULTS.sha256, and the log names a parse error, as the note says. No verdict needs it.
