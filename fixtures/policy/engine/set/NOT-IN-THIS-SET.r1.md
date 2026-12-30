# Not in this set: what the vectors of r1 do not show, with the expectation

By Build-R12-ConformanceLabs. "Answer n" is a section of ANSWERS-OPA-CONTRACT.r0.md d0313bc9.

## R09's own tests, with a scripted engine
| What the engine sends | Expected | From |
|---|---|---|
| a good reply filled up to exactly 65,536 bytes of body (blanks between members do it) | the decision | answer 4 |
| the same with 65,537 bytes | refused, OPA_RESPONSE_INVALID | answer 4 |
| the same two in chunked transfer coding: only the body without the coding counts | as above | answer 4 |
| status 201 with a good body; status 204 | refused, OPA_NON_SUCCESS | answer 9 |
| two bundles that both name the active digest | refused, OPA_POLICY_MISMATCH | answer 10 |
| one right bundle, and a single revision beside it with another digest | refused, OPA_POLICY_MISMATCH | answer 10 |
| one right bundle, and a single revision beside it with the same digest | the decision | answer 10 |
| a result, but no provenance | refused, OPA_POLICY_MISMATCH | names |
| a third member beside result and provenance | refused, OPA_UNAVAILABLE | names |
| a body that is no JSON, or is cut off | refused, OPA_UNAVAILABLE | names |
| a byte from time to time, past the deadline as a whole | refused, OPA_UNAVAILABLE, at the deadline | answer 6 |

FRM-31 does not show the size limit alone: its 4000 obligations also break the limit of 32.

## Other packets
- The HTTP call that the client of the service cancels: the decision is finished, recorded, sent to nobody and not
  repeated (answer 6). It belongs to the packet that gives the service its start program.
- A bundle made by hand with http.send in it: the signature check before loading, TRUST-IDENTITY-001 (answer 7).

## Without a case, by choice
- An unknown issuer or a wrong organization in the token: refused before the policy is looked at; the contract page
  gives no name and the token's checks are not part of this packet (answer 2).
- More than 1,024 kept answers, and the limits of the question itself (sizes, depth, fractions): the contract states
  them, but they do not touch the engine.
- Which fault is named when a result has two at once.
