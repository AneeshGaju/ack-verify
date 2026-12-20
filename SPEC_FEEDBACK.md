# Spec feedback: ACK-ID core and ACK-Pay core

Notes from implementing the drafts end to end (branch `ack-id-core-rfc` at `2c08f66`; x402 offer-receipt at `59ac597`). Each item says what the text says, the gap, what this implementation does, and a suggested fix. Items marked with a test ID are pinned in `test/spec-feedback.test.ts` or the named test file.

Ordered by how much a second implementer would trip on it.

## ACK-Pay core

**P1. Where the thumbprint lives in an x402 `kid`.** ACK-Pay Section 5 check 1 says "thumbprint rules per ACK-ID core Section 4.1", and 4.1 selects keys only by RFC 7638 thumbprint. But the x402 JWS header puts a DID URL in `kid` (`createJWS` in `signing.ts` writes `{ alg, kid }` with `kid` like `did:web:api.example.com#key-1`). Nothing says where the thumbprint goes. Two implementers will diverge: one compares the fragment, one ignores the fragment and tries every key.
*This implementation:* `kid` MUST be `<signer DID>#<thumbprint>`; anything else is rejected (`test/pay.test.ts`, "rejects a kid with no thumbprint fragment").
*Suggest:* one sentence in Section 3, "The JWS `kid` is the signer's DID followed by `#` and the signing key's RFC 7638 thumbprint."

**P2. Offer and receipt from different sellers.** Section 5 check 3 matches `resourceUrl` and `network` but never says the offer and receipt must share a signer. Without it, a receipt from seller A can be paired with a cheaper offer from seller B for the same URL string.
*This implementation:* same signer DID required by default (`requireSameSigner`, test "rejects an offer signed by a different seller").
*Suggest:* add "both are signed by the same identity" to check 3.

**P3. Which Section 7 rules apply to the trail.** Check 5 says verify the grant "per ACK-ID core Section 7 rules: signature against the owner's keys, `sub` equals `ack.agent`". A third-party auditor has no request, so it cannot check `cnf.jkt` against a possession key, cannot evaluate `constraints`, and usually doesn't know the seller's `aud` identifier. And the grant has normally expired by audit time, so time rules at "now" would fail every old receipt.
*This implementation:* signature against pinned owner keys, `sub == ack.agent`, claim shape, `cnf.jkt` present, no reserved scopes, `crit` rejected, and time rules evaluated at the receipt's `issuedAt` (tests "stays verifiable after the grant expires", "rejects a grant that was not live when the receipt was issued").
*Suggest:* an explicit auditor checklist, including "time rules are evaluated at `issuedAt`".

**P4. Offer expiry for a buyer versus an auditor.** Section 3 says verifiers MUST reject an offer past `validUntil`; Section 5 judges it at `issuedAt`. Read literally, an auditor must reject every offer older than five minutes.
*This implementation:* `verifyOffer` (buyer, before paying) judges against now; `verifyReceipt` judges the offer at `issuedAt`.
*Suggest:* scope the Section 3 sentence to "a buyer evaluating an offer before payment".

**P5. No `typ` on offers and receipts.** ACK-ID Section 9 says every protocol artifact carries a distinct `typ`, and the same seller key signs both offers and receipts with a bare `{alg, kid}` header. Field sets don't overlap enough to confuse today, so the risk is low, but it is the only place one key signs two artifact kinds with nothing in the header to tell them apart.
*Suggest:* note it as an accepted deviation inherited from x402, or propose `typ` values upstream alongside open decision 1.

**P6. Upstream canonicalization nit.** x402's `canonicalize` (`signing.ts`) escapes every control character as `\u00XX`; RFC 8785 requires `\b \t \n \f \r`. Verification works on the signed bytes so nothing breaks, but anyone re-canonicalizing to compare payloads will disagree with x402 on strings containing a newline. Worth a line if the profile ever relies on re-canonicalization.

## ACK-ID core

**F1. The SSRF address list is narrower than the threat.** Section 3.2 names loopback, RFC 1918, link-local and unique-local. A literal implementation allows `0.0.0.0/8`, CGNAT `100.64.0.0/10` (at least one cloud provider serves instance metadata from `100.100.100.200`), IPv4-mapped IPv6 (`::ffff:169.254.169.254`), NAT64 and 6to4 forms of blocked IPv4, and multicast.
*This implementation:* allows only global unicast; embedded-IPv4 forms are judged by the embedded address (F1 test).
*Suggest:* "MUST NOT connect to any address that is not global unicast", with the list as examples.

**F2. `typ` comparison.** Section 5 says reject a grant "whose `typ` differs". RFC 7515 treats `typ` as a case-insensitive media type whose `application/` prefix may be dropped, so `GRANT+JWT` and `application/grant+jwt` arguably don't differ. The safer reading is byte-exact.
*This implementation:* exact `grant+jwt` (F2 test).
*Suggest:* "compared as an exact, case-sensitive string".

**F3. JWS-header `crit`.** Payload `crit` is well specified. A header `crit` (RFC 7515 4.1.11) names header parameters; core defines none, and JOSE libraries differ on whether they enforce it.
*This implementation:* rejects any header `crit`, and any `jku`/`jwk`/`x5u`/`x5c` key hint, since keys come only from pins (F3 test, `test/grant.test.ts` "rejects embedded key hints").
*Suggest:* one line in Section 5.

**F4. How `Signature-Agent` is covered.** Section 6 says the signature covers "the `Signature-Agent` field". Web Bot Auth sends it as a structured-field string, so signers will cover it as `"signature-agent"`, `"signature-agent";sf` or (newer WBA drafts) with `;key=`. A verifier that requires one form rejects agents that chose another.
*This implementation:* accepts any of the three, and requires `"grant";sf` exactly as the text says.
*Suggest:* pin one component identifier, or say all three are equivalent.

**F5. Scope string grammar.** "Space-delimited" doesn't say whether `"a  b"`, leading spaces or empty strings are legal. Two verifiers splitting differently can disagree on whether `""` is a token.
*This implementation:* RFC 6749 Section 3.3 grammar (single spaces, `NQCHAR` tokens).

**F6. `@target-uri` behind a proxy.** RPs behind a TLS terminator or API gateway see a different scheme, host or port than the agent signed. The spec is silent and every deployment will hit it on day one.
*This implementation:* the middleware takes a `publicUrl` hook to rebuild the URL the agent addressed. The verifier never normalizes.
*Suggest:* a non-normative note that `@target-uri` is the URL as the agent addressed it.

**F7. Nonce scope.** Section 6 allows the RFC 9421 `nonce` for replay protection but not its uniqueness scope. Global nonces let one agent burn another's; per-agent nonces need a key.
*This implementation:* nonce records are namespaced by `keyid`; without a nonce, the signature value is cached until `created + maxAge + skew`.

**F8. Smaller resolver gaps.** "MUST time out" has no bound (we use 5 s total); no `Content-Type` requirement (we don't check); the document's `id` is ignored, which is fine because the location is fixed, but worth saying so implementers don't add an `id` check that rejects valid hosting setups; when a redirect is followed, whether a hop may change port is unstated (we allow only 443).

**F9. Test vectors.** The README tracks vectors as a core deliverable. `vectors/ack-v2-core-vectors.json` is offered as a starting point: seeded keys, each Section 3.1 reject rule, 21 grant cases with the signed request that presents each, request attacks, and the bound-receipt fixture ACK-Pay Section 4 mentions. Error codes are this implementation's; the section reference is the normative anchor.
