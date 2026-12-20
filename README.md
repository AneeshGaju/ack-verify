# ack-verify

A TypeScript reference verifier for **ACK v2**: ACK-ID core (identities, grants, signed requests) and ACK-Pay core (x402 offers and receipts with the `ack` trail). It tracks the draft RFC on the `ack-id-core-rfc` branch of [agentcommercekit/ack](https://github.com/agentcommercekit/ack) at commit `2c08f66` (Oct 16, 2026), and the x402 offer-receipt extension pinned at `x402-foundation/x402@59ac597`, exactly as ACK-Pay core pins it.

Unofficial. Built independently from the public drafts.

```
npm install
npm test          # 272 tests
npm run demo      # 60-second attack gallery
npm run vectors   # regenerate vectors/ack-v2-core-vectors.json
```

## Protect a route in one line

```ts
import { Hono } from "hono"
import { AckVerifier, DidWebResolver } from "ack-verify"
import { ackAuth } from "ack-verify/hono"

const verifier = new AckVerifier({
  audience: "https://api.examplebank.com",
  owners: new Map([["did:web:acme.com", [acmeGrantKey]]]), // pinned at onboarding
  resolver: new DidWebResolver(),                            // SSRF-safe did:web
  maxLifetimeSec: 3600,                                      // Section 8, required
  constraints: { maxAmount: (max, ctx) => Number(ctx.request.amount) <= Number(max) },
})

app.post("/invoices/:id/pay",
  ackAuth(verifier, { scope: "invoices:pay", singleUse: true, context: (b) => JSON.parse(new TextDecoder().decode(b)) }),
  (c) => c.json({ paidBy: c.get("ack").agent.did }))
```

`authorize()` runs the three checks of ACK-ID core Section 7, in order:

1. **Possession.** RFC 9421 signature over `@method`, `@target-uri`, `content-digest` (recomputed over the received body), `signature-agent` and `"grant";sf`. The key comes from a fresh did:web read of the `Signature-Agent` identity and is selected only by recomputed RFC 7638 thumbprint. `created` age, future skew and `expires` are enforced; non-idempotent requests require replay protection.
2. **Grant.** Each presented grant is evaluated on its own: `typ` `grant+jwt`, signature against keys pinned for exactly the owner in `iss`, `sub` equals the agent, `aud` exact, the claim table, `crit` rules, time rules with uniform skew, maximum lifetime, no reserved scopes, `cnf.jkt` equals the possession key, every `constraints` member understood and satisfied, revocation hook.
3. **Scope.** The grant covers the action (exact tokens by default; plug in your own grammar).

Then, and only then, a single-use grant is spent with one atomic check-and-set on (`iss`, `jti`), held until `exp + skew`. A request that fails the scope check does not spend the grant.

With the middleware, a single-use grant is spent when the request is authorized, before your handler runs (the spec's "record the `jti` at first acceptance"). If the payment itself can fail after that, call `verifier.authorize()` yourself and decide when to redeem.

Every rejection is an `AckError` with a stable `code` and the RFC section it enforces.

## Payment receipts

```ts
const r = await verifyReceipt({ receipt, offer, grant }, { resolver, owners, requireTrail: true })
r.trail  // "none" | "attributed" | "authorized"
```

ACK-Pay core Section 5: seller keys from did:web, JWS signatures on receipt and offer, matching `resourceUrl` and `network`, the offer live at `issuedAt`, and the trail: the presented grant's artifact reference equals `ack.grant`, it verifies against the owner's pinned keys, its `sub` is `ack.agent`, and it was live when the receipt was issued. ES256K and EIP-712-only artifacts are rejected; the signing key may not be the Solana `payTo` account.

## What's in here

| path | what |
| --- | --- |
| `src/identity.ts` | URL and did:web spellings, bijective, every Section 3.1 reject rule |
| `src/resolve.ts` | did:web resolver: one location, HTTPS, size cap, timeout, no redirects by default, DNS pinned after the address check, 60 s cache, 300 s ceiling |
| `src/keys.ts`, `src/reference.ts` | algorithms, thumbprint-only key selection, artifact references |
| `src/httpsig.ts`, `src/digest.ts` | RFC 9421 signing and verification for the ACK profile, Content-Digest |
| `src/grant.ts` | grants: Sections 5, 7 and 8 |
| `src/verify.ts` | `AckVerifier`, the three checks and single-use redemption |
| `src/hono.ts` | middleware, 401 for identity failures and 403 for authority failures |
| `src/pay.ts`, `src/seller.ts` | ACK-Pay offers, receipts and the trail; x402-compatible signing |
| `src/agent.ts` | issuing side for tests and demos: keys, DID documents, grants, signed requests |
| `vectors/` | 49 published test vectors, byte-reproducible for Ed25519, replayed by `test/vectors.test.ts` |
| `SPEC_FEEDBACK.md` | places the drafts are ambiguous or disagree, each with the interpretation taken and a test that pins it |

## Test vectors

The ACK-ID README lists test vectors as a core deliverable not yet done. `vectors/ack-v2-core-vectors.json` is a candidate: deterministic keys from published seeds, identities (valid and each reject rule), 21 grants with the signed request that presents each, 8 request cases including replay, and the canonical bound-receipt fixture ACK-Pay core Section 4 calls for. `test/vectors.test.ts` replays them using only the public data in the file, the way an outside implementer would.

## License

MIT, matching the ACK repository.
