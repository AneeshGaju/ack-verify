# An outside implementation of ACK v2

I implemented ACK-ID core and ACK-Pay core from the public drafts on `ack-id-core-rfc` (commit 2c08f66) to see whether the "afternoon with a stock JOSE library" claim holds, and to produce the test vectors the README lists as a core deliverable.

**Result.** It holds for the happy path: jose, structured-headers and Node's https module cover everything. The hard part is the edges, and that is where the vectors and the spec notes come in.

**What's there**
- `AckVerifier.authorize()`: possession, grant and scope checks from Section 7, single-use redemption after the scope check, every rejection tied to a section.
- An SSRF-safe did:web resolver: one location, no redirects by default, DNS resolved once and the connection pinned to the checked address.
- ACK-Pay receipt verification that walks a receipt back to the owner's grant through the `ack` member.
- Hono middleware, 49 test vectors with a replay test, a demo that blocks 12 attacks, 272 tests.

**Three things worth a look in SPEC_FEEDBACK.md**
1. The x402 JWS `kid` is a DID URL, but ACK selects keys only by thumbprint, and neither spec says where the thumbprint goes. Implementers will diverge here first.
2. ACK-Pay check 3 never requires the offer and receipt to share a signer, so a receipt can be paired with another seller's offer for the same URL.
3. The SSRF list in 3.2 (loopback, RFC 1918, link-local, ULA) leaves out CGNAT space, where at least one cloud provider serves instance metadata, plus IPv4-mapped IPv6 and NAT64 forms.

**Related.** I did the same exercise for Skyfire's KYAPay token-exchange draft: github.com/AneeshGaju/kyapay-exchange.
