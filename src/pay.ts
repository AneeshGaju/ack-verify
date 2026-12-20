/**
 * ACK-Pay core: third-party verification of x402 offer-receipt artifacts (pinned at
 * x402-foundation/x402 commit 59ac597), plus the `ack` trail from a receipt to the grant
 * that authorized the payment.
 *
 * Interpretation this module takes where the drafts meet (see SPEC_FEEDBACK.md):
 * x402 puts a DID URL in the JWS `kid` (e.g. `did:web:seller.com#key-1`); ACK-ID core 4.1
 * selects keys only by thumbprint. We read the DID URL's fragment as the RFC 7638
 * thumbprint, so `kid` = `did:web:seller.com#<thumbprint>`.
 */
import { compactVerify, decodeProtectedHeader, importJWK, type JWK } from "jose"
import { AckError, reject } from "./errors.js"
import { fromDid } from "./identity.js"
import { selectKey } from "./keys.js"
import { artifactReference } from "./reference.js"
import { openGrant, parseScope, RESERVED_SCOPES, type OwnerPins } from "./grant.js"
import type { KeyResolver } from "./types.js"

const P3 = "ACK-Pay core 3"
const P4 = "ACK-Pay core 4"
const P5 = "ACK-Pay core 5"

export interface OfferPayload {
  version: number
  resourceUrl: string
  scheme: string
  network: string
  asset: string
  payTo: string
  amount: string
  validUntil: number
}
export interface ReceiptPayload {
  version: number
  network: string
  resourceUrl: string
  payer: string
  issuedAt: number
  transaction?: string
  ack?: { agent: string; grant: string }
}
/** The x402 envelopes. Only `format: "jws"` carries ACK-Pay semantics. */
export type SignedOffer = { format: "jws"; acceptIndex?: number; signature: string } | { format: "eip712"; [k: string]: unknown }
export type SignedReceipt = { format: "jws"; signature: string } | { format: "eip712"; [k: string]: unknown }

export interface ReceiptVerifyOptions {
  /** Resolves the seller's did:web keys (ACK-ID core 3.2). Use DidWebResolver in production. */
  resolver: KeyResolver
  /** Owner keys for walking the trail to the grant. Omit to stop at attribution. */
  owners?: OwnerPins
  /** Reject receipts that do not prove authorization end to end. */
  requireTrail?: boolean
  /** Require the offer and the receipt to come from the same seller identity. Default true. */
  requireSameSigner?: boolean
  now?: number
  skewSec?: number
}

export interface VerifiedReceipt {
  seller: string
  receipt: ReceiptPayload
  offer?: OfferPayload
  /**
   * none: proves payment, attributes it to no one.
   * attributed: the seller names the agent and grant reference, but the grant was not presented.
   * authorized: the presented grant matches the reference, verifies against the owner's pinned
   * keys, and names the same agent.
   */
  trail: "none" | "attributed" | "authorized"
  grant?: { reference: string; iss: string; sub: string; jti: string; scope: string }
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v)
const str = (v: unknown): v is string => typeof v === "string" && v.length > 0
const num = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v)

/** Verify one x402 JWS against its did:web signer. Returns the signer DID and payload. */
async function verifyX402Jws(jws: string, resolver: KeyResolver, what: string): Promise<{ signer: string; payload: Record<string, unknown> }> {
  if (typeof jws !== "string" || jws.split(".").length !== 3) return reject("pay_malformed", `${what} is not a compact JWS`, P3)
  let h: Record<string, unknown>
  try {
    h = decodeProtectedHeader(jws) as Record<string, unknown>
  } catch {
    return reject("pay_malformed", `${what} header does not decode`, P3)
  }
  if (h.alg === "ES256K") return reject("alg_rejected", `${what} uses ES256K, which ACK-Pay rejects (no WebCrypto secp256k1)`, P3)
  if (h.alg !== "Ed25519" && h.alg !== "EdDSA" && h.alg !== "ES256") return reject("alg_rejected", `${what} alg ${String(h.alg)} is not accepted`, P3)
  if (h.crit !== undefined) return reject("pay_header_crit", `${what} header carries crit`, P3)
  for (const p of ["jku", "jwk", "x5u", "x5c"]) if (h[p] !== undefined) return reject("pay_header_key_hint", `${what} carries ${p}`, P3)
  if (!str(h.kid) || !h.kid.includes("#")) return reject("key_missing_kid", `${what} kid must be a did:web DID URL with a thumbprint fragment`, P3)
  const [didPart, fragment] = h.kid.split("#") as [string, string]
  let signer: string
  try {
    signer = fromDid(didPart).did
  } catch (e) {
    return reject("pay_signer_invalid", `${what} signer is not a did:web identity: ${(e as Error).message}`, P3)
  }
  if (signer !== didPart) return reject("pay_signer_invalid", `${what} signer DID is not canonical`, P3)

  const keys = await resolver.resolve(fromDid(signer).url)
  const jwk: JWK = await selectKey(keys, fragment, h.alg as string, what)
  let bytes: Uint8Array
  try {
    const key = await importJWK({ ...jwk, alg: undefined, use: undefined, key_ops: undefined }, h.alg as string)
    bytes = (await compactVerify(jws, key, { algorithms: [h.alg as string] })).payload
  } catch {
    return reject("pay_signature_invalid", `${what} signature does not verify against ${signer}`, P5)
  }
  let payload: unknown
  try {
    payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes))
  } catch {
    return reject("pay_malformed", `${what} payload is not JSON`, P3)
  }
  if (!isObject(payload)) return reject("pay_malformed", `${what} payload is not an object`, P3)
  return { signer, payload: { ...payload, __jwk: jwk } }
}

function checkOfferPayload(p: Record<string, unknown>): OfferPayload {
  if (p.version !== 1) return reject("pay_version_unsupported", `offer version ${String(p.version)} is not 1`, P3)
  for (const f of ["resourceUrl", "scheme", "network", "asset", "payTo", "amount"])
    if (!str(p[f])) return reject("pay_field_invalid", `offer ${f} must be a non-empty string`, P3)
  if (!num(p.validUntil)) return reject("pay_offer_no_expiry", "offer must carry a numeric validUntil", P3)
  return p as unknown as OfferPayload
}

function checkReceiptPayload(p: Record<string, unknown>): ReceiptPayload {
  if (p.version !== 1) return reject("pay_version_unsupported", `receipt version ${String(p.version)} is not 1`, P3)
  for (const f of ["network", "resourceUrl", "payer"]) if (!str(p[f])) return reject("pay_field_invalid", `receipt ${f} must be a non-empty string`, P3)
  if (!num(p.issuedAt)) return reject("pay_field_invalid", "receipt issuedAt must be numeric", P3)
  if (p.transaction !== undefined && !str(p.transaction)) return reject("pay_field_invalid", "receipt transaction must be a string", P3)
  if (p.ack !== undefined) {
    const a = p.ack
    if (!isObject(a) || !str(a.agent) || !str(a.grant)) return reject("pay_ack_invalid", "ack must be {agent, grant}", P4)
    try {
      if (fromDid(a.agent).did !== a.agent) throw new Error("not canonical")
    } catch (e) {
      return reject("pay_ack_invalid", `ack.agent is not a canonical did:web DID: ${(e as Error).message}`, P4)
    }
    if (!/^[A-Za-z0-9_-]{43}$/.test(a.grant)) return reject("pay_ack_invalid", "ack.grant is not a base64url SHA-256 artifact reference", P4)
  }
  return p as unknown as ReceiptPayload
}

/** Base58 (Bitcoin alphabet), for the Solana `payTo` key-separation check. */
function base58(bytes: Uint8Array): string {
  const A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
  let n = 0n
  for (const b of bytes) n = n * 256n + BigInt(b)
  let out = ""
  while (n > 0n) {
    out = A[Number(n % 58n)] + out
    n /= 58n
  }
  for (const b of bytes) {
    if (b !== 0) break
    out = "1" + out
  }
  return out
}

/** ACK-Pay 3: the offer signing key MUST NOT be the payTo account. Checkable for Ed25519 (Solana). */
export function signingKeyIsPayTo(jwk: JWK, payTo: string): boolean {
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || !jwk.x) return false
  return base58(Buffer.from(jwk.x, "base64url")) === payTo
}

/** Verify an offer on its own, as a buyer does before paying. */
export async function verifyOffer(offer: SignedOffer, opts: { resolver: KeyResolver; now?: number; skewSec?: number }): Promise<{ seller: string; offer: OfferPayload }> {
  if (offer.format !== "jws") return reject("pay_scheme_unsupported", "ACK-Pay requires the JWS offer scheme", P3)
  const { signer, payload } = await verifyX402Jws(offer.signature, opts.resolver, "offer")
  const { __jwk, ...rest } = payload
  const o = checkOfferPayload(rest)
  if (signingKeyIsPayTo(__jwk as JWK, o.payTo)) return reject("pay_key_separation", "offer is signed by the payTo account's own key", P3)
  const now = opts.now ?? Math.floor(Date.now() / 1000)
  if (now > o.validUntil + (opts.skewSec ?? 0)) return reject("pay_offer_expired", "offer is past validUntil", P3)
  return { seller: signer, offer: o }
}

/**
 * ACK-Pay core Section 5: keys, signatures, matching, freshness, trail.
 * `grant` is the compact grant the presenter retained, if any.
 */
export async function verifyReceipt(
  input: { receipt: SignedReceipt; offer?: SignedOffer; grant?: string },
  opts: ReceiptVerifyOptions,
): Promise<VerifiedReceipt> {
  const skew = opts.skewSec ?? 60
  const now = opts.now ?? Math.floor(Date.now() / 1000)

  // 1 + 2. Keys and signatures.
  if (input.receipt.format !== "jws") return reject("pay_scheme_unsupported", "ACK-Pay requires the JWS receipt scheme", P3)
  const r = await verifyX402Jws(input.receipt.signature, opts.resolver, "receipt")
  const { __jwk: _rk, ...receiptFields } = r.payload
  const receipt = checkReceiptPayload(receiptFields)

  // 4. Freshness (the part that needs no chain access).
  if (receipt.issuedAt > now + skew) return reject("pay_receipt_from_future", "receipt issuedAt is in the future", P5)

  // 3. Matching against the offer, evaluated at issuance.
  let offer: OfferPayload | undefined
  if (input.offer) {
    if (input.offer.format !== "jws") return reject("pay_scheme_unsupported", "ACK-Pay requires the JWS offer scheme", P3)
    const o = await verifyX402Jws(input.offer.signature, opts.resolver, "offer")
    const { __jwk, ...offerFields } = o.payload
    offer = checkOfferPayload(offerFields)
    if (signingKeyIsPayTo(__jwk as JWK, offer.payTo)) return reject("pay_key_separation", "offer is signed by the payTo account's own key", P3)
    // Section 3 key separation covers the receipt key too; the receipt may be signed by a
    // different key in the same DID document.
    if (signingKeyIsPayTo(_rk as JWK, offer.payTo)) return reject("pay_key_separation", "receipt is signed by the payTo account's own key", P3)
    if ((opts.requireSameSigner ?? true) && o.signer !== r.signer)
      return reject("pay_signer_mismatch", `offer signed by ${o.signer}, receipt by ${r.signer}`, P5)
    if (offer.resourceUrl !== receipt.resourceUrl) return reject("pay_mismatch", "offer and receipt name different resources", P5)
    if (offer.network !== receipt.network) return reject("pay_mismatch", "offer and receipt name different networks", P5)
    if (receipt.issuedAt > offer.validUntil) return reject("pay_offer_expired", "the offer had expired when the receipt was issued", P5)
  }

  // 5. The trail.
  const out: VerifiedReceipt = { seller: r.signer, receipt, offer, trail: "none" }
  if (receipt.ack) {
    out.trail = "attributed"
    if (input.grant !== undefined) {
      const ref = artifactReference(input.grant)
      if (ref !== receipt.ack.grant) return reject("pay_trail_mismatch", "the presented grant is not the one the receipt references", P5)
      if (!opts.owners) return reject("pay_trail_unverifiable", "no owner keys configured to verify the grant", P5)
      const { payload: g } = await openGrant(input.grant, opts.owners)
      if (g.sub !== receipt.ack.agent) return reject("pay_trail_mismatch", "grant sub is not the agent the receipt names", P5)
      if (!str(g.jti) || !num(g.iat) || !num(g.exp) || !(g.exp > g.iat)) return reject("grant_malformed", "grant claims are malformed", "ACK-ID core 5")
      if (typeof g.aud !== "string") return reject("grant_aud_invalid", "grant aud must be a single string", "ACK-ID core 5")
      if (g.nbf !== undefined && (!num(g.nbf) || !(g.exp > g.nbf))) return reject("grant_malformed", "grant nbf is malformed or leaves an empty interval", "ACK-ID core 5")
      if (g.constraints !== undefined && !isObject(g.constraints)) return reject("grant_claim_invalid", "constraints must be an object", "ACK-ID core 5")
      if (!isObject(g.cnf) || !str(g.cnf.jkt)) return reject("grant_cnf_missing", "grant has no cnf.jkt", "ACK-ID core 5")
      for (const t of parseScope(g.scope)) if (RESERVED_SCOPES.has(t)) return reject("grant_scope_reserved", `reserved scope ${t}`, "ACK-ID core 5")
      if (g.crit !== undefined) return reject("grant_crit_unsupported", "grant carries critical extension claims this auditor does not evaluate", "ACK-ID core 5")
      // The grant had to be live when the seller accepted it.
      if (!(g.iat <= receipt.issuedAt + skew) || !(g.exp > receipt.issuedAt - skew) || (g.nbf !== undefined && !((g.nbf as number) <= receipt.issuedAt + skew)))
        return reject("pay_trail_grant_not_live", "the grant was not valid when the receipt was issued", P5)
      out.trail = "authorized"
      out.grant = { reference: ref, iss: g.iss as string, sub: g.sub as string, jti: g.jti, scope: g.scope as string }
    }
  }
  if (opts.requireTrail && out.trail !== "authorized")
    return reject("pay_trail_required", `receipt trail is "${out.trail}", policy requires "authorized"`, P4)
  return out
}

export { AckError }
