import { beforeAll, describe, expect, it } from "vitest"
import { generateKey, type KeyMaterial } from "../src/agent.js"
import { signOffer, signReceipt, canonicalize } from "../src/seller.js"
import { verifyOffer, verifyReceipt, signingKeyIsPayTo, type OfferPayload, type ReceiptPayload } from "../src/pay.js"
import { artifactReference } from "../src/reference.js"
import { StaticResolver } from "../src/resolve.js"
import { AckError } from "../src/errors.js"
import { AGENT_DID, NOW, makeWorld, type World } from "./fixtures.js"

const SELLER_DID = "did:web:api.weather.example"
const SELLER_URL = "https://api.weather.example"
const RESOURCE = "https://api.weather.example/forecast?city=austin"

let w: World
let seller: KeyMaterial
let resolver: StaticResolver
let grant: string

const offerPayload = (over: Partial<OfferPayload> = {}): OfferPayload => ({
  version: 1,
  resourceUrl: RESOURCE,
  scheme: "exact",
  network: "eip155:8453",
  asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  payTo: "0x209693Bc6afc0C5328bA36FaF03C514EF312287C",
  amount: "10000",
  validUntil: NOW + 300,
  ...over,
})
const receiptPayload = (over: Partial<ReceiptPayload> = {}): ReceiptPayload => ({
  version: 1,
  network: "eip155:8453",
  resourceUrl: RESOURCE,
  payer: "0x857b06519E91e3A54538791bDbb0E22373e36b66",
  issuedAt: NOW + 5,
  ack: { agent: AGENT_DID, grant: artifactReference(grant) },
  ...over,
})

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p
    return "ok"
  } catch (e) {
    if (e instanceof AckError) return e.code
    throw e
  }
}

beforeAll(async () => {
  w = await makeWorld()
  seller = await generateKey("ES256")
  resolver = new StaticResolver({ [SELLER_URL]: [seller.publicJwk] })
  grant = await w.grant({ aud: SELLER_URL, scope: "weather:buy" })
})

describe("receipts", () => {
  it("walks the full trail: offer, receipt, and the grant that authorized the payment", async () => {
    const v = await verifyReceipt(
      { receipt: await signReceipt(receiptPayload(), seller, SELLER_DID), offer: await signOffer(offerPayload(), seller, SELLER_DID), grant },
      { resolver, owners: w.pins, now: NOW + 60, requireTrail: true },
    )
    expect(v.seller).toBe(SELLER_DID)
    expect(v.trail).toBe("authorized")
    expect(v.grant?.iss).toBe("did:web:acme.com")
    expect(v.offer?.amount).toBe("10000")
  })

  it("stays verifiable after the grant expires (time is judged at issuedAt)", async () => {
    const v = await verifyReceipt({ receipt: await signReceipt(receiptPayload(), seller, SELLER_DID), grant }, { resolver, owners: w.pins, now: NOW + 86400 * 30 })
    expect(v.trail).toBe("authorized")
  })

  it("an unbound receipt proves payment but attributes it to no one", async () => {
    const v = await verifyReceipt({ receipt: await signReceipt(receiptPayload({ ack: undefined }), seller, SELLER_DID) }, { resolver, now: NOW + 60 })
    expect(v.trail).toBe("none")
  })

  it("an ack without the grant is attribution, not authorization", async () => {
    const r = await signReceipt(receiptPayload(), seller, SELLER_DID)
    expect((await verifyReceipt({ receipt: r }, { resolver, now: NOW + 60 })).trail).toBe("attributed")
    expect(await code(verifyReceipt({ receipt: r }, { resolver, now: NOW + 60, requireTrail: true }))).toBe("pay_trail_required")
  })

  it("rejects a grant other than the one the receipt references", async () => {
    const other = await w.grant({ aud: SELLER_URL, scope: "weather:buy" })
    const r = await signReceipt(receiptPayload(), seller, SELLER_DID)
    expect(await code(verifyReceipt({ receipt: r, grant: other }, { resolver, owners: w.pins, now: NOW + 60 }))).toBe("pay_trail_mismatch")
  })

  it("rejects a receipt that names a different agent than the grant's sub", async () => {
    const r = await signReceipt(receiptPayload({ ack: { agent: "did:web:acme.com:other-bot", grant: artifactReference(grant) } }), seller, SELLER_DID)
    expect(await code(verifyReceipt({ receipt: r, grant }, { resolver, owners: w.pins, now: NOW + 60 }))).toBe("pay_trail_mismatch")
  })

  it("rejects a grant that was not live when the receipt was issued", async () => {
    const r = await signReceipt(receiptPayload({ issuedAt: NOW + 7200 }), seller, SELLER_DID)
    expect(await code(verifyReceipt({ receipt: r, grant }, { resolver, owners: w.pins, now: NOW + 7300 }))).toBe("pay_trail_grant_not_live")
  })

  it("applies nbf and the aud shape to the trail grant at issuedAt", async () => {
    const late = await w.grant({ aud: SELLER_URL, scope: "weather:buy", nbf: NOW + 3000 })
    const r1 = await signReceipt(receiptPayload({ ack: { agent: AGENT_DID, grant: artifactReference(late) } }), seller, SELLER_DID)
    expect(await code(verifyReceipt({ receipt: r1, grant: late }, { resolver, owners: w.pins, now: NOW + 60 }))).toBe("pay_trail_grant_not_live")
    const noAud = await w.grant({ aud: undefined as never, scope: "weather:buy" })
    const r2 = await signReceipt(receiptPayload({ ack: { agent: AGENT_DID, grant: artifactReference(noAud) } }), seller, SELLER_DID)
    expect(await code(verifyReceipt({ receipt: r2, grant: noAud }, { resolver, owners: w.pins, now: NOW + 60 }))).toBe("grant_aud_invalid")
  })

  it("rejects a grant from an owner the auditor has not pinned", async () => {
    const r = await signReceipt(receiptPayload(), seller, SELLER_DID)
    expect(await code(verifyReceipt({ receipt: r, grant }, { resolver, owners: new Map(), now: NOW + 60 }))).toBe("grant_owner_unknown")
  })

  it("rejects a tampered receipt and an impostor seller key", async () => {
    const r = (await signReceipt(receiptPayload(), seller, SELLER_DID)) as { format: "jws"; signature: string }
    const [h, , s] = r.signature.split(".")
    const forgedBody = Buffer.from(canonicalize(receiptPayload({ payer: "0xattacker" }))).toString("base64url")
    expect(await code(verifyReceipt({ receipt: { format: "jws", signature: `${h}.${forgedBody}.${s}` } }, { resolver, now: NOW + 60 }))).toBe(
      "pay_signature_invalid",
    )
    const impostor = await generateKey("ES256")
    expect(await code(verifyReceipt({ receipt: await signReceipt(receiptPayload(), impostor, SELLER_DID) }, { resolver, now: NOW + 60 }))).toBe(
      "key_not_found",
    )
  })

  it("rejects ES256K, EIP-712-only receipts and non-did:web signers", async () => {
    // jose cannot sign ES256K (that is the point); the header alone must be enough to reject.
    const h = Buffer.from(JSON.stringify({ alg: "ES256K", kid: `${SELLER_DID}#${seller.jkt}` })).toString("base64url")
    const b = Buffer.from(canonicalize(receiptPayload())).toString("base64url")
    const r = { format: "jws" as const, signature: `${h}.${b}.${Buffer.alloc(64).toString("base64url")}` }
    expect(await code(verifyReceipt({ receipt: r }, { resolver, now: NOW + 60 }))).toBe("alg_rejected")
    expect(await code(verifyReceipt({ receipt: { format: "eip712", payload: receiptPayload(), signature: "0x00" } }, { resolver }))).toBe(
      "pay_scheme_unsupported",
    )
    const k = await signReceipt(receiptPayload(), seller, SELLER_DID, { kid: `did:key:z6Mk#${seller.jkt}` })
    expect(await code(verifyReceipt({ receipt: k }, { resolver, now: NOW + 60 }))).toBe("pay_signer_invalid")
  })

  it("rejects a kid with no thumbprint fragment", async () => {
    const r = await signReceipt(receiptPayload(), seller, SELLER_DID, { kid: SELLER_DID })
    expect(await code(verifyReceipt({ receipt: r }, { resolver, now: NOW + 60 }))).toBe("key_missing_kid")
  })

  it("checks offer and receipt agree, and the offer was live at issuance", async () => {
    const r = await signReceipt(receiptPayload(), seller, SELLER_DID)
    const wrongUrl = await signOffer(offerPayload({ resourceUrl: `${RESOURCE}&days=7` }), seller, SELLER_DID)
    expect(await code(verifyReceipt({ receipt: r, offer: wrongUrl }, { resolver, now: NOW + 60 }))).toBe("pay_mismatch")
    const wrongNet = await signOffer(offerPayload({ network: "eip155:1" }), seller, SELLER_DID)
    expect(await code(verifyReceipt({ receipt: r, offer: wrongNet }, { resolver, now: NOW + 60 }))).toBe("pay_mismatch")
    const stale = await signOffer(offerPayload({ validUntil: NOW + 1 }), seller, SELLER_DID)
    expect(await code(verifyReceipt({ receipt: r, offer: stale }, { resolver, now: NOW + 60 }))).toBe("pay_offer_expired")
  })

  it("rejects an offer signed by a different seller than the receipt", async () => {
    const other = await generateKey()
    const res = new StaticResolver({ [SELLER_URL]: [seller.publicJwk], "https://other.example": [other.publicJwk] })
    const r = await signReceipt(receiptPayload(), seller, SELLER_DID)
    const o = await signOffer(offerPayload(), other, "did:web:other.example")
    expect(await code(verifyReceipt({ receipt: r, offer: o }, { resolver: res, now: NOW + 60 }))).toBe("pay_signer_mismatch")
  })

  it("rejects a receipt issued in the future and a malformed ack", async () => {
    expect(await code(verifyReceipt({ receipt: await signReceipt(receiptPayload({ issuedAt: NOW + 500 }), seller, SELLER_DID) }, { resolver, now: NOW }))).toBe(
      "pay_receipt_from_future",
    )
    const bad = await signReceipt(receiptPayload({ ack: { agent: AGENT_DID, grant: "grn_4kq8" } }), seller, SELLER_DID)
    expect(await code(verifyReceipt({ receipt: bad }, { resolver, now: NOW + 60 }))).toBe("pay_ack_invalid")
  })
})

describe("offers", () => {
  it("verifies a live offer and rejects an expired one", async () => {
    const o = await signOffer(offerPayload(), seller, SELLER_DID)
    expect((await verifyOffer(o, { resolver, now: NOW })).offer.payTo).toMatch(/^0x/)
    expect(await code(verifyOffer(o, { resolver, now: NOW + 301 }))).toBe("pay_offer_expired")
  })
  it("requires validUntil", async () => {
    const { validUntil: _v, ...rest } = offerPayload()
    expect(await code(verifyOffer(await signOffer(rest as OfferPayload, seller, SELLER_DID), { resolver, now: NOW }))).toBe("pay_offer_no_expiry")
  })
  it("enforces key separation when the seller signs with its Solana payTo key", async () => {
    const ed = await generateKey("Ed25519")
    const res = new StaticResolver({ [SELLER_URL]: [ed.publicJwk] })
    const payTo = (await import("../src/pay.js")).signingKeyIsPayTo
    // Derive the base58 address of the signing key the way a Solana wallet would.
    const addr = base58(Buffer.from(ed.publicJwk.x!, "base64url"))
    expect(payTo(ed.publicJwk, addr)).toBe(true)
    const o = await signOffer(offerPayload({ network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", payTo: addr }), ed, SELLER_DID)
    expect(await code(verifyOffer(o, { resolver: res, now: NOW }))).toBe("pay_key_separation")
    expect(signingKeyIsPayTo(seller.publicJwk, "0x209693Bc6afc0C5328bA36FaF03C514EF312287C")).toBe(false)
  })

  it("enforces key separation on the receipt key too, not only the offer key", async () => {
    const offerKey = await generateKey("Ed25519")
    const walletKey = await generateKey("Ed25519")
    const res = new StaticResolver({ [SELLER_URL]: [offerKey.publicJwk, walletKey.publicJwk] })
    const addr = base58(Buffer.from(walletKey.publicJwk.x!, "base64url"))
    const o = await signOffer(offerPayload({ network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", payTo: addr }), offerKey, SELLER_DID)
    const r = await signReceipt(receiptPayload({ network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", ack: undefined }), walletKey, SELLER_DID)
    expect(await code(verifyReceipt({ receipt: r, offer: o }, { resolver: res, now: NOW + 60 }))).toBe("pay_key_separation")
  })
})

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
