/**
 * The seller side of ACK-Pay core, for tests, vectors and demos: x402-compatible JWS offers
 * and receipts (header {alg, kid}, JCS-canonical payload, as x402's createJWS at 59ac597),
 * with the `ack` binding member on receipts.
 */
import { CompactSign } from "jose"
import type { KeyMaterial } from "./agent.js"
import type { OfferPayload, ReceiptPayload, SignedOffer, SignedReceipt } from "./pay.js"

/** RFC 8785 for the JSON this module emits (objects, arrays, strings, finite numbers). */
export function canonicalize(v: unknown): string {
  if (v === null || typeof v === "boolean" || typeof v === "string") return JSON.stringify(v)
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Error("cannot canonicalize a non-finite number")
    return JSON.stringify(Object.is(v, -0) ? 0 : v)
  }
  if (Array.isArray(v)) return `[${v.map(canonicalize).join(",")}]`
  if (typeof v === "object") {
    const o = v as Record<string, unknown>
    const keys = Object.keys(o).filter((k) => o[k] !== undefined).sort()
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(o[k])}`).join(",")}}`
  }
  throw new Error(`cannot canonicalize ${typeof v}`)
}

async function signX402(payload: object, seller: KeyMaterial, sellerDid: string, headerOverride: Record<string, unknown> = {}): Promise<string> {
  return new CompactSign(new TextEncoder().encode(canonicalize(payload)))
    .setProtectedHeader({ alg: seller.alg, kid: `${sellerDid}#${seller.jkt}`, ...headerOverride } as never)
    .sign(seller.privateKey)
}

export async function signOffer(payload: OfferPayload, seller: KeyMaterial, sellerDid: string, header?: Record<string, unknown>): Promise<SignedOffer> {
  return { format: "jws", acceptIndex: 0, signature: await signX402(payload, seller, sellerDid, header) }
}

export async function signReceipt(payload: ReceiptPayload, seller: KeyMaterial, sellerDid: string, header?: Record<string, unknown>): Promise<SignedReceipt> {
  return { format: "jws", signature: await signX402(payload, seller, sellerDid, header) }
}
