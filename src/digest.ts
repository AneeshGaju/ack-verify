/**
 * RFC 9530 Content-Digest, as used by ACK-ID core Section 6: the signature covers
 * the `Content-Digest` field value only, so a verifier recomputes the digest over
 * the body it actually received.
 */
import { createHash, timingSafeEqual } from "node:crypto"
import { parseDictionary, serializeDictionary, isInnerList } from "structured-headers"
import { reject } from "./errors.js"

export type DigestAlg = "sha-256" | "sha-512"

const SECTION = "ACK-ID core 6"
const NODE_ALG: Record<DigestAlg, string> = { "sha-256": "sha256", "sha-512": "sha512" }

function digest(alg: DigestAlg, body: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(createHash(NODE_ALG[alg]).update(body).digest())
}

/** `Content-Digest` field value: an sf Dictionary with one Byte Sequence member, e.g. `sha-256=:...:`. */
export function contentDigest(body: Uint8Array, alg: DigestAlg = "sha-256"): string {
  if (!(alg in NODE_ALG)) return reject("content_digest_invalid", `unsupported digest algorithm ${String(alg)}`, SECTION)
  return serializeDictionary(new Map([[alg, [digest(alg, body), new Map()]]]))
}

/**
 * Parse a `Content-Digest` value, require at least one supported algorithm, and check
 * every supported member against the received body. Unknown algorithms are ignored
 * (RFC 9530 Section 2); a supported member whose value is not a Byte Sequence is invalid.
 */
export function verifyContentDigest(headerValue: string, body: Uint8Array): void {
  let dict
  try {
    dict = parseDictionary(headerValue)
  } catch (e) {
    return reject("content_digest_invalid", `Content-Digest is not a structured-field Dictionary: ${(e as Error).message}`, SECTION)
  }
  let checked = 0
  for (const [key, member] of dict) {
    if (!(key in NODE_ALG)) continue
    if (isInnerList(member) || !(member[0] instanceof ArrayBuffer))
      return reject("content_digest_invalid", `Content-Digest member ${key} is not a byte sequence`, SECTION)
    const expected = digest(key as DigestAlg, body)
    const got = new Uint8Array(member[0])
    if (got.length !== expected.length || !timingSafeEqual(got, expected))
      return reject("content_digest_mismatch", `Content-Digest ${key} does not match the received body`, SECTION)
    checked++
  }
  if (checked === 0) reject("content_digest_invalid", "Content-Digest carries no supported algorithm (sha-256, sha-512)", SECTION)
}
