/**
 * ACK-ID core Section 4: accepted algorithms, key/alg consistency, and RFC 7638
 * thumbprints as the only key selector.
 */
import { calculateJwkThumbprint, importJWK, type JWK, type CryptoKey } from "jose"
import { reject } from "./errors.js"

export type Alg = "Ed25519" | "EdDSA" | "ES256"

export function isAcceptedAlg(alg: unknown): alg is Alg {
  return alg === "Ed25519" || alg === "EdDSA" || alg === "ES256"
}

/** True when this JWK is in core's key set at all (Ed25519 OKP or P-256 EC). */
export function isCoreKey(jwk: JWK): boolean {
  return (jwk.kty === "OKP" && jwk.crv === "Ed25519") || (jwk.kty === "EC" && jwk.crv === "P-256")
}

export function keyMatchesAlg(jwk: JWK, alg: Alg): boolean {
  if (alg === "ES256") return jwk.kty === "EC" && jwk.crv === "P-256"
  return jwk.kty === "OKP" && jwk.crv === "Ed25519"
}

/** RFC 7638 thumbprint (RFC 8037 for OKP), base64url, computed over required members only. */
export async function thumbprint(jwk: JWK): Promise<string> {
  const pub: JWK =
    jwk.kty === "OKP" ? { kty: "OKP", crv: jwk.crv, x: jwk.x } : { kty: "EC", crv: jwk.crv, x: jwk.x, y: jwk.y }
  return calculateJwkThumbprint(pub, "sha256")
}

/**
 * Section 4.1: select by recomputed thumbprint. A stated `kid` is a label, never the
 * selector. Exactly one match is required.
 */
export async function selectKey(keys: JWK[], kid: string | undefined, alg: string | undefined, where: string): Promise<JWK> {
  if (!kid) return reject("key_missing_kid", `${where}: no key id`, "ACK-ID core 4.1")
  if (!isAcceptedAlg(alg)) return reject("alg_rejected", `${where}: algorithm ${String(alg)} is not accepted`, "ACK-ID core 4")
  const matches: JWK[] = []
  for (const k of keys) {
    if (!isCoreKey(k)) continue // co-hosted RSA etc. play no part
    if ((await thumbprint(k)) === kid) matches.push(k)
  }
  if (matches.length === 0) return reject("key_not_found", `${where}: no key with thumbprint ${kid}`, "ACK-ID core 4.1")
  if (matches.length > 1) return reject("key_ambiguous", `${where}: more than one key with thumbprint ${kid}`, "ACK-ID core 4.1")
  const key = matches[0]!
  if (!keyMatchesAlg(key, alg)) return reject("alg_key_mismatch", `${where}: key type does not match ${alg}`, "ACK-ID core 4")
  return key
}

/** jose names Ed25519 as "EdDSA" for import; both spellings map to the same key rule. */
export function joseAlg(alg: Alg): "EdDSA" | "ES256" | "Ed25519" {
  return alg === "ES256" ? "ES256" : "EdDSA"
}

export async function importPublic(jwk: JWK, alg: Alg): Promise<CryptoKey | Uint8Array> {
  return importJWK({ ...jwk, alg: undefined, use: undefined, key_ops: undefined }, joseAlg(alg))
}
