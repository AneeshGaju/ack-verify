/**
 * The issuing side, for tests, vectors and demos: generate core keys, mint grants with
 * the right typ/kid, and sign requests. A verifier library ships this so integrators can
 * test against the real thing instead of hand-built JWTs.
 */
import { exportJWK, generateKeyPair, SignJWT, type CryptoKey, type JWK } from "jose"
import { thumbprint, type Alg } from "./keys.js"
import { signRequest, type HttpRequestLike, type SigAlg } from "./httpsig.js"
import { fromUrl } from "./identity.js"

export interface KeyMaterial {
  alg: SigAlg
  privateKey: CryptoKey
  publicJwk: JWK
  /** RFC 7638 thumbprint: the kid / keyid / cnf.jkt value. */
  jkt: string
}

export async function generateKey(alg: SigAlg = "Ed25519"): Promise<KeyMaterial> {
  const { privateKey, publicKey } = await generateKeyPair(alg === "ES256" ? "ES256" : "Ed25519", { extractable: true })
  const publicJwk = await exportJWK(publicKey)
  return { alg, privateKey, publicJwk, jkt: await thumbprint(publicJwk) }
}

/** A did:web DID document carrying these keys as JsonWebKey verification methods. */
export function didDocument(identityUrl: string, keys: KeyMaterial[]): Record<string, unknown> {
  const { did } = fromUrl(identityUrl)
  return {
    "@context": ["https://www.w3.org/ns/did/v1"],
    id: did,
    verificationMethod: keys.map((k) => ({
      id: `${did}#${k.jkt}`,
      type: "JsonWebKey",
      controller: did,
      publicKeyJwk: k.publicJwk,
    })),
  }
}

export interface GrantClaims {
  iss: string
  sub: string
  aud: string
  scope: string
  cnfJkt: string
  jti: string
  iat: number
  exp: number
  nbf?: number
  constraints?: Record<string, unknown>
  [extra: string]: unknown
}

export async function mintGrant(owner: KeyMaterial, claims: GrantClaims, header: Record<string, unknown> = {}): Promise<string> {
  const { cnfJkt, ...rest } = claims
  const alg: Alg = owner.alg
  return new SignJWT({ ...rest, cnf: { jkt: cnfJkt } })
    .setProtectedHeader({ alg, typ: "grant+jwt", kid: owner.jkt, ...header })
    .sign(owner.privateKey)
}

export async function signAgentRequest(
  req: HttpRequestLike,
  agent: KeyMaterial,
  identityUrl: string,
  grants: string[],
  extra: { created?: number; expires?: number; nonce?: string } = {},
): Promise<HttpRequestLike> {
  const added = await signRequest(req, {
    key: agent.privateKey,
    alg: agent.alg,
    keyid: agent.jkt,
    signatureAgent: identityUrl,
    grants,
    ...extra,
  })
  return { ...req, headers: { ...headersToRecord(req.headers), ...added } }
}

function headersToRecord(h: HttpRequestLike["headers"]): Record<string, string> {
  if (h instanceof Headers) return Object.fromEntries(h.entries())
  return { ...(h as Record<string, string>) }
}
