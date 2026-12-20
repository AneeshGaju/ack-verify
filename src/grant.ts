/**
 * ACK-ID core Section 5 (grants) and the grant half of Section 7 (verification).
 *
 * Order matters: nothing in the payload is trusted until the signature verifies against
 * a key pinned for exactly the owner named in `iss`. Single-use redemption is NOT done
 * here; it runs last, after the scope check, so a grant is only spent by a request that
 * would otherwise succeed (see `redeemGrant`).
 */
import { compactVerify, decodeProtectedHeader, importJWK, type JWK } from "jose"
import { reject, AckError } from "./errors.js"
import { fromDid } from "./identity.js"
import { isAcceptedAlg, selectKey } from "./keys.js"
import { artifactReference } from "./reference.js"
import type { ReplayStore } from "./types.js"

const S5 = "ACK-ID core 5"
const S7 = "ACK-ID core 7"
const S8 = "ACK-ID core 8"

/** Claims core recognizes. `crit` may never name one of these. */
export const TABLE_CLAIMS = new Set(["iss", "sub", "aud", "scope", "iat", "exp", "jti", "cnf", "constraints", "nbf", "crit"])
/** Reserved for ext-controller and ext-delegation; a core verifier rejects them. */
export const RESERVED_SCOPES = new Set(["control", "register"])

export interface GrantPayload {
  iss: string
  sub: string
  aud: string
  scope: string
  iat: number
  exp: number
  nbf?: number
  jti: string
  cnf: { jkt: string }
  constraints?: Record<string, unknown>
  crit?: string[]
  [claim: string]: unknown
}

export interface VerifiedGrant {
  compact: string
  /** base64url(SHA-256(compact)), the ACK artifact reference (Section 4.2). */
  reference: string
  header: { alg: string; typ: string; kid: string }
  payload: GrantPayload
  scopes: string[]
}

/**
 * Pinned owner keys, keyed by the owner's DID (`did:web:...`). Onboarding writes this;
 * unpinning a compromised key is deleting it here (Section 8).
 */
export type OwnerPins = ReadonlyMap<string, readonly JWK[]>

/** Evaluates one `constraints` member against the request. Return false (or throw) to deny. */
export type ConstraintEvaluator = (value: unknown, ctx: GrantContext) => boolean | Promise<boolean>
/** Evaluates one extension claim named in `crit`. Return true to accept; anything else (or a throw) rejects. */
export type CritHandler = (value: unknown, grant: GrantPayload) => boolean | Promise<boolean>

export interface GrantContext {
  /** Canonical DID of the agent proven by the request signature. */
  agentDid: string
  /** RFC 7638 thumbprint of the key that signed the request. */
  possessionJkt: string
  /** Anything the RP's constraint evaluators need (the parsed request, an amount, a region). */
  request?: unknown
}

export interface GrantPolicy {
  /** Identifier(s) the RP recognizes as its own. `aud` must equal one exactly. */
  audience: string | readonly string[]
  owners: OwnerPins
  /** Section 8: the RP's maximum `exp - iat`, in seconds. Required, no default. */
  maxLifetimeSec: number
  skewSec?: number
  /** Unix seconds. */
  now?: number
  constraints?: Readonly<Record<string, ConstraintEvaluator>>
  crit?: Readonly<Record<string, CritHandler>>
  /** Section 8 revocation posture, e.g. an ext-revocation list lookup. True = revoked. */
  isRevoked?: (grant: VerifiedGrant) => boolean | Promise<boolean>
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v)
const isNumeric = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v)
const nonEmptyString = (v: unknown): v is string => typeof v === "string" && v.length > 0

/** RFC 6749 scope grammar: tokens of %x21 / %x23-5B / %x5D-7E separated by single spaces. */
export function parseScope(scope: unknown): string[] {
  if (!nonEmptyString(scope)) return reject("grant_claim_invalid", "scope must be a non-empty string", S5)
  const tokens = scope.split(" ")
  for (const t of tokens) {
    if (!/^[\x21\x23-\x5B\x5D-\x7E]+$/.test(t)) return reject("grant_claim_invalid", `scope is malformed near "${t}"`, S5)
  }
  return tokens
}

function canonicalDid(v: unknown, claim: string): string {
  if (!nonEmptyString(v)) return reject("grant_claim_invalid", `${claim} must be a DID string`, S5)
  let did: string
  try {
    did = fromDid(v).did
  } catch (e) {
    return reject("grant_claim_invalid", `${claim} is not a valid did:web identity: ${(e as Error).message}`, "ACK-ID core 3.1")
  }
  // Exact spelling: a DID that only matches after normalization is not the same string the
  // issuer signed, and comparisons downstream (pins, sub, jti keys) are byte-exact.
  if (did !== v) return reject("grant_claim_invalid", `${claim} is not in canonical form`, "ACK-ID core 3.1")
  return did
}

/** Structural checks on header + payload that do not need the signature. */
function checkHeader(compact: string): { alg: string; typ: string; kid: string } {
  if (typeof compact !== "string" || compact.split(".").length !== 3)
    return reject("grant_malformed", "grant is not a compact JWS", S5)
  let h: Record<string, unknown>
  try {
    h = decodeProtectedHeader(compact) as Record<string, unknown>
  } catch {
    return reject("grant_malformed", "grant header does not decode", S5)
  }
  if (h.typ !== "grant+jwt") return reject("grant_typ_invalid", `typ must be "grant+jwt", got ${JSON.stringify(h.typ)}`, S5)
  if (!isAcceptedAlg(h.alg)) return reject("alg_rejected", `grant alg ${String(h.alg)} is not accepted`, "ACK-ID core 4")
  if (!nonEmptyString(h.kid)) return reject("key_missing_kid", "grant header has no kid", "ACK-ID core 4.1")
  // A JWS `crit` header names header parameters we would have to understand; core defines none.
  if (h.crit !== undefined) return reject("grant_header_crit", "grant header carries a crit parameter this verifier does not implement", S5)
  for (const p of ["jku", "jwk", "x5u", "x5c"])
    if (h[p] !== undefined) return reject("grant_header_key_hint", `grant header carries ${p}; keys come only from onboarding pins`, S7)
  return { alg: h.alg, typ: h.typ, kid: h.kid }
}

function unverifiedIssuer(compact: string): string {
  const seg = compact.split(".")[1]!
  let p: unknown
  try {
    p = JSON.parse(Buffer.from(seg, "base64url").toString("utf8"))
  } catch {
    return reject("grant_malformed", "grant payload does not decode", S5)
  }
  if (!isObject(p)) return reject("grant_malformed", "grant payload is not a JSON object", S5)
  return canonicalDid(p.iss, "iss")
}

function checkClaims(p: Record<string, unknown>, policy: GrantPolicy, ctx: GrantContext): GrantPayload {
  const skew = policy.skewSec ?? 60
  const now = policy.now ?? Math.floor(Date.now() / 1000)

  canonicalDid(p.iss, "iss")
  const sub = canonicalDid(p.sub, "sub")

  if (typeof p.aud !== "string")
    return reject("grant_aud_invalid", "aud must be a single string (core never accepts other aud shapes)", S5)
  const audiences = typeof policy.audience === "string" ? [policy.audience] : policy.audience
  if (!audiences.includes(p.aud)) return reject("grant_aud_mismatch", `aud ${JSON.stringify(p.aud)} is not this RP`, S7)

  const scopes = parseScope(p.scope)
  for (const t of scopes)
    if (RESERVED_SCOPES.has(t)) return reject("grant_scope_reserved", `scope token "${t}" is reserved for an extension`, S5)

  for (const c of ["iat", "exp"] as const)
    if (!isNumeric(p[c])) return reject("grant_claim_invalid", `${c} must be numeric`, S5)
  if (p.nbf !== undefined && !isNumeric(p.nbf)) return reject("grant_claim_invalid", "nbf must be numeric", S5)
  const iat = p.iat as number
  const exp = p.exp as number
  const nbf = p.nbf as number | undefined

  if (!nonEmptyString(p.jti)) return reject("grant_claim_invalid", "jti must be a non-empty string", S5)
  if (!isObject(p.cnf) || !nonEmptyString(p.cnf.jkt))
    return reject("grant_cnf_missing", "grant has no cnf.jkt; core has no bearer artifacts", S5)
  if (p.constraints !== undefined && !isObject(p.constraints))
    return reject("grant_claim_invalid", "constraints must be an object", S5)

  // crit: non-empty array of unique strings, naming only present, non-table claims.
  if (p.crit !== undefined) {
    const crit = p.crit
    if (!Array.isArray(crit) || crit.length === 0) return reject("grant_crit_invalid", "crit must be a non-empty array", S5)
    const seen = new Set<string>()
    for (const name of crit) {
      if (!nonEmptyString(name)) return reject("grant_crit_invalid", "crit entries must be strings", S5)
      if (seen.has(name)) return reject("grant_crit_invalid", `crit names "${name}" twice`, S5)
      seen.add(name)
      if (TABLE_CLAIMS.has(name)) return reject("grant_crit_invalid", `crit may not name core claim "${name}"`, S5)
      // Own properties only: `in` and plain indexing would see Object.prototype members
      // ("toString", "constructor"), so an absent or unimplemented claim would pass.
      if (!Object.hasOwn(p, name)) return reject("grant_crit_invalid", `crit names "${name}", which is absent`, S5)
      if (!policy.crit || !Object.hasOwn(policy.crit, name)) return reject("grant_crit_unsupported", `crit names "${name}", which this verifier does not implement`, S5)
    }
  }

  // Time rules. Issuer-vs-issuer comparisons take no skew; check them first so a malformed
  // grant reports as malformed whatever the clock says.
  if (!(exp > iat)) return reject("grant_malformed", "exp is not after iat (empty validity interval)", S5)
  if (nbf !== undefined && !(exp > nbf)) return reject("grant_malformed", "exp is not after nbf (empty validity interval)", S5)
  if (!(iat <= now + skew)) return reject("grant_not_yet_valid", "iat is in the future beyond skew", S5)
  if (nbf !== undefined && !(nbf <= now + skew)) return reject("grant_not_yet_valid", "nbf is in the future beyond skew", S5)
  if (!(exp > now - skew)) return reject("grant_expired", "grant has expired", S5)

  if (!(policy.maxLifetimeSec > 0)) return reject("policy_invalid", "maxLifetimeSec must be a positive duration", S8)
  if (exp - iat > policy.maxLifetimeSec)
    return reject("grant_lifetime_exceeded", `lifetime ${exp - iat}s exceeds the RP maximum ${policy.maxLifetimeSec}s`, S8)

  if (sub !== ctx.agentDid) return reject("grant_sub_mismatch", `sub ${sub} is not the requesting agent ${ctx.agentDid}`, S7)
  if (p.cnf.jkt !== ctx.possessionJkt)
    return reject("grant_cnf_mismatch", "cnf.jkt does not match the key that signed the request", S7)

  return p as GrantPayload
}

/**
 * Header rules, owner pin lookup bound to `iss`, and signature. Returns the verified
 * header and the (now trusted, but not yet claim-checked) payload object.
 */
export async function openGrant(
  compact: string,
  owners: OwnerPins,
): Promise<{ header: { alg: string; typ: string; kid: string }; payload: Record<string, unknown> }> {
  const header = checkHeader(compact)
  const iss = unverifiedIssuer(compact)

  const pinned = owners.get(iss)
  if (!pinned || pinned.length === 0) return reject("grant_owner_unknown", `iss ${iss} is not an onboarded owner`, S7)
  // Select only among THIS owner's pins: one owner can never mint grants for another.
  const jwk = await selectKey([...pinned], header.kid, header.alg, "grant")

  let payloadBytes: Uint8Array
  try {
    const key = await importJWK({ ...jwk, alg: undefined, use: undefined, key_ops: undefined }, header.alg)
    const res = await compactVerify(compact, key, { algorithms: [header.alg] })
    payloadBytes = res.payload
  } catch (e) {
    if (e instanceof AckError) throw e
    return reject("grant_signature_invalid", "grant signature does not verify against the owner's pinned key", S7)
  }

  let payload: unknown
  try {
    payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(payloadBytes))
  } catch {
    return reject("grant_malformed", "grant payload is not JSON", S5)
  }
  if (!isObject(payload)) return reject("grant_malformed", "grant payload is not a JSON object", S5)
  return { header, payload }
}

/**
 * Verify one presented grant for one request. Throws AckError on any failure.
 * `ctx` comes from a request signature that has already verified.
 */
export async function verifyGrant(compact: string, ctx: GrantContext, policy: GrantPolicy): Promise<VerifiedGrant> {
  const { header, payload } = await openGrant(compact, policy.owners)
  const claims = checkClaims(payload, policy, ctx)

  for (const name of claims.crit ?? []) {
    const ok = await policy.crit![name]!(claims[name], claims)
    if (ok !== true) return reject("grant_crit_failed", `critical claim "${name}" did not pass`, S5)
  }

  for (const [member, value] of Object.entries(claims.constraints ?? {})) {
    const evaluate = policy.constraints && Object.hasOwn(policy.constraints, member) ? policy.constraints[member] : undefined
    // Members only narrow, so an unknown one must reject: skipping it would widen the grant.
    if (!evaluate) return reject("grant_constraint_unknown", `constraint "${member}" is not understood by this RP`, S5)
    let ok: boolean
    try {
      ok = await evaluate(value, ctx)
    } catch (e) {
      if (e instanceof AckError) throw e
      ok = false
    }
    if (!ok) return reject("grant_constraint_failed", `constraint "${member}" is not satisfied`, S7)
  }

  const verified: VerifiedGrant = {
    compact,
    reference: artifactReference(compact),
    header,
    payload: claims,
    scopes: parseScope(claims.scope),
  }
  if (policy.isRevoked && (await policy.isRevoked(verified))) return reject("grant_revoked", "grant is revoked", S8)
  return verified
}

/**
 * Section 8 single-use redemption: one atomic check-and-set keyed by (iss, jti), held until
 * exp + skew. Call only after every other check (scope included) has passed.
 */
export async function redeemGrant(grant: VerifiedGrant, store: ReplayStore, skewSec = 60): Promise<void> {
  const key = `grant:${JSON.stringify([grant.payload.iss, grant.payload.jti])}`
  const fresh = await store.claim(key, grant.payload.exp + skewSec)
  if (!fresh) reject("grant_spent", "single-use grant was already redeemed", S8)
}
