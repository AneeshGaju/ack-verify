/**
 * ACK-ID core Section 6: signed requests. RFC 9421 HTTP Message Signatures, profiled
 * to stay Web Bot Auth compatible, carrying `Signature-Agent` (Web Bot Auth) and the
 * `Grant` field (ACK-ID core), with RFC 9530 `Content-Digest` binding the body.
 *
 * Built from scratch on WebCrypto (Ed25519, ECDSA P-256/SHA-256 in IEEE P1363 r||s
 * form, as RFC 9421 Section 3.3.4 requires) and `structured-headers` (RFC 9651).
 */
import {
  parseDictionary,
  parseItem,
  parseList,
  serializeDictionary,
  serializeInnerList,
  serializeItem,
  serializeList,
  isInnerList,
  Token,
  type BareItem,
  type Dictionary,
  type InnerList,
  type Item,
  type Parameters,
} from "structured-headers"
import type { JWK } from "jose"
import { AckError, reject } from "./errors.js"
import { fromUrl } from "./identity.js"
import { isCoreKey, thumbprint } from "./keys.js"
import { contentDigest, verifyContentDigest } from "./digest.js"
import type { ReplayStore } from "./types.js"

const S6 = "ACK-ID core 6"
const S4 = "ACK-ID core 4"
const S41 = "ACK-ID core 4.1"
const RFC9421 = "ACK-ID core 6 (RFC 9421)"

export interface HttpRequestLike {
  method: string
  url: string
  headers: Headers | Record<string, string>
  body?: Uint8Array
}

/** ACK/JOSE algorithm names accepted for request signatures. */
export type SigAlg = "Ed25519" | "ES256"
/** RFC 9421 Section 6.2 algorithm names for the same two algorithms. */
export type HttpSigAlg = "ed25519" | "ecdsa-p256-sha256"

const HTTP_ALG: Record<SigAlg, HttpSigAlg> = { Ed25519: "ed25519", ES256: "ecdsa-p256-sha256" }
const FROM_HTTP_ALG: Record<string, SigAlg> = { ed25519: "Ed25519", "ecdsa-p256-sha256": "ES256" }

export interface CoveredComponent {
  name: string
  params: Record<string, string | number | boolean>
}

export interface SignatureParams {
  created: number
  expires?: number
  keyid: string
  alg?: string
  nonce?: string
  tag?: string
}

export interface ParsedSignature {
  label: string
  components: CoveredComponent[]
  params: SignatureParams
  signature: Uint8Array
  signatureBase: string
  signatureAgent: string
  grants: string[]
}

export interface SignOptions {
  key: CryptoKey | JWK
  alg: SigAlg
  /** RFC 7638 thumbprint of the signing key (ACK-ID core 4.1). */
  keyid: string
  /** The agent's identity URL (ACK-ID core 3.1). */
  signatureAgent: string
  /** Compact JWT grants, carried in `Grant` and covered as `"grant";sf`. */
  grants?: string[]
  created?: number
  expires?: number
  nonce?: string
  /** Signature label; default "sig1". */
  label?: string
  tag?: string
}

export interface VerifyOptions {
  /**
   * Resolve the agent's public key named by `keyid` (ACK-ID core 3.2 / 4.1). `alg` is the
   * JOSE-style name ("Ed25519" | "ES256") when the signature states one, else undefined.
   * `signatureAgent` is the (still untrusted) identity URL to resolve keys from.
   */
  resolveKey: (keyid: string, alg?: string, signatureAgent?: string) => Promise<JWK>
  now?: number
  /** Maximum `created` age; default 300 seconds. */
  maxAgeSec?: number
  /** Clock-skew allowance; default 60 seconds. */
  skewSec?: number
  replay?: ReplayStore
  /** When true, verification fails unless a replay store is supplied. */
  requireReplayProtection?: boolean
  /** Evaluate this label instead of choosing one. */
  label?: string
}

export interface VerifiedRequest {
  label: string
  signatureAgent: string
  keyid: string
  jwk: JWK
  grants: string[]
  created: number
  expires?: number
  nonce?: string
  components: CoveredComponent[]
}

// ---------------------------------------------------------------------------
// Helpers

function toHeaders(h: Headers | Record<string, string>): Headers {
  if (h instanceof Headers) return new Headers(h)
  const out = new Headers()
  for (const [k, v] of Object.entries(h)) out.append(k, v)
  return out
}

function hasBody(req: HttpRequestLike): boolean {
  return req.body !== undefined && req.body.length > 0
}

const NORMALIZED_METHODS = new Set(["DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT"])
/** The method as it goes on the wire (fetch uppercases these six; others are case-sensitive). */
function methodValue(m: string): string {
  const u = m.toUpperCase()
  return NORMALIZED_METHODS.has(u) ? u : m
}

function parseTarget(url: string): URL {
  try {
    const u = new URL(url)
    if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error("not http(s)")
    return u
  } catch {
    return reject("target_uri_invalid", `request URL is not an absolute http(s) URI: ${url}`, RFC9421)
  }
}

function paramsToRecord(p: Parameters): Record<string, string | number | boolean> {
  const out: Record<string, string | number | boolean> = {}
  for (const [k, v] of p) {
    if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") out[k] = v
    else if (v instanceof Token) out[k] = v.toString()
    else out[k] = String(v)
  }
  return out
}

const b64 = (u: Uint8Array) => Buffer.from(u).toString("base64url")

/** Fields whose structured type is known, for the `sf` and `key` component parameters. */
const SF_TYPES: Record<string, "list" | "item" | "dictionary"> = {
  grant: "list",
  "signature-agent": "item",
  "content-digest": "dictionary",
  "repr-digest": "dictionary",
  "signature-input": "dictionary",
  signature: "dictionary",
}

function fieldError(name: string, msg: string): never {
  if (name === "grant") return reject("grant_field_invalid", `Grant field: ${msg}`, S6)
  if (name === "signature-agent") return reject("signature_agent_invalid", `Signature-Agent field: ${msg}`, S6)
  return reject("component_invalid", `${name}: ${msg}`, RFC9421)
}

function reserializeMember(m: Item | InnerList): string {
  return isInnerList(m) ? serializeInnerList(m) : serializeItem(m)
}

/** RFC 9421 Section 2.1 / 2.2: the value of one covered component. */
function componentValue(item: Item, req: HttpRequestLike, headers: Headers): string {
  const [rawName, params] = item
  if (typeof rawName !== "string")
    return reject("signature_input_invalid", "component identifiers must be strings", RFC9421)
  const name = rawName
  if (name.startsWith("@")) {
    if (params.size > 0) return reject("component_unsupported", `parameters on ${name} are not supported`, RFC9421)
    const url = parseTarget(req.url)
    switch (name) {
      case "@method":
        return methodValue(req.method)
      case "@target-uri":
        return req.url
      case "@authority":
        return url.host.toLowerCase()
      case "@scheme":
        return url.protocol.slice(0, -1).toLowerCase()
      case "@path":
        return url.pathname || "/"
      case "@query":
        return url.search || "?"
      case "@request-target":
        return (url.pathname || "/") + url.search
      default:
        return reject("component_unsupported", `derived component ${name} is not supported`, RFC9421)
    }
  }
  if (name !== name.toLowerCase())
    return reject("signature_input_invalid", `component name ${name} must be lowercase`, RFC9421)
  for (const p of params.keys())
    if (p !== "sf" && p !== "key") return reject("component_unsupported", `parameter ${p} on ${name} is not supported`, RFC9421)
  const raw = headers.get(name)
  if (raw === null) return reject("component_missing", `covered field ${name} is absent`, RFC9421)
  const value = raw.trim()
  const key = params.get("key")
  if (key !== undefined) {
    if (typeof key !== "string") return reject("signature_input_invalid", `key parameter on ${name} must be a string`, RFC9421)
    let dict: Dictionary
    try {
      dict = parseDictionary(value)
    } catch (e) {
      return fieldError(name, `not a structured-field Dictionary (${(e as Error).message})`)
    }
    const member = dict.get(key)
    if (member === undefined) return reject("component_missing", `${name} has no member ${key}`, RFC9421)
    return reserializeMember(member)
  }
  if (params.get("sf") === true) {
    const type = SF_TYPES[name]
    if (!type) return reject("component_unsupported", `structured type of ${name} is unknown`, RFC9421)
    try {
      if (type === "list") return serializeList(parseList(value))
      if (type === "item") return serializeItem(parseItem(value))
      return serializeDictionary(parseDictionary(value))
    } catch (e) {
      return fieldError(name, `does not parse as an sf ${type} (${(e as Error).message})`)
    }
  }
  return value
}

/** RFC 9421 Section 2.5: create the signature base for a parsed `Signature-Input` member. */
function signatureBaseFor(req: HttpRequestLike, headers: Headers, member: InnerList): string {
  const seen = new Set<string>()
  const lines: string[] = []
  for (const item of member[0]) {
    const id = serializeItem(item)
    if (item[0] === "@signature-params")
      reject("signature_input_invalid", "@signature-params cannot be a covered component", RFC9421)
    if (seen.has(id)) reject("signature_input_invalid", `component ${id} is covered twice`, RFC9421)
    seen.add(id)
    const value = componentValue(item, req, headers)
    if (/[\r\n]/.test(value)) reject("component_invalid", `component ${id} contains a line break`, RFC9421)
    lines.push(`${id}: ${value}`)
  }
  lines.push(`"@signature-params": ${serializeInnerList(member)}`)
  return lines.join("\n")
}

/**
 * Build the RFC 9421 signature base for a request, given one serialized
 * `Signature-Input` member value, e.g. `("@method" "@target-uri");created=1;keyid="k"`.
 */
export function buildSignatureBase(req: HttpRequestLike, signatureParams: string): string {
  let parsed
  try {
    parsed = parseList(signatureParams)
  } catch (e) {
    return reject("signature_input_invalid", `signature parameters do not parse: ${(e as Error).message}`, RFC9421)
  }
  const member = parsed[0]
  if (parsed.length !== 1 || !member || !isInnerList(member))
    return reject("signature_input_invalid", "signature parameters must be one inner list", RFC9421)
  return signatureBaseFor(req, toHeaders(req.headers), member)
}

function intParam(p: Parameters, name: string, required: boolean): number | undefined {
  const v = p.get(name)
  if (v === undefined) {
    if (required) reject("signature_params_invalid", `signature parameter ${name} is missing`, S6)
    return undefined
  }
  if (typeof v !== "number" || !Number.isInteger(v))
    return reject("signature_params_invalid", `signature parameter ${name} must be an integer`, S6)
  return v
}

function strParam(p: Parameters, name: string, required: boolean): string | undefined {
  const v = p.get(name)
  if (v === undefined) {
    if (required) reject("signature_params_invalid", `signature parameter ${name} is missing`, S6)
    return undefined
  }
  if (typeof v !== "string") return reject("signature_params_invalid", `signature parameter ${name} must be a string`, S6)
  return v
}

function readParams(p: Parameters): SignatureParams {
  const out: SignatureParams = {
    created: intParam(p, "created", true)!,
    keyid: strParam(p, "keyid", true)!,
  }
  const expires = intParam(p, "expires", false)
  if (expires !== undefined) out.expires = expires
  const alg = strParam(p, "alg", false)
  if (alg !== undefined) out.alg = alg
  const nonce = strParam(p, "nonce", false)
  if (nonce !== undefined) out.nonce = nonce
  const tag = strParam(p, "tag", false)
  if (tag !== undefined) out.tag = tag
  return out
}

// ---------------------------------------------------------------------------
// Coverage (ACK-ID core 6)

function covers(components: Item[], name: string, ok: (p: Parameters) => boolean): boolean {
  return components.some(([n, p]) => n === name && ok(p))
}

const noParams = (p: Parameters) => p.size === 0
const plainOrSf = (p: Parameters) => p.size === 0 || (p.size === 1 && p.get("sf") === true)
const agentForm = (p: Parameters) =>
  [...p.keys()].every((k) => k === "sf" || k === "key") && (p.get("sf") === undefined || p.get("sf") === true)
const sfOnly = (p: Parameters) => p.size === 1 && p.get("sf") === true

/** The components ACK-ID core 6 requires for this request that the signature does not cover. */
function missingCoverage(components: Item[], req: HttpRequestLike, headers: Headers): string[] {
  const missing: string[] = []
  if (!covers(components, "@method", noParams)) missing.push(`"@method"`)
  if (!covers(components, "@target-uri", noParams)) missing.push(`"@target-uri"`)
  if (!covers(components, "signature-agent", agentForm)) missing.push(`"signature-agent"`)
  if (hasBody(req) && !covers(components, "content-digest", plainOrSf)) missing.push(`"content-digest"`)
  if (headers.has("grant") && !covers(components, "grant", sfOnly)) missing.push(`"grant";sf`)
  return missing
}

// ---------------------------------------------------------------------------
// Field extraction

function parseGrants(headers: Headers): string[] {
  const raw = headers.get("grant")
  if (raw === null) return []
  let list
  try {
    list = parseList(raw.trim())
  } catch (e) {
    return reject("grant_field_invalid", `Grant field is not a structured-field List: ${(e as Error).message}`, S6)
  }
  if (list.length === 0) return reject("grant_field_invalid", "Grant field is empty", S6)
  return list.map((m) => {
    if (isInnerList(m) || !(m[0] instanceof Token) || m[1].size > 0)
      return reject("grant_field_invalid", "Grant field members must be bare Tokens", S6)
    return m[0].toString()
  })
}

function extractSignatureAgent(headers: Headers, components: Item[]): string {
  const raw = headers.get("signature-agent")
  if (raw === null) return reject("signature_agent_missing", "Signature-Agent field is absent", S6)
  const covered = components.find(([n, p]) => n === "signature-agent" && agentForm(p))
  const key = covered?.[1].get("key")
  let item: Item | InnerList | undefined
  try {
    item = typeof key === "string" ? parseDictionary(raw.trim()).get(key) : parseItem(raw.trim())
  } catch (e) {
    return reject("signature_agent_invalid", `Signature-Agent does not parse: ${(e as Error).message}`, S6)
  }
  if (!item || isInnerList(item) || typeof item[0] !== "string")
    return reject("signature_agent_invalid", "Signature-Agent must be a structured-field String", S6)
  try {
    fromUrl(item[0])
  } catch (e) {
    return reject("signature_agent_invalid", `Signature-Agent is not an identity URL: ${(e as Error).message}`, S6)
  }
  return item[0]
}

// ---------------------------------------------------------------------------
// Selection

interface Selected {
  label: string
  member: InnerList
  signature: Uint8Array
}

function readSignatureDicts(headers: Headers): { inputs: Dictionary; sigs: Dictionary } {
  const si = headers.get("signature-input")
  const sg = headers.get("signature")
  if (si === null || sg === null) return reject("signature_missing", "Signature-Input and Signature are required", S6)
  let inputs: Dictionary, sigs: Dictionary
  try {
    inputs = parseDictionary(si.trim())
  } catch (e) {
    return reject("signature_input_invalid", `Signature-Input does not parse: ${(e as Error).message}`, RFC9421)
  }
  try {
    sigs = parseDictionary(sg.trim())
  } catch (e) {
    return reject("signature_field_invalid", `Signature does not parse: ${(e as Error).message}`, RFC9421)
  }
  return { inputs, sigs }
}

function memberFor(inputs: Dictionary, sigs: Dictionary, label: string): Selected {
  const member = inputs.get(label)
  const sig = sigs.get(label)
  if (member === undefined || sig === undefined)
    return reject("signature_missing", `no signature labeled ${label}`, RFC9421)
  if (!isInnerList(member)) return reject("signature_input_invalid", `Signature-Input ${label} is not an inner list`, RFC9421)
  if (isInnerList(sig) || !(sig[0] instanceof ArrayBuffer))
    return reject("signature_field_invalid", `Signature ${label} is not a byte sequence`, RFC9421)
  return { label, member, signature: new Uint8Array(sig[0]) }
}

function select(req: HttpRequestLike, headers: Headers, label?: string): Selected {
  const { inputs, sigs } = readSignatureDicts(headers)
  if (label !== undefined) return memberFor(inputs, sigs, label)
  let first: Selected | undefined
  for (const l of inputs.keys()) {
    let cand: Selected
    try {
      cand = memberFor(inputs, sigs, l)
    } catch {
      continue
    }
    first ??= cand
    if (missingCoverage(cand.member[0], req, headers).length === 0) return cand
  }
  return first ?? reject("signature_missing", "no complete signature found", RFC9421)
}

interface Prepared extends Selected {
  params: SignatureParams
  signatureBase: string
  headers: Headers
}

function prepare(req: HttpRequestLike, label?: string): Prepared {
  const headers = toHeaders(req.headers)
  const sel = select(req, headers, label)
  const params = readParams(sel.member[1])
  const signatureBase = signatureBaseFor(req, headers, sel.member)
  return { ...sel, params, signatureBase, headers }
}

const toComponents = (items: Item[]): CoveredComponent[] =>
  items.map(([n, p]) => ({ name: String(n), params: paramsToRecord(p) }))

/** Find and parse the signature to evaluate (no cryptographic or policy checks). */
export function parseSignature(req: HttpRequestLike, opts: { label?: string } = {}): ParsedSignature {
  const p = prepare(req, opts.label)
  return {
    label: p.label,
    components: toComponents(p.member[0]),
    params: p.params,
    signature: p.signature,
    signatureBase: p.signatureBase,
    signatureAgent: extractSignatureAgent(p.headers, p.member[0]),
    grants: parseGrants(p.headers),
  }
}

// ---------------------------------------------------------------------------
// Crypto

function algOfJwk(jwk: JWK): SigAlg | undefined {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") return "Ed25519"
  if (jwk.kty === "EC" && jwk.crv === "P-256") return "ES256"
  return undefined
}

function webAlg(alg: SigAlg): { importAlg: AlgorithmIdentifier | EcKeyImportParams; signAlg: AlgorithmIdentifier | EcdsaParams } {
  return alg === "Ed25519"
    ? { importAlg: { name: "Ed25519" }, signAlg: { name: "Ed25519" } }
    : { importAlg: { name: "ECDSA", namedCurve: "P-256" }, signAlg: { name: "ECDSA", hash: "SHA-256" } }
}

function cryptoKeyAlg(key: CryptoKey): SigAlg | undefined {
  const a = key.algorithm as { name: string; namedCurve?: string }
  if (a.name === "Ed25519") return "Ed25519"
  if (a.name === "ECDSA" && a.namedCurve === "P-256") return "ES256"
  return undefined
}

function publicJwk(jwk: JWK): JsonWebKey {
  return jwk.kty === "OKP" ? { kty: "OKP", crv: jwk.crv, x: jwk.x } : { kty: "EC", crv: jwk.crv, x: jwk.x, y: jwk.y }
}

async function verifyBytes(alg: SigAlg, jwk: JWK, base: string, sig: Uint8Array): Promise<boolean> {
  if (sig.length !== 64) return false
  const { importAlg, signAlg } = webAlg(alg)
  let key: CryptoKey
  try {
    key = await crypto.subtle.importKey("jwk", publicJwk(jwk), importAlg, false, ["verify"])
  } catch (e) {
    return reject("key_invalid", `public key does not import: ${(e as Error).message}`, S4)
  }
  return crypto.subtle.verify(signAlg, key, new Uint8Array(sig), new TextEncoder().encode(base))
}

/** Verify a raw RFC 9421 signature over a signature base (no ACK policy). */
export async function verifySignatureBase(alg: SigAlg, jwk: JWK, signatureBase: string, signature: Uint8Array): Promise<boolean> {
  return verifyBytes(alg, jwk, signatureBase, signature)
}

// ---------------------------------------------------------------------------
// Signing

const LABEL_RE = /^[a-z*][a-z0-9_\-.*]*$/

/**
 * Sign a request per ACK-ID core 6. Returns the header fields to add:
 * `Signature-Input`, `Signature`, `Signature-Agent`, and `Grant` / `Content-Digest` when
 * applicable. Existing `Signature-Input`/`Signature` members under other labels are kept.
 */
export async function signRequest(req: HttpRequestLike, opts: SignOptions): Promise<Record<string, string>> {
  const label = opts.label ?? "sig1"
  if (!LABEL_RE.test(label)) reject("sign_options_invalid", `invalid signature label ${label}`, RFC9421)
  if (opts.alg !== "Ed25519" && opts.alg !== "ES256") reject("alg_rejected", `algorithm ${String(opts.alg)} is not accepted`, S4)
  try {
    fromUrl(opts.signatureAgent)
  } catch (e) {
    reject("sign_options_invalid", `signatureAgent is not an identity URL: ${(e as Error).message}`, S6)
  }
  parseTarget(req.url)

  const { importAlg, signAlg } = webAlg(opts.alg)
  let key: CryptoKey
  if (opts.key instanceof CryptoKey) {
    key = opts.key as CryptoKey
    if (cryptoKeyAlg(key) !== opts.alg) reject("alg_key_mismatch", `signing key does not match ${opts.alg}`, S4)
  } else {
    const jwk = opts.key as JWK
    if (algOfJwk(jwk) !== opts.alg) reject("alg_key_mismatch", `signing key does not match ${opts.alg}`, S4)
    if ((await thumbprint(jwk)) !== opts.keyid) reject("keyid_mismatch", "keyid is not the signing key's RFC 7638 thumbprint", S41)
    const { alg: _a, use: _u, key_ops: _k, kid: _kid, ...bare } = jwk
    key = await crypto.subtle.importKey("jwk", bare as JsonWebKey, importAlg, false, ["sign"])
  }

  const headers = toHeaders(req.headers)
  const added: Record<string, string> = {}
  added["Signature-Agent"] = serializeItem(opts.signatureAgent)
  if (opts.grants && opts.grants.length > 0) {
    const tokens = opts.grants.map((g) => {
      try {
        return [new Token(g), new Map()] as Item
      } catch {
        return reject("grant_field_invalid", "a grant is not a valid structured-field Token", S6)
      }
    })
    added["Grant"] = serializeList(tokens)
  }
  if (hasBody(req)) added["Content-Digest"] = contentDigest(req.body!)
  for (const [k, v] of Object.entries(added)) headers.set(k, v)

  const components: Item[] = [
    ["@method", new Map()],
    ["@target-uri", new Map()],
  ]
  if (added["Content-Digest"]) components.push(["content-digest", new Map()])
  components.push(["signature-agent", new Map()])
  if (added["Grant"]) components.push(["grant", new Map([["sf", true]])])

  const created = opts.created ?? Math.floor(Date.now() / 1000)
  const params: Parameters = new Map<string, BareItem>()
  if (!Number.isInteger(created)) reject("sign_options_invalid", "created must be an integer", S6)
  params.set("created", created)
  if (opts.expires !== undefined) {
    if (!Number.isInteger(opts.expires)) reject("sign_options_invalid", "expires must be an integer", S6)
    params.set("expires", opts.expires)
  }
  params.set("keyid", opts.keyid)
  params.set("alg", HTTP_ALG[opts.alg])
  if (opts.nonce !== undefined) params.set("nonce", opts.nonce)
  if (opts.tag !== undefined) params.set("tag", opts.tag)

  const member: InnerList = [components, params]
  const base = signatureBaseFor(req, headers, member)
  const sig = new Uint8Array(await crypto.subtle.sign(signAlg, key, new TextEncoder().encode(base)))

  const merge = (field: string, value: Item | InnerList): string => {
    const existing = headers.get(field)
    let dict: Dictionary = new Map()
    if (existing !== null && existing.trim() !== "") {
      try {
        dict = parseDictionary(existing.trim())
      } catch {
        return reject("sign_options_invalid", `existing ${field} field does not parse`, RFC9421)
      }
    }
    dict.set(label, value)
    return serializeDictionary(dict)
  }
  added["Signature-Input"] = merge("signature-input", member)
  added["Signature"] = merge("signature", [sig, new Map()])
  return added
}

// ---------------------------------------------------------------------------
// Verification

/**
 * Verify a signed request per ACK-ID core 6 and 7 step 1 (possession). Grants are
 * returned for the caller to evaluate (Section 5 / 7 step 2); this function only
 * checks their carriage and coverage.
 */
export async function verifyRequestSignature(req: HttpRequestLike, opts: VerifyOptions): Promise<VerifiedRequest> {
  const now = opts.now ?? Math.floor(Date.now() / 1000)
  const maxAge = opts.maxAgeSec ?? 300
  const skew = opts.skewSec ?? 60
  if (opts.requireReplayProtection && !opts.replay)
    reject("replay_protection_unavailable", "replay protection is required but no replay store is configured", S6)

  const p = prepare(req, opts.label)
  const missing = missingCoverage(p.member[0], req, p.headers)
  if (missing.length > 0) reject("coverage_missing", `signature ${p.label} does not cover ${missing.join(", ")}`, S6)

  const grants = parseGrants(p.headers)
  const signatureAgent = extractSignatureAgent(p.headers, p.member[0])

  const { created, expires, keyid, nonce } = p.params
  if (created > now + skew) reject("signature_from_future", `created ${created} is beyond the allowed clock skew`, S6)
  if (created < now - maxAge) reject("signature_expired", `created ${created} is older than ${maxAge} seconds`, S6)
  if (expires !== undefined) {
    if (expires < created) reject("signature_params_invalid", "expires precedes created", S6)
    if (expires <= now - skew) reject("signature_expired", `signature expired at ${expires}`, S6)
  }

  if (hasBody(req) || covers(p.member[0], "content-digest", plainOrSf)) {
    const cd = p.headers.get("content-digest")
    if (cd === null) reject("content_digest_invalid", "Content-Digest is absent", S6)
    verifyContentDigest(cd!, req.body ?? new Uint8Array())
  }

  let statedAlg: SigAlg | undefined
  if (p.params.alg !== undefined) {
    statedAlg = FROM_HTTP_ALG[p.params.alg]
    if (!statedAlg) reject("alg_rejected", `signature algorithm ${p.params.alg} is not accepted`, S4)
  }

  const jwk = await opts.resolveKey(keyid, statedAlg, signatureAgent)
  const keyAlg = algOfJwk(jwk)
  if (!keyAlg || !isCoreKey(jwk)) return reject("alg_rejected", "resolved key is not an Ed25519 or P-256 key", S4)
  if ((await thumbprint(jwk)) !== keyid) reject("keyid_mismatch", "resolved key's thumbprint does not equal keyid", S41)
  if (statedAlg && statedAlg !== keyAlg) reject("alg_key_mismatch", `alg ${p.params.alg} does not match the key type`, S4)

  if (!(await verifyBytes(keyAlg, jwk, p.signatureBase, p.signature)))
    reject("signature_invalid", `signature ${p.label} does not verify`, S6)

  if (opts.replay) {
    const claimKey = nonce !== undefined ? `httpsig:nonce:${keyid}:${nonce}` : `httpsig:sig:${b64(p.signature)}`
    if (!(await opts.replay.claim(claimKey, created + maxAge + skew)))
      reject("replayed", "this signed request was already accepted", S6)
  }

  const out: VerifiedRequest = {
    label: p.label,
    signatureAgent,
    keyid,
    jwk,
    grants,
    created,
    components: toComponents(p.member[0]),
  }
  if (expires !== undefined) out.expires = expires
  if (nonce !== undefined) out.nonce = nonce
  return out
}

export { AckError }
