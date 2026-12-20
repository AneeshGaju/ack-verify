/**
 * ACK-ID core Section 7: the three checks that authorize a request.
 *
 *   1. Possession: the RFC 9421 signature verifies against the agent's keys, resolved
 *      fresh from the Signature-Agent identity URL, selected by thumbprint == keyid.
 *   2. Grant: some presented grant passes every Section 5/7 rule for this agent and key.
 *   3. Scope: that grant's scope covers the requested action.
 *
 * Then, and only then, a single-use grant is redeemed.
 */
import type { JWK } from "jose"
import { AckError, reject } from "./errors.js"
import { fromUrl, type Identity } from "./identity.js"
import { isCoreKey, selectKey, thumbprint } from "./keys.js"
import { verifyRequestSignature, type HttpRequestLike, type VerifiedRequest } from "./httpsig.js"
import { redeemGrant, verifyGrant, type GrantPolicy, type VerifiedGrant } from "./grant.js"
import { MemoryReplayStore, type KeyResolver, type ReplayStore } from "./types.js"

const S7 = "ACK-ID core 7"
const IDEMPOTENT = new Set(["GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"])

/** Audience-owned scope semantics. Default: exact token match. */
export type ScopeMatcher = (granted: readonly string[], required: string) => boolean
export const exactScope: ScopeMatcher = (granted, required) => granted.includes(required)

export interface AckVerifierOptions extends Omit<GrantPolicy, "now"> {
  resolver: KeyResolver
  /** Request-signature replay cache. Default: an in-process store on the verifier's clock. */
  replay?: ReplayStore
  /** Single-use grant records. Default: an in-process store on the verifier's clock. */
  grantStore?: ReplayStore
  /** Maximum `created` age for request signatures, seconds. Default 300. */
  maxSignatureAgeSec?: number
  scopeMatcher?: ScopeMatcher
  /** Seconds. Injected for tests and demos. */
  clock?: () => number
}

export interface AuthorizeOptions {
  /** The action this request performs, in the audience's scope vocabulary. */
  scope: string
  /** Spend the grant on success (payments, one-shot registrations). */
  singleUse?: boolean
  /** Passed to constraint evaluators as `ctx.request`. */
  context?: unknown
}

export interface Authorization {
  agent: Identity
  keyid: string
  signature: VerifiedRequest
  grant: VerifiedGrant
}

/** Thrown when every presented grant failed; `reasons` holds each grant's own rejection. */
export class GrantRejected extends AckError {
  constructor(public readonly reasons: AckError[]) {
    super(reasons.length === 1 ? reasons[0]!.code : "no_grant_passed", summarize(reasons), reasons[0]?.section ?? S7)
  }
}
function summarize(r: AckError[]): string {
  if (r.length === 0) return "request presents no grant"
  if (r.length === 1) return r[0]!.message
  return `no presented grant passed: ${r.map((e, i) => `[${i}] ${e.code}`).join(", ")}`
}

export class AckVerifier {
  private readonly clock: () => number
  private readonly replay: ReplayStore
  private readonly grantStore: ReplayStore

  constructor(private readonly opts: AckVerifierOptions) {
    this.clock = opts.clock ?? (() => Math.floor(Date.now() / 1000))
    this.replay = opts.replay ?? new MemoryReplayStore(this.clock)
    this.grantStore = opts.grantStore ?? new MemoryReplayStore(this.clock)
    if (!(opts.maxLifetimeSec > 0)) throw new AckError("policy_invalid", "maxLifetimeSec must be set", "ACK-ID core 8")
  }

  /** Resolve the agent key named by keyid from the Signature-Agent identity (3.2 + 4.1). */
  private async resolveAgentKey(keyid: string, alg: string | undefined, signatureAgent?: string): Promise<JWK> {
    if (!signatureAgent) return reject("signature_agent_missing", "request has no Signature-Agent", "ACK-ID core 6")
    const agent = fromUrl(signatureAgent)
    const keys = await this.opts.resolver.resolve(agent.url)
    if (alg !== undefined) return selectKey(keys, keyid, alg, "request signature")
    // No `alg` parameter: the key type decides, still selected only by thumbprint.
    const matches: JWK[] = []
    for (const k of keys) if (isCoreKey(k) && (await thumbprint(k)) === keyid) matches.push(k)
    if (matches.length !== 1)
      return reject(matches.length ? "key_ambiguous" : "key_not_found", `request signature: ${matches.length} keys match ${keyid}`, "ACK-ID core 4.1")
    return matches[0]!
  }

  async authorize(req: HttpRequestLike, auth: AuthorizeOptions): Promise<Authorization> {
    const now = this.clock()
    const skew = this.opts.skewSec ?? 60

    // 1. Possession.
    const sig = await verifyRequestSignature(req, {
      resolveKey: (keyid, alg, agent) => this.resolveAgentKey(keyid, alg, agent),
      now,
      maxAgeSec: this.opts.maxSignatureAgeSec ?? 300,
      skewSec: skew,
      replay: this.replay,
      requireReplayProtection: !IDEMPOTENT.has(req.method.toUpperCase()),
    })
    const agent = fromUrl(sig.signatureAgent)
    const possessionJkt = await thumbprint(sig.jwk)

    // 2 + 3. Each grant is evaluated on its own; the first that passes and covers the scope wins.
    const match = this.opts.scopeMatcher ?? exactScope
    const reasons: AckError[] = []
    for (const compact of sig.grants) {
      try {
        const grant = await verifyGrant(
          compact,
          { agentDid: agent.did, possessionJkt, request: auth.context },
          { ...this.opts, now },
        )
        if (!match(grant.scopes, auth.scope))
          reject("scope_insufficient", `grant scope "${grant.payload.scope}" does not cover "${auth.scope}"`, S7)
        if (auth.singleUse) await redeemGrant(grant, this.grantStore, skew)
        return { agent, keyid: sig.keyid, signature: sig, grant }
      } catch (e) {
        if (!(e instanceof AckError)) throw e
        reasons.push(e)
      }
    }
    throw new GrantRejected(reasons)
  }
}
