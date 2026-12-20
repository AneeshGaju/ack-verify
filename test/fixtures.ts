import type { JWK } from "jose"
import { generateKey, mintGrant, signAgentRequest, type GrantClaims, type KeyMaterial } from "../src/agent.js"
import { StaticResolver } from "../src/resolve.js"
import type { HttpRequestLike } from "../src/httpsig.js"

export const NOW = 1781035200
export const OWNER_DID = "did:web:acme.com"
export const AGENT_URL = "https://acme.com/invoice-bot"
export const AGENT_DID = "did:web:acme.com:invoice-bot"
export const AUD = "https://api.examplebank.com"
export const enc = (s: string) => new TextEncoder().encode(s)

export interface World {
  owner: KeyMaterial
  agent: KeyMaterial
  pins: Map<string, JWK[]>
  resolver: StaticResolver
  claims: (over?: Partial<GrantClaims>) => GrantClaims
  grant: (over?: Partial<GrantClaims>, header?: Record<string, unknown>) => Promise<string>
  post: (grants: string[], opts?: { body?: string; path?: string; created?: number; key?: KeyMaterial; url?: string }) => Promise<HttpRequestLike>
}

let jtiCounter = 0
export async function makeWorld(ownerAlg: "Ed25519" | "ES256" = "Ed25519", agentAlg: "Ed25519" | "ES256" = "Ed25519"): Promise<World> {
  const owner = await generateKey(ownerAlg)
  const agent = await generateKey(agentAlg)
  const pins = new Map<string, JWK[]>([[OWNER_DID, [owner.publicJwk]]])
  const resolver = new StaticResolver({ [AGENT_URL]: [agent.publicJwk] })
  const claims = (over: Partial<GrantClaims> = {}): GrantClaims => ({
    iss: OWNER_DID,
    sub: AGENT_DID,
    aud: AUD,
    scope: "invoices:read invoices:pay",
    cnfJkt: agent.jkt,
    jti: `grn_${++jtiCounter}_${Math.random().toString(36).slice(2)}`,
    iat: NOW - 10,
    exp: NOW + 3600,
    ...over,
  })
  const grant = (over: Partial<GrantClaims> = {}, header: Record<string, unknown> = {}) => mintGrant(owner, claims(over), header)
  const post: World["post"] = (grants, o = {}) =>
    signAgentRequest(
      {
        method: "POST",
        url: `${AUD}${o.path ?? "/invoices/inv_42/pay"}`,
        headers: { "content-type": "application/json" },
        body: enc(o.body ?? '{"amount":"125.00","currency":"USD"}'),
      },
      o.key ?? agent,
      o.url ?? AGENT_URL,
      grants,
      { created: o.created ?? NOW },
    )
  return { owner, agent, pins, resolver, claims, grant, post }
}
