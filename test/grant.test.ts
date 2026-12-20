import { beforeAll, describe, expect, it } from "vitest"
import { SignJWT, base64url } from "jose"
import { redeemGrant, verifyGrant, type GrantPolicy } from "../src/grant.js"
import { generateKey, mintGrant } from "../src/agent.js"
import { artifactReference } from "../src/reference.js"
import { MemoryReplayStore } from "../src/types.js"
import { AckError } from "../src/errors.js"
import { AGENT_DID, AUD, NOW, OWNER_DID, makeWorld, type World } from "./fixtures.js"

let w: World
let policy: GrantPolicy
const ctx = () => ({ agentDid: AGENT_DID, possessionJkt: w.agent.jkt })

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p
  } catch (e) {
    if (e instanceof AckError) return e.code
    throw e
  }
  return "ok"
}

beforeAll(async () => {
  w = await makeWorld()
  policy = { audience: AUD, owners: w.pins, maxLifetimeSec: 86400, now: NOW }
})

describe("valid grants", () => {
  it("accepts a well-formed Ed25519 grant and returns its artifact reference", async () => {
    const g = await w.grant()
    const v = await verifyGrant(g, ctx(), policy)
    expect(v.payload.sub).toBe(AGENT_DID)
    expect(v.scopes).toEqual(["invoices:read", "invoices:pay"])
    expect(v.reference).toBe(artifactReference(g))
    expect(v.header.typ).toBe("grant+jwt")
  })

  it("accepts an ES256 owner key", async () => {
    const w2 = await makeWorld("ES256", "ES256")
    const g = await w2.grant()
    const v = await verifyGrant(g, { agentDid: AGENT_DID, possessionJkt: w2.agent.jkt }, { ...policy, owners: w2.pins })
    expect(v.header.alg).toBe("ES256")
  })

  it("accepts the EdDSA spelling for Ed25519 keys", async () => {
    const g = await w.grant({}, { alg: "EdDSA" })
    expect(await code(verifyGrant(g, ctx(), policy))).toBe("ok")
  })

  it("accepts one of several audience identifiers", async () => {
    const g = await w.grant({ aud: "https://pay.examplebank.com" })
    expect(await code(verifyGrant(g, ctx(), { ...policy, audience: [AUD, "https://pay.examplebank.com"] }))).toBe("ok")
  })

  it("ignores unknown claims not named in crit", async () => {
    expect(await code(verifyGrant(await w.grant({ note: "hello" }), ctx(), policy))).toBe("ok")
  })
})

describe("header rules", () => {
  it("rejects the wrong typ", async () => {
    expect(await code(verifyGrant(await w.grant({}, { typ: "JWT" }), ctx(), policy))).toBe("grant_typ_invalid")
  })
  it("rejects a missing typ", async () => {
    const g = await new SignJWT({ ...w.claims(), cnf: { jkt: w.agent.jkt } })
      .setProtectedHeader({ alg: "Ed25519", kid: w.owner.jkt })
      .sign(w.owner.privateKey)
    expect(await code(verifyGrant(g, ctx(), policy))).toBe("grant_typ_invalid")
  })
  it("rejects HS256 and alg none", async () => {
    const hs = await new SignJWT({ ...w.claims() })
      .setProtectedHeader({ alg: "HS256", typ: "grant+jwt", kid: w.owner.jkt })
      .sign(new TextEncoder().encode("x".repeat(32)))
    expect(await code(verifyGrant(hs, ctx(), policy))).toBe("alg_rejected")
    const none = `${base64url.encode(JSON.stringify({ alg: "none", typ: "grant+jwt", kid: w.owner.jkt }))}.${base64url.encode(JSON.stringify(w.claims()))}.`
    expect(await code(verifyGrant(none, ctx(), policy))).toBe("alg_rejected")
  })
  it("rejects embedded key hints (jwk, jku)", async () => {
    expect(await code(verifyGrant(await w.grant({}, { jwk: w.owner.publicJwk }), ctx(), policy))).toBe("grant_header_key_hint")
    expect(await code(verifyGrant(await w.grant({}, { jku: "https://evil.example/jwks" }), ctx(), policy))).toBe("grant_header_key_hint")
  })
  it("rejects a kid that is not the pinned key's thumbprint", async () => {
    expect(await code(verifyGrant(await w.grant({}, { kid: "not-a-thumbprint" }), ctx(), policy))).toBe("key_not_found")
  })
  it("rejects garbage", async () => {
    expect(await code(verifyGrant("not.a.jwt.at.all", ctx(), policy))).toBe("grant_malformed")
    expect(await code(verifyGrant("abc", ctx(), policy))).toBe("grant_malformed")
  })
})

describe("owner pinning", () => {
  it("rejects an issuer that was never onboarded", async () => {
    expect(await code(verifyGrant(await w.grant({ iss: "did:web:stranger.com" }), ctx(), policy))).toBe("grant_owner_unknown")
  })
  it("stops one onboarded owner minting grants attributed to another", async () => {
    const mallory = await generateKey()
    const pins = new Map(w.pins)
    pins.set("did:web:mallory.com", [mallory.publicJwk])
    // Mallory signs with her own pinned key but claims to be acme.
    const forged = await mintGrant(mallory, w.claims({ iss: OWNER_DID }))
    expect(await code(verifyGrant(forged, ctx(), { ...policy, owners: pins }))).toBe("key_not_found")
  })
  it("rejects a tampered payload", async () => {
    const [h, p, s] = (await w.grant()).split(".")
    const claims = JSON.parse(Buffer.from(p!, "base64url").toString())
    claims.scope = "invoices:read invoices:pay admin"
    const forged = `${h}.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.${s}`
    expect(await code(verifyGrant(forged, ctx(), policy))).toBe("grant_signature_invalid")
  })
  it("unpinning the owner key kills every grant it signed", async () => {
    const g = await w.grant()
    const pins = new Map(w.pins)
    pins.set(OWNER_DID, [(await generateKey()).publicJwk])
    expect(await code(verifyGrant(g, ctx(), { ...policy, owners: pins }))).toBe("key_not_found")
  })
  it("rejects a non-canonical issuer spelling", async () => {
    expect(await code(verifyGrant(await w.grant({ iss: "did:web:ACME.com" }), ctx(), policy))).toBe("grant_claim_invalid")
  })
})

describe("claim table", () => {
  it("binds sub to the requesting agent", async () => {
    const g = await w.grant({ sub: "did:web:acme.com:other-bot" })
    expect(await code(verifyGrant(g, ctx(), policy))).toBe("grant_sub_mismatch")
  })
  it("requires aud to be one exact string", async () => {
    expect(await code(verifyGrant(await w.grant({ aud: [AUD] as unknown as string }), ctx(), policy))).toBe("grant_aud_invalid")
    expect(await code(verifyGrant(await w.grant({ aud: `${AUD}/` }), ctx(), policy))).toBe("grant_aud_mismatch")
  })
  it("rejects the reserved scopes control and register", async () => {
    expect(await code(verifyGrant(await w.grant({ scope: "invoices:read control" }), ctx(), policy))).toBe("grant_scope_reserved")
    expect(await code(verifyGrant(await w.grant({ scope: "register" }), ctx(), policy))).toBe("grant_scope_reserved")
  })
  it("rejects malformed scope strings", async () => {
    expect(await code(verifyGrant(await w.grant({ scope: "a  b" }), ctx(), policy))).toBe("grant_claim_invalid")
    expect(await code(verifyGrant(await w.grant({ scope: "" }), ctx(), policy))).toBe("grant_claim_invalid")
  })
  it("rejects a missing jti", async () => {
    expect(await code(verifyGrant(await w.grant({ jti: "" }), ctx(), policy))).toBe("grant_claim_invalid")
  })
  it("rejects a grant without cnf.jkt (no bearer grants)", async () => {
    const { cnfJkt: _c, ...rest } = w.claims()
    const g = await new SignJWT(rest).setProtectedHeader({ alg: "Ed25519", typ: "grant+jwt", kid: w.owner.jkt }).sign(w.owner.privateKey)
    expect(await code(verifyGrant(g, ctx(), policy))).toBe("grant_cnf_missing")
  })
  it("matches cnf.jkt against the possession key exactly", async () => {
    const other = await generateKey()
    expect(await code(verifyGrant(await w.grant({ cnfJkt: other.jkt }), ctx(), policy))).toBe("grant_cnf_mismatch")
  })
})

describe("time rules", () => {
  const t = (over: Record<string, unknown>) => w.grant(over as never)
  it("allows iat up to skew in the future, not beyond", async () => {
    expect(await code(verifyGrant(await t({ iat: NOW + 60, exp: NOW + 600 }), ctx(), policy))).toBe("ok")
    expect(await code(verifyGrant(await t({ iat: NOW + 61, exp: NOW + 600 }), ctx(), policy))).toBe("grant_not_yet_valid")
  })
  it("accepts until exp + skew, then rejects", async () => {
    expect(await code(verifyGrant(await t({ iat: NOW - 600, exp: NOW - 59 }), ctx(), policy))).toBe("ok")
    expect(await code(verifyGrant(await t({ iat: NOW - 600, exp: NOW - 60 }), ctx(), policy))).toBe("grant_expired")
  })
  it("rejects nbf beyond skew", async () => {
    expect(await code(verifyGrant(await t({ nbf: NOW + 61 }), ctx(), policy))).toBe("grant_not_yet_valid")
  })
  it("rejects an empty validity interval with no skew", async () => {
    expect(await code(verifyGrant(await t({ iat: NOW, exp: NOW }), ctx(), policy))).toBe("grant_malformed")
    expect(await code(verifyGrant(await t({ nbf: NOW + 100, exp: NOW + 100 }), ctx(), policy))).toBe("grant_malformed")
  })
  it("rejects non-numeric time claims", async () => {
    expect(await code(verifyGrant(await t({ iat: "1781035200" }), ctx(), policy))).toBe("grant_claim_invalid")
    expect(await code(verifyGrant(await t({ nbf: null }), ctx(), policy))).toBe("grant_claim_invalid")
  })
  it("enforces the RP's maximum lifetime", async () => {
    expect(await code(verifyGrant(await t({ iat: NOW, exp: NOW + 86400 }), ctx(), policy))).toBe("ok")
    expect(await code(verifyGrant(await t({ iat: NOW, exp: NOW + 86401 }), ctx(), policy))).toBe("grant_lifetime_exceeded")
  })
})

describe("crit", () => {
  const p = () => ({ ...policy, crit: { status: (v: unknown) => v === "ok" } })
  it("rejects an empty or non-array crit", async () => {
    expect(await code(verifyGrant(await w.grant({ crit: [] }), ctx(), policy))).toBe("grant_crit_invalid")
    expect(await code(verifyGrant(await w.grant({ crit: "status" }), ctx(), policy))).toBe("grant_crit_invalid")
  })
  it("rejects duplicates, table claims and absent claims", async () => {
    expect(await code(verifyGrant(await w.grant({ status: "ok", crit: ["status", "status"] }), ctx(), p()))).toBe("grant_crit_invalid")
    expect(await code(verifyGrant(await w.grant({ crit: ["scope"] }), ctx(), p()))).toBe("grant_crit_invalid")
    expect(await code(verifyGrant(await w.grant({ crit: ["status"] }), ctx(), p()))).toBe("grant_crit_invalid")
  })
  it("rejects a critical claim the verifier does not implement", async () => {
    expect(await code(verifyGrant(await w.grant({ chain: ["x"], crit: ["chain"] }), ctx(), p()))).toBe("grant_crit_unsupported")
  })
  it("does not mistake Object.prototype members for present or implemented claims", async () => {
    expect(await code(verifyGrant(await w.grant({ crit: ["toString"] }), ctx(), p()))).toBe("grant_crit_invalid")
    expect(await code(verifyGrant(await w.grant({ toString: "x", crit: ["toString"] }), ctx(), p()))).toBe("grant_crit_unsupported")
  })
  it("rejects a crit handler that returns anything but true", async () => {
    const lax = { ...policy, crit: { status: () => undefined as unknown as boolean } }
    expect(await code(verifyGrant(await w.grant({ status: "ok", crit: ["status"] }), ctx(), lax))).toBe("grant_crit_failed")
  })
  it("evaluates an implemented critical claim", async () => {
    expect(await code(verifyGrant(await w.grant({ status: "ok", crit: ["status"] }), ctx(), p()))).toBe("ok")
    expect(await code(verifyGrant(await w.grant({ status: "revoked", crit: ["status"] }), ctx(), p()))).toBe("grant_crit_failed")
  })
})

describe("constraints", () => {
  const p = () => ({
    ...policy,
    constraints: { maxAmount: (v: unknown, c: { request?: unknown }) => Number((c.request as { amount: string }).amount) <= Number(v) },
  })
  it("rejects a member the RP does not understand (skipping it would widen the grant)", async () => {
    expect(await code(verifyGrant(await w.grant({ constraints: { region: "us" } }), ctx(), p()))).toBe("grant_constraint_unknown")
  })
  it("does not treat Object.prototype members as understood constraints", async () => {
    expect(await code(verifyGrant(await w.grant({ constraints: { toString: "x" } }), ctx(), p()))).toBe("grant_constraint_unknown")
    expect(await code(verifyGrant(await w.grant({ constraints: { constructor: 1 } }), ctx(), p()))).toBe("grant_constraint_unknown")
  })
  it("evaluates understood members against the request", async () => {
    const g = await w.grant({ constraints: { maxAmount: "200" } })
    expect(await code(verifyGrant(g, { ...ctx(), request: { amount: "125.00" } }, p()))).toBe("ok")
    expect(await code(verifyGrant(g, { ...ctx(), request: { amount: "250.00" } }, p()))).toBe("grant_constraint_failed")
  })
  it("treats an evaluator that throws as a denial", async () => {
    const g = await w.grant({ constraints: { maxAmount: "200" } })
    expect(await code(verifyGrant(g, ctx(), p()))).toBe("grant_constraint_failed")
  })
  it("rejects constraints that are not an object", async () => {
    expect(await code(verifyGrant(await w.grant({ constraints: ["us"] as never }), ctx(), p()))).toBe("grant_claim_invalid")
  })
})

describe("revocation and single use", () => {
  it("honors the RP's revocation hook", async () => {
    const g = await w.grant({ jti: "grn_revoked" })
    const isRevoked = (v: { payload: { jti: string } }) => v.payload.jti === "grn_revoked"
    expect(await code(verifyGrant(g, ctx(), { ...policy, isRevoked }))).toBe("grant_revoked")
  })
  it("redeems a grant once, keyed by (iss, jti), and holds the record until exp + skew", async () => {
    let now = NOW
    const store = new MemoryReplayStore(() => now)
    const v = await verifyGrant(await w.grant({ exp: NOW + 600 }), ctx(), policy)
    await redeemGrant(v, store)
    expect(await code(redeemGrant(v, store))).toBe("grant_spent")
    now = NOW + 600 + 59 // past exp, inside skew: still spent
    expect(await code(redeemGrant(v, store))).toBe("grant_spent")
  })
  it("redemption is atomic under concurrency", async () => {
    const store = new MemoryReplayStore(() => NOW)
    const v = await verifyGrant(await w.grant(), ctx(), policy)
    const results = await Promise.all(Array.from({ length: 20 }, () => code(redeemGrant(v, store))))
    expect(results.filter((r) => r === "ok")).toHaveLength(1)
  })
})
