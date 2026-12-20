import { beforeEach, describe, expect, it } from "vitest"
import { AckVerifier, GrantRejected, type AckVerifierOptions } from "../src/verify.js"
import { generateKey } from "../src/agent.js"
import { AckError } from "../src/errors.js"
import { StaticResolver } from "../src/resolve.js"
import { AGENT_DID, AGENT_URL, AUD, NOW, enc, makeWorld, type World } from "./fixtures.js"

let w: World
let opts: AckVerifierOptions
let now: number

async function outcome(p: Promise<unknown>): Promise<string> {
  try {
    await p
    return "ok"
  } catch (e) {
    if (e instanceof AckError) return e.code
    throw e
  }
}

beforeEach(async () => {
  w = await makeWorld()
  now = NOW
  opts = { audience: AUD, owners: w.pins, resolver: w.resolver, maxLifetimeSec: 86400, clock: () => now }
})

describe("authorize: the three checks", () => {
  it("authorizes a signed POST carrying a valid grant", async () => {
    const v = new AckVerifier(opts)
    const req = await w.post([await w.grant()])
    const a = await v.authorize(req, { scope: "invoices:pay" })
    expect(a.agent.did).toBe(AGENT_DID)
    expect(a.keyid).toBe(w.agent.jkt)
    expect(a.grant.payload.scope).toContain("invoices:pay")
  })

  it("works with ES256 agents and owners", async () => {
    const w2 = await makeWorld("ES256", "ES256")
    const v = new AckVerifier({ ...opts, owners: w2.pins, resolver: w2.resolver })
    expect(await outcome(v.authorize(await w2.post([await w2.grant()]), { scope: "invoices:pay" }))).toBe("ok")
  })

  it("rejects a request with no grant", async () => {
    const v = new AckVerifier(opts)
    const err = await v.authorize(await w.post([]), { scope: "invoices:pay" }).catch((e) => e)
    expect(err).toBeInstanceOf(GrantRejected)
    expect(err.code).toBe("no_grant_passed")
  })

  it("rejects when the grant's scope does not cover the action", async () => {
    const v = new AckVerifier(opts)
    const req = await w.post([await w.grant({ scope: "invoices:read" })])
    expect(await outcome(v.authorize(req, { scope: "invoices:pay" }))).toBe("scope_insufficient")
  })

  it("supports an audience-owned scope grammar", async () => {
    const v = new AckVerifier({ ...opts, scopeMatcher: (g, r) => g.some((t) => t === r || (t.endsWith(":*") && r.startsWith(t.slice(0, -1)))) })
    const req = await w.post([await w.grant({ scope: "invoices:*" })])
    expect(await outcome(v.authorize(req, { scope: "invoices:pay" }))).toBe("ok")
  })

  it("evaluates presented grants independently and accepts the one that passes", async () => {
    const v = new AckVerifier(opts)
    const bad = await w.grant({ aud: "https://someone-else.com" })
    const good = await w.grant()
    expect(await outcome(v.authorize(await w.post([bad, good]), { scope: "invoices:pay" }))).toBe("ok")
  })

  it("reports each grant's reason when none passes", async () => {
    const v = new AckVerifier(opts)
    const req = await w.post([await w.grant({ aud: "https://x.com" }), await w.grant({ scope: "invoices:read" })])
    const err = (await v.authorize(req, { scope: "invoices:pay" }).catch((e) => e)) as GrantRejected
    expect(err.reasons.map((r) => r.code)).toEqual(["grant_aud_mismatch", "scope_insufficient"])
  })

  it("passes request context to constraint evaluators", async () => {
    const v = new AckVerifier({
      ...opts,
      constraints: { maxAmount: (max, c) => Number((c.request as { amount: string }).amount) <= Number(max) },
    })
    const g = await w.grant({ constraints: { maxAmount: "100" } })
    expect(await outcome(v.authorize(await w.post([g]), { scope: "invoices:pay", context: { amount: "125.00" } }))).toBe(
      "grant_constraint_failed",
    )
  })
})

describe("attacks", () => {
  it("replay: the same signed POST is accepted once", async () => {
    const v = new AckVerifier(opts)
    const req = await w.post([await w.grant()])
    expect(await outcome(v.authorize(req, { scope: "invoices:pay" }))).toBe("ok")
    expect(await outcome(v.authorize(req, { scope: "invoices:pay" }))).toBe("replayed")
  })

  it("swapped body under a valid signature", async () => {
    const v = new AckVerifier(opts)
    const req = await w.post([await w.grant()])
    req.body = enc('{"amount":"125000.00","currency":"USD"}')
    expect(await outcome(v.authorize(req, { scope: "invoices:pay" }))).toBe("content_digest_mismatch")
  })

  it("stolen grant: another agent presents it with its own key", async () => {
    const thief = await generateKey()
    const resolver = new StaticResolver({ [AGENT_URL]: [w.agent.publicJwk], "https://evil.com/bot": [thief.publicJwk] })
    const v = new AckVerifier({ ...opts, resolver })
    const req = await w.post([await w.grant()], { key: thief, url: "https://evil.com/bot" })
    const err = (await v.authorize(req, { scope: "invoices:pay" }).catch((e) => e)) as GrantRejected
    expect(err.code).toBe("grant_sub_mismatch")
  })

  it("impersonation: signing as the victim's identity with a key it does not hold", async () => {
    const thief = await generateKey()
    const v = new AckVerifier(opts)
    const req = await w.post([await w.grant()], { key: thief })
    expect(await outcome(v.authorize(req, { scope: "invoices:pay" }))).toBe("key_not_found")
  })

  it("rotated agent key: the grant pinned to the old key no longer works", async () => {
    const v = new AckVerifier(opts)
    const newKey = await generateKey()
    w.resolver.set(AGENT_URL, [w.agent.publicJwk, newKey.publicJwk])
    const req = await w.post([await w.grant()], { key: newKey })
    expect(await outcome(v.authorize(req, { scope: "invoices:pay" }))).toBe("grant_cnf_mismatch")
  })

  it("removed agent key: everything it signs stops verifying", async () => {
    const v = new AckVerifier(opts)
    w.resolver.set(AGENT_URL, [])
    expect(await outcome(v.authorize(await w.post([await w.grant()]), { scope: "invoices:pay" }))).toBe("key_not_found")
  })

  it("stale signature", async () => {
    const v = new AckVerifier(opts)
    const req = await w.post([await w.grant()], { created: NOW - 301 })
    expect(await outcome(v.authorize(req, { scope: "invoices:pay" }))).toBe("signature_expired")
  })

  it("stripped Grant coverage: a grant added after signing", async () => {
    const v = new AckVerifier(opts)
    const req = await w.post([])
    ;(req.headers as Record<string, string>)["Grant"] = await w.grant()
    expect(await outcome(v.authorize(req, { scope: "invoices:pay" }))).toBe("coverage_missing")
  })

  it("expired grant", async () => {
    const v = new AckVerifier(opts)
    const req = await w.post([await w.grant({ iat: NOW - 7200, exp: NOW - 3600 })])
    expect(await outcome(v.authorize(req, { scope: "invoices:pay" }))).toBe("grant_expired")
  })

  it("unknown critical extension claim", async () => {
    const v = new AckVerifier(opts)
    const req = await w.post([await w.grant({ chain: ["intermediate"], crit: ["chain"] })])
    expect(await outcome(v.authorize(req, { scope: "invoices:pay" }))).toBe("grant_crit_unsupported")
  })
})

describe("single-use grants", () => {
  it("spends the grant on the first successful request", async () => {
    const v = new AckVerifier(opts)
    const g = await w.grant()
    expect(await outcome(v.authorize(await w.post([g]), { scope: "invoices:pay", singleUse: true }))).toBe("ok")
    const again = await w.post([g], { created: NOW + 1 }) // a fresh signature, same grant
    expect(await outcome(v.authorize(again, { scope: "invoices:pay", singleUse: true }))).toBe("grant_spent")
  })

  it("does not spend the grant on a request that fails the scope check", async () => {
    const v = new AckVerifier(opts)
    const g = await w.grant({ scope: "invoices:pay" })
    expect(await outcome(v.authorize(await w.post([g]), { scope: "invoices:refund", singleUse: true }))).toBe("scope_insufficient")
    expect(await outcome(v.authorize(await w.post([g], { created: NOW + 1 }), { scope: "invoices:pay", singleUse: true }))).toBe("ok")
  })

  it("lets exactly one of many concurrent presentations through", async () => {
    const v = new AckVerifier(opts)
    const g = await w.grant()
    const reqs = await Promise.all(Array.from({ length: 10 }, (_, i) => w.post([g], { created: NOW + i, path: `/invoices/inv_${i}/pay` })))
    const results = await Promise.all(reqs.map((r) => outcome(v.authorize(r, { scope: "invoices:pay", singleUse: true }))))
    expect(results.filter((r) => r === "ok")).toHaveLength(1)
    expect(results.filter((r) => r === "grant_spent")).toHaveLength(9)
  })
})

describe("configuration", () => {
  it("refuses to run without a maximum grant lifetime", () => {
    expect(() => new AckVerifier({ ...opts, maxLifetimeSec: 0 })).toThrow(AckError)
  })
})
