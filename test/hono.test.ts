import { beforeEach, describe, expect, it } from "vitest"
import { Hono } from "hono"
import { ackAuth, type AckVariables } from "../src/hono.js"
import { AckVerifier } from "../src/verify.js"
import { AUD, NOW, makeWorld, type World } from "./fixtures.js"
import type { HttpRequestLike } from "../src/httpsig.js"

let w: World
let app: Hono<{ Variables: AckVariables }>

const toRequest = (r: HttpRequestLike) =>
  new Request(r.url, { method: r.method, headers: r.headers as Record<string, string>, body: r.body as BodyInit | undefined })

beforeEach(async () => {
  w = await makeWorld()
  const verifier = new AckVerifier({ audience: AUD, owners: w.pins, resolver: w.resolver, maxLifetimeSec: 86400, clock: () => NOW })
  app = new Hono<{ Variables: AckVariables }>()
  app.post(
    "/invoices/:id/pay",
    ackAuth(verifier, {
      scope: "invoices:pay",
      singleUse: true,
      context: (body) => JSON.parse(new TextDecoder().decode(body)),
    }),
    (c) => c.json({ paid: c.req.param("id"), by: c.get("ack").agent.did, grant: c.get("ack").grant.reference }),
  )
})

describe("ackAuth middleware", () => {
  it("lets a verified agent through and exposes who it is", async () => {
    const res = await app.request(toRequest(await w.post([await w.grant()])))
    expect(res.status).toBe(200)
    expect(await res.json()).toMatchObject({ paid: "inv_42", by: "did:web:acme.com:invoice-bot" })
  })
  it("answers 401 for an unsigned request", async () => {
    const res = await app.request(new Request(`${AUD}/invoices/inv_42/pay`, { method: "POST", body: "{}" }))
    expect(res.status).toBe(401)
    expect((await res.json()).section).toMatch(/ACK-ID core|RFC 9421/)
  })
  it("answers 403 with each grant's reason when no grant passes", async () => {
    const res = await app.request(toRequest(await w.post([await w.grant({ scope: "invoices:read" })])))
    expect(res.status).toBe(403)
    expect((await res.json()).reasons[0].code).toBe("scope_insufficient")
  })
  it("feeds the parsed body to constraint evaluators", async () => {
    // No evaluator for maxAmount is configured here, so the RP must refuse the grant.
    const res = await app.request(toRequest(await w.post([await w.grant({ constraints: { maxAmount: "100" } })])))
    expect(res.status).toBe(403)
    expect((await res.json()).reasons[0].code).toBe("grant_constraint_unknown")
  })
  it("spends a single-use grant once", async () => {
    const g = await w.grant()
    expect((await app.request(toRequest(await w.post([g])))).status).toBe(200)
    const res = await app.request(toRequest(await w.post([g], { created: NOW + 2 })))
    expect(res.status).toBe(403)
    expect((await res.json()).error).toBe("grant_spent")
  })
})
