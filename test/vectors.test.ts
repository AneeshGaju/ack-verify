/** Replays the published vectors using only public data from the file, as an outside implementer would. */
import { describe, expect, it } from "vitest"
import { readFileSync } from "node:fs"
import type { JWK } from "jose"
import { AckVerifier } from "../src/verify.js"
import { StaticResolver } from "../src/resolve.js"
import { fromDid, fromUrl } from "../src/identity.js"
import { artifactReference } from "../src/reference.js"
import { parseDidDocument } from "../src/resolve.js"
import { verifyReceipt } from "../src/pay.js"
import { AckError } from "../src/errors.js"

const V = JSON.parse(readFileSync(new URL("../vectors/ack-v2-core-vectors.json", import.meta.url), "utf8"))
const NOW: number = V.conventions.now
const pins = new Map<string, JWK[]>(Object.entries(V.pins) as [string, JWK[]][])
const resolver = new StaticResolver(
  Object.fromEntries(Object.entries(V.didDocuments).map(([url, doc]) => [url, parseDidDocument(JSON.stringify(doc))])),
)
const verifier = () => new AckVerifier({ ...V.conventions.policy, owners: pins, resolver, clock: () => NOW })

async function outcome(p: Promise<unknown>) {
  try {
    await p
    return { result: "accept" }
  } catch (e) {
    if (e instanceof AckError) return { result: "reject", code: e.code, section: e.section }
    throw e
  }
}

describe("published vectors", () => {
  it("identities map both ways", () => {
    for (const v of V.identities.valid) {
      expect(fromUrl(v.input).did).toBe(v.did)
      expect(fromDid(v.did).url).toBe(v.url)
    }
    for (const v of V.identities.invalid) expect(() => (v.input.startsWith("did:") ? fromDid(v.input) : fromUrl(v.input))).toThrow(AckError)
  })

  for (const g of V.grants) {
    it(`grant: ${g.name}`, async () => {
      expect(artifactReference(g.compact)).toBe(g.artifactReference)
      expect(await outcome(verifier().authorize(g.request, { scope: g.requiredScope }))).toEqual(g.expected)
    })
  }

  for (const r of V.requests.filter((r: { request?: unknown }) => r.request)) {
    it(`request: ${r.name}`, async () => {
      const req = { ...r.request, body: r.request.body === undefined ? undefined : new TextEncoder().encode(r.request.body) }
      expect(await outcome(verifier().authorize(req, { scope: r.requiredScope }))).toEqual(r.expected)
    })
  }

  it("bound receipt walks to the owner", async () => {
    const p = V.payment
    const res = await verifyReceipt({ receipt: p.receipt, offer: p.offer, grant: p.grant }, { resolver, owners: pins, now: NOW + 60, requireTrail: true })
    expect(res.trail).toBe(p.expected.trail)
    expect(res.grant?.iss).toBe(p.expected.grantIssuer)
  })
})
