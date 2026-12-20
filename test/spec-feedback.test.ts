/** Each test pins the interpretation SPEC_FEEDBACK.md proposes, so a spec change shows up as a failing test. */
import { KeyObject, sign } from "node:crypto"
import { beforeAll, describe, expect, it } from "vitest"
import { isBlockedAddress } from "../src/resolve.js"
import { verifyGrant, type GrantPolicy } from "../src/grant.js"
import { AckError } from "../src/errors.js"
import { AGENT_DID, AUD, NOW, makeWorld, type World } from "./fixtures.js"

let w: World
let policy: GrantPolicy
beforeAll(async () => {
  w = await makeWorld()
  policy = { audience: AUD, owners: w.pins, maxLifetimeSec: 86400, now: NOW }
})
const code = (p: Promise<unknown>) => p.then(() => "ok", (e) => (e instanceof AckError ? e.code : Promise.reject(e)))

describe("SPEC_FEEDBACK interpretations", () => {
  it("F1: blocks addresses outside RFC 1918/link-local/ULA that still reach internal services", () => {
    expect(isBlockedAddress("100.100.100.200")).toBe(true) // CGNAT range; a cloud metadata address
    expect(isBlockedAddress("0.0.0.0")).toBe(true)
    expect(isBlockedAddress("::ffff:169.254.169.254")).toBe(true) // IPv4-mapped IPv6
    expect(isBlockedAddress("64:ff9b::a9fe:a9fe")).toBe(true) // NAT64 of 169.254.169.254
    expect(isBlockedAddress("93.184.215.14")).toBe(false)
  })

  it("F2: typ is compared exactly; RFC 7515 case and prefix variants are rejected", async () => {
    const ctx = { agentDid: AGENT_DID, possessionJkt: w.agent.jkt }
    expect(await code(verifyGrant(await w.grant({}, { typ: "GRANT+JWT" }), ctx, policy))).toBe("grant_typ_invalid")
    expect(await code(verifyGrant(await w.grant({}, { typ: "application/grant+jwt" }), ctx, policy))).toBe("grant_typ_invalid")
  })

  it("F3: a JWS-header crit on a grant is rejected (core defines no header extensions)", async () => {
    const ctx = { agentDid: AGENT_DID, possessionJkt: w.agent.jkt }
    // jose refuses to sign an unknown header crit, so sign the bytes directly.
    const h = Buffer.from(JSON.stringify({ alg: "Ed25519", typ: "grant+jwt", kid: w.owner.jkt, crit: ["b64x"], b64x: true })).toString("base64url")
    const p = Buffer.from(JSON.stringify({ ...w.claims(), cnf: { jkt: w.agent.jkt } })).toString("base64url")
    const sig = sign(null, Buffer.from(`${h}.${p}`), KeyObject.from(w.owner.privateKey)).toString("base64url")
    expect(await code(verifyGrant(`${h}.${p}.${sig}`, ctx, policy))).toBe("grant_header_crit")
  })
})
