import { beforeAll, describe, expect, it } from "vitest"
import { exportJWK, generateKeyPair, type JWK } from "jose"
import {
  buildSignatureBase,
  parseSignature,
  signRequest,
  verifyRequestSignature,
  verifySignatureBase,
  type HttpRequestLike,
  type SigAlg,
  type SignOptions,
  type VerifyOptions,
} from "../src/httpsig.js"
import { thumbprint } from "../src/keys.js"
import { MemoryReplayStore } from "../src/types.js"

const NOW = 1781035200
const AGENT = "https://acme.com/invoice-bot"
const URL1 = "https://api.examplebank.com/invoices?limit=10"
const enc = (s: string) => new TextEncoder().encode(s)
// Shape-only compact JWTs: the grant's own verification is out of this module's scope.
const GRANT_A = "eyJhbGciOiJFZDI1NTE5IiwidHlwIjoiZ3JhbnQrand0In0.eyJzY29wZSI6Imludm9pY2VzOnJlYWQifQ.c2lnLWE"
const GRANT_B = "eyJhbGciOiJFUzI1NiIsInR5cCI6ImdyYW50K2p3dCJ9.eyJzY29wZSI6Imludm9pY2VzOndyaXRlIn0.c2lnLWI"

interface KeyMaterial {
  alg: SigAlg
  priv: JWK
  privKey: CryptoKey
  pub: JWK
  kid: string
}

async function makeKey(alg: SigAlg): Promise<KeyMaterial> {
  const { privateKey, publicKey } = await generateKeyPair(alg === "ES256" ? "ES256" : "Ed25519", { extractable: true })
  const priv = await exportJWK(privateKey)
  const pub = await exportJWK(publicKey)
  return { alg, priv, privKey: privateKey as CryptoKey, pub, kid: await thumbprint(pub) }
}

let ed: KeyMaterial
let ec: KeyMaterial
let other: KeyMaterial
const registry = new Map<string, JWK>()

beforeAll(async () => {
  ed = await makeKey("Ed25519")
  ec = await makeKey("ES256")
  other = await makeKey("Ed25519")
  for (const k of [ed, ec, other]) registry.set(k.kid, k.pub)
})

const resolveKey: VerifyOptions["resolveKey"] = async (keyid) => {
  const k = registry.get(keyid)
  if (!k) throw new Error(`unknown key ${keyid}`)
  return k
}

function baseReq(withBody: boolean): HttpRequestLike {
  return withBody
    ? { method: "POST", url: URL1, headers: { "content-type": "application/json" }, body: enc('{"amount":100}') }
    : { method: "GET", url: URL1, headers: { accept: "application/json" } }
}

function apply(req: HttpRequestLike, added: Record<string, string>): HttpRequestLike & { headers: Headers } {
  const h = new Headers(req.headers)
  for (const [k, v] of Object.entries(added)) h.set(k, v)
  return { ...req, headers: h }
}

async function signed(req: HttpRequestLike, k: KeyMaterial, extra: Partial<SignOptions> = {}) {
  const added = await signRequest(req, {
    key: k.priv,
    alg: k.alg,
    keyid: k.kid,
    signatureAgent: AGENT,
    created: NOW,
    ...extra,
  })
  return apply(req, added)
}

const verify = (req: HttpRequestLike, extra: Partial<VerifyOptions> = {}) =>
  verifyRequestSignature(req, { resolveKey, now: NOW + 5, ...extra })

const rejectsWith = async (p: Promise<unknown>, code: string) => {
  await expect(p).rejects.toMatchObject({ name: "AckError", code })
}

describe("sign + verify round trip", () => {
  for (const alg of ["Ed25519", "ES256"] as const) {
    for (const withBody of [false, true]) {
      for (const withGrants of [false, true]) {
        it(`${alg}, body=${withBody}, grants=${withGrants}`, async () => {
          const k = alg === "ES256" ? ec : ed
          const req = await signed(baseReq(withBody), k, withGrants ? { grants: [GRANT_A, GRANT_B] } : {})
          const out = await verify(req)
          expect(out.signatureAgent).toBe(AGENT)
          expect(out.keyid).toBe(k.kid)
          expect(out.jwk).toEqual(k.pub)
          expect(out.created).toBe(NOW)
          expect(out.label).toBe("sig1")
          expect(out.grants).toEqual(withGrants ? [GRANT_A, GRANT_B] : [])
          const names = out.components.map((c) => c.name)
          expect(names).toEqual([
            "@method",
            "@target-uri",
            ...(withBody ? ["content-digest"] : []),
            "signature-agent",
            ...(withGrants ? ["grant"] : []),
          ])
          if (withGrants) expect(out.components.at(-1)!.params).toEqual({ sf: true })
          expect(req.headers.has("content-digest")).toBe(withBody)
        })
      }
    }
  }

  it("emits WBA-style fields and RFC 9421 parameters", async () => {
    const req = await signed(baseReq(true), ec, {
      grants: [GRANT_A],
      expires: NOW + 60,
      nonce: "n-123",
      tag: "web-bot-auth",
    })
    expect(req.headers.get("signature-agent")).toBe(`"${AGENT}"`)
    expect(req.headers.get("grant")).toBe(GRANT_A)
    const input = req.headers.get("signature-input")!
    expect(input).toBe(
      `sig1=("@method" "@target-uri" "content-digest" "signature-agent" "grant";sf);created=${NOW};expires=${NOW + 60}` +
        `;keyid="${ec.kid}";alg="ecdsa-p256-sha256";nonce="n-123";tag="web-bot-auth"`,
    )
    const parsed = parseSignature(req)
    expect(parsed.signature.length).toBe(64) // raw r||s, not DER
    expect(parsed.params).toEqual({ created: NOW, expires: NOW + 60, keyid: ec.kid, alg: "ecdsa-p256-sha256", nonce: "n-123", tag: "web-bot-auth" })
    expect(parsed.signatureAgent).toBe(AGENT)
    expect(parsed.grants).toEqual([GRANT_A])
    const out = await verify(req)
    expect(out.expires).toBe(NOW + 60)
    expect(out.nonce).toBe("n-123")
  })

  it("Ed25519 alg parameter is ed25519; plain-object headers work", async () => {
    const req = baseReq(false)
    const added = await signRequest(req, { key: ed.privKey, alg: "Ed25519", keyid: ed.kid, signatureAgent: AGENT, created: NOW })
    expect(added["Signature-Input"]).toContain(`alg="ed25519"`)
    const headers: Record<string, string> = { ...(req.headers as Record<string, string>), ...added }
    await expect(verify({ ...req, headers })).resolves.toMatchObject({ keyid: ed.kid })
  })
})

describe("tampering is rejected", () => {
  it("changed method", async () => {
    const req = await signed(baseReq(false), ed)
    await rejectsWith(verify({ ...req, method: "DELETE" }), "signature_invalid")
  })

  it("changed URL", async () => {
    const req = await signed(baseReq(false), ec)
    await rejectsWith(verify({ ...req, url: "https://api.examplebank.com/invoices?limit=1000" }), "signature_invalid")
  })

  it("changed body (digest mismatch)", async () => {
    const req = await signed(baseReq(true), ed)
    await rejectsWith(verify({ ...req, body: enc('{"amount":999}') }), "content_digest_mismatch")
  })

  it("stripped body under a covered digest", async () => {
    const req = await signed(baseReq(true), ed)
    const { body: _b, ...rest } = req
    await rejectsWith(verify(rest), "content_digest_mismatch")
  })

  it("stripped Content-Digest field", async () => {
    const req = await signed(baseReq(true), ed)
    req.headers.delete("content-digest")
    await rejectsWith(verify(req), "component_missing")
  })

  it("swapped Signature-Agent", async () => {
    const req = await signed(baseReq(false), ed)
    req.headers.set("signature-agent", `"https://evil.example/bot"`)
    await rejectsWith(verify(req), "signature_invalid")
  })

  it("removed Signature-Agent", async () => {
    const req = await signed(baseReq(false), ed)
    req.headers.delete("signature-agent")
    await rejectsWith(verify(req), "component_missing")
  })

  it("swapped Grant", async () => {
    const req = await signed(baseReq(true), ed, { grants: [GRANT_A] })
    req.headers.set("grant", GRANT_B)
    await rejectsWith(verify(req), "signature_invalid")
  })

  it("Grant added to a request signed without grant coverage", async () => {
    const req = await signed(baseReq(true), ed)
    req.headers.set("grant", GRANT_A)
    await rejectsWith(verify(req), "coverage_missing")
  })

  it("malformed Grant field (sf parse failure)", async () => {
    const req = await signed(baseReq(false), ed, { grants: [GRANT_A] })
    req.headers.set("grant", `${GRANT_A},,`)
    await rejectsWith(verify(req), "grant_field_invalid")
  })

  it("Grant field that parses but is not a List of Tokens", async () => {
    const req = await signed(baseReq(false), ed, { grants: [GRANT_A] })
    req.headers.set("grant", `${GRANT_A}, "not-a-token"`)
    await rejectsWith(verify(req), "grant_field_invalid")
    req.headers.set("grant", `${GRANT_A};x=1`)
    await rejectsWith(verify(req), "grant_field_invalid")
  })

  it("old created", async () => {
    const req = await signed(baseReq(false), ed, { created: NOW - 301 })
    await rejectsWith(verify(req, { now: NOW }), "signature_expired")
    await expect(verify(req, { now: NOW, maxAgeSec: 600 })).resolves.toBeTruthy()
  })

  it("future created", async () => {
    const req = await signed(baseReq(false), ed, { created: NOW + 61 })
    await rejectsWith(verify(req, { now: NOW }), "signature_from_future")
    const ok = await signed(baseReq(false), ed, { created: NOW + 59 })
    await expect(verify(ok, { now: NOW })).resolves.toBeTruthy()
  })

  it("past expires (beyond skew)", async () => {
    const req = await signed(baseReq(false), ed, { created: NOW - 100, expires: NOW - 61 })
    await rejectsWith(verify(req, { now: NOW }), "signature_expired")
    const ok = await signed(baseReq(false), ed, { created: NOW - 100, expires: NOW - 30 })
    await expect(verify(ok, { now: NOW })).resolves.toBeTruthy()
  })

  it("expires does not extend the maximum created age", async () => {
    const req = await signed(baseReq(false), ed, { created: NOW - 400, expires: NOW + 3600 })
    await rejectsWith(verify(req, { now: NOW }), "signature_expired")
  })

  it("wrong key: resolver returns a key whose thumbprint is not keyid", async () => {
    const req = await signed(baseReq(false), ed)
    await rejectsWith(verify(req, { resolveKey: async () => other.pub }), "keyid_mismatch")
  })

  it("wrong key: signed by one key under another key's keyid", async () => {
    const added = await signRequest(baseReq(false), {
      key: other.privKey,
      alg: "Ed25519",
      keyid: ed.kid,
      signatureAgent: AGENT,
      created: NOW,
    })
    await rejectsWith(verify(apply(baseReq(false), added)), "signature_invalid")
  })

  it("alg confusion: stated alg does not match the key", async () => {
    const req = await signed(baseReq(false), ed)
    req.headers.set("signature-input", req.headers.get("signature-input")!.replace(`alg="ed25519"`, `alg="ecdsa-p256-sha256"`))
    await rejectsWith(verify(req), "alg_key_mismatch")
  })

  it("alg confusion: unknown alg rejected", async () => {
    const req = await signed(baseReq(false), ec)
    req.headers.set("signature-input", req.headers.get("signature-input")!.replace(`alg="ecdsa-p256-sha256"`, `alg="hmac-sha256"`))
    await rejectsWith(verify(req), "alg_rejected")
  })

  it("alg confusion at signing: key type must match alg, keyid must be the thumbprint", async () => {
    await rejectsWith(
      signRequest(baseReq(false), { key: ed.priv, alg: "ES256", keyid: ed.kid, signatureAgent: AGENT }),
      "alg_key_mismatch",
    )
    await rejectsWith(
      signRequest(baseReq(false), { key: ed.priv, alg: "Ed25519", keyid: other.kid, signatureAgent: AGENT }),
      "keyid_mismatch",
    )
  })

  it("missing signature fields", async () => {
    await rejectsWith(verify(baseReq(false)), "signature_missing")
  })

  it("missing required coverage is rejected", async () => {
    // Hand-built signature over @method only.
    const req = apply(baseReq(false), { "signature-agent": `"${AGENT}"` })
    const params = `("@method");created=${NOW};keyid="${ed.kid}";alg="ed25519"`
    const base = buildSignatureBase(req, params)
    const k = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: ed.priv.x, d: ed.priv.d }, { name: "Ed25519" }, false, ["sign"])
    const sig = Buffer.from(await crypto.subtle.sign({ name: "Ed25519" }, k, enc(base))).toString("base64")
    req.headers.set("signature-input", `sig1=${params}`)
    req.headers.set("signature", `sig1=:${sig}:`)
    await rejectsWith(verify(req), "coverage_missing")
  })
})

describe("replay protection", () => {
  it("rejects the second use of the same signature", async () => {
    const replay = new MemoryReplayStore()
    const req = await signed(baseReq(true), ed, { created: Math.floor(Date.now() / 1000) })
    const now = Math.floor(Date.now() / 1000)
    await expect(verify(req, { replay, now })).resolves.toBeTruthy()
    await rejectsWith(verify(req, { replay, now }), "replayed")
  })

  it("keys on the nonce when present", async () => {
    const replay = new MemoryReplayStore()
    const now = Math.floor(Date.now() / 1000)
    const a = await signed(baseReq(false), ec, { created: now, nonce: "same" })
    const b = await signed(baseReq(false), ec, { created: now, nonce: "same" }) // ES256 is randomized: different bytes
    expect(a.headers.get("signature")).not.toBe(b.headers.get("signature"))
    await expect(verify(a, { replay, now })).resolves.toBeTruthy()
    await rejectsWith(verify(b, { replay, now }), "replayed")
  })

  it("a forged request does not consume the replay slot", async () => {
    const replay = new MemoryReplayStore()
    const now = Math.floor(Date.now() / 1000)
    const req = await signed(baseReq(false), ed, { created: now })
    await rejectsWith(verify({ ...req, method: "PUT" }, { replay, now }), "signature_invalid")
    await expect(verify(req, { replay, now })).resolves.toBeTruthy()
  })

  it("requireReplayProtection without a store fails closed", async () => {
    const req = await signed(baseReq(false), ed)
    await rejectsWith(verify(req, { requireReplayProtection: true }), "replay_protection_unavailable")
  })
})

describe("label selection", () => {
  it("chooses the label that satisfies coverage when another does not", async () => {
    const req0 = baseReq(true)
    // "legacy" covers no Grant; "sig1" adds the Grant and covers it.
    const legacy = await signed(req0, ed, { label: "legacy" })
    const both = await signed(legacy, ec, { label: "sig1", grants: [GRANT_A] })
    expect(both.headers.get("signature-input")!.startsWith("legacy=")).toBe(true)
    expect(parseSignature(both).label).toBe("sig1")
    const out = await verify(both)
    expect(out.label).toBe("sig1")
    expect(out.keyid).toBe(ec.kid)
    expect(out.grants).toEqual([GRANT_A])
    await rejectsWith(verify(both, { label: "legacy" }), "coverage_missing")
  })

  it("an explicitly requested label that does not exist is rejected", async () => {
    const req = await signed(baseReq(false), ed)
    await rejectsWith(verify(req, { label: "nope" }), "signature_missing")
  })
})

describe("signature base (RFC 9421 Section 2.5)", () => {
  it("matches a hand-derived fixture, including ;sf re-serialization", () => {
    const req: HttpRequestLike = {
      method: "post",
      url: URL1,
      headers: {
        "Signature-Agent": ` "${AGENT}" `,
        // Extra whitespace: "grant";sf re-serializes the List canonically.
        Grant: `${GRANT_A} ,   ${GRANT_B}`,
        "Content-Digest": "sha-256=:TUu+Wcaq0iRCzeGZpqil8DRAX814+1qBwk7ySd4cRfE=:",
      },
      body: enc('{"amount":100}'),
    }
    const params =
      `("@method" "@target-uri" "content-digest" "signature-agent" "grant";sf)` +
      `;created=1781035200;expires=1781035500;keyid="tH5Qw9";alg="ed25519";nonce="n-1"`
    const expected = [
      `"@method": POST`,
      `"@target-uri": https://api.examplebank.com/invoices?limit=10`,
      `"content-digest": sha-256=:TUu+Wcaq0iRCzeGZpqil8DRAX814+1qBwk7ySd4cRfE=:`,
      `"signature-agent": "https://acme.com/invoice-bot"`,
      `"grant";sf: ${GRANT_A}, ${GRANT_B}`,
      `"@signature-params": ("@method" "@target-uri" "content-digest" "signature-agent" "grant";sf);created=1781035200;expires=1781035500;keyid="tH5Qw9";alg="ed25519";nonce="n-1"`,
    ].join("\n")
    expect(buildSignatureBase(req, params)).toBe(expected)
  })

  it("rejects duplicate and @signature-params components", () => {
    const req = baseReq(false)
    expect(() => buildSignatureBase(req, `("@method" "@method");created=1;keyid="k"`)).toThrow(/covered twice/)
    expect(() => buildSignatureBase(req, `("@signature-params");created=1;keyid="k"`)).toThrow(/cannot be a covered/)
  })

  it("verifies the RFC 9421 Appendix B.2.6 Ed25519 test vector", async () => {
    // RFC 9421 B.1.4 test-key-ed25519 (public part) and B.2.6 request/signature.
    const jwk: JWK = { kty: "OKP", crv: "Ed25519", x: "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs" }
    const req: HttpRequestLike = {
      method: "POST",
      url: "https://example.com/foo?param=Value&Pet=dog",
      headers: {
        Host: "example.com",
        Date: "Tue, 20 Apr 2021 02:07:55 GMT",
        "Content-Type": "application/json",
        "Content-Digest":
          "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:",
        "Content-Length": "18",
        "Signature-Input":
          `sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"`,
        Signature: "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:",
      },
      body: enc('{"hello": "world"}'),
    }
    const expectedBase = [
      `"date": Tue, 20 Apr 2021 02:07:55 GMT`,
      `"@method": POST`,
      `"@path": /foo`,
      `"@authority": example.com`,
      `"content-type": application/json`,
      `"content-length": 18`,
      `"@signature-params": ("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"`,
    ].join("\n")
    const h = new Headers(req.headers)
    const params = h.get("signature-input")!.slice("sig-b26=".length)
    expect(buildSignatureBase(req, params)).toBe(expectedBase)
    const sig = new Uint8Array(Buffer.from(h.get("signature")!.slice("sig-b26=:".length, -1), "base64"))
    expect(await verifySignatureBase("Ed25519", jwk, expectedBase, sig)).toBe(true)
    // ACK policy rejects it: no @target-uri / signature-agent coverage.
    await rejectsWith(
      verifyRequestSignature(req, { resolveKey: async () => jwk, now: 1618884473 }),
      "coverage_missing",
    )
  })
})
