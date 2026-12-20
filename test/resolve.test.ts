import { describe, expect, it } from "vitest"
import { AckError } from "../src/errors.js"
import {
  DidWebResolver,
  StaticResolver,
  isBlockedAddress,
  parseDidDocument,
  pinnedLookup,
  type Transport,
  type TransportRequest,
  type TransportResponse,
} from "../src/resolve.js"

const ED = { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" }
const EC = { kty: "EC", crv: "P-256", x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0" }
const doc = (...jwks: unknown[]) =>
  JSON.stringify({ id: "did:web:example.com", verificationMethod: jwks.map((j, i) => ({ id: `#k${i}`, type: "JsonWebKey2020", publicKeyJwk: j })) })

interface Reply {
  status?: number
  location?: string
  body?: string | Uint8Array[]
  contentLength?: number
  hang?: boolean
}

function harness(routes: Record<string, Reply>, dns: Record<string, string[]> = {}) {
  const calls: TransportRequest[] = []
  const lookups: string[] = []
  const closed: string[] = []
  const fetchImpl: Transport = async (req) => {
    calls.push(req)
    const r = routes[req.url.href]
    if (!r) return { status: 404, body: (async function* () {})(), close: () => closed.push(req.url.href) }
    if (r.hang) return new Promise<TransportResponse>(() => {})
    const chunks = typeof r.body === "string" ? [new TextEncoder().encode(r.body)] : (r.body ?? [])
    return {
      status: r.status ?? 200,
      location: r.location,
      contentLength: r.contentLength,
      body: (async function* () {
        for (const c of chunks) yield c
      })(),
      close: () => closed.push(req.url.href),
    }
  }
  const lookup = async (host: string) => {
    lookups.push(host)
    return dns[host] ?? ["93.184.216.34"]
  }
  return { calls, lookups, closed, fetchImpl, lookup }
}

async function failure(p: Promise<unknown>, code = "resolution_failed"): Promise<AckError> {
  try {
    await p
  } catch (e) {
    expect(e).toBeInstanceOf(AckError)
    expect((e as AckError).code).toBe(code)
    if (code === "resolution_failed") expect((e as AckError).section).toBe("ACK-ID core 3.2")
    return e as AckError
  }
  throw new Error("expected rejection")
}

describe("location", () => {
  it("path identity fetches <url>/did.json", async () => {
    const h = harness({ "https://example.com/agents/bot/did.json": { body: doc(ED) } })
    const r = new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup })
    expect(await r.resolve("https://Example.com/agents/bot")).toEqual([ED])
    expect(h.calls.map((c) => c.url.href)).toEqual(["https://example.com/agents/bot/did.json"])
    expect(h.calls[0]!.address).toBe("93.184.216.34")
    expect(h.calls[0]!.family).toBe(4)
  })

  it("root identity fetches /.well-known/did.json", async () => {
    const h = harness({ "https://example.com/.well-known/did.json": { body: doc(ED, EC) } })
    const r = new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup })
    expect(await r.resolve("https://example.com")).toEqual([ED, EC])
    expect(h.calls.map((c) => c.url.href)).toEqual(["https://example.com/.well-known/did.json"])
  })

  it("404 fails with no second fetch", async () => {
    const h = harness({})
    const r = new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup })
    const e = await failure(r.resolve("https://example.com/bot"))
    expect(e.message).toMatch(/404/)
    expect(h.calls).toHaveLength(1)
    expect(h.closed).toEqual(["https://example.com/bot/did.json"])
  })

  it("500 fails", async () => {
    const h = harness({ "https://example.com/bot/did.json": { status: 500, body: doc(ED) } })
    await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup }).resolve("https://example.com/bot"))
    expect(h.calls).toHaveLength(1)
  })

  it.each([
    "https://example.com:8443/bot",
    "https://example.com/bot?x=1",
    "https://example.com/bot#k",
    "https://example.com/b%6Ft",
    "https://example.com/.well-known/did",
    "http://example.com/bot",
    "https://user@example.com/bot",
    "https://example.com/bot/",
    "https://example.com/a/../b",
  ])("bad identity %s rejected before any fetch", async (bad) => {
    const h = harness({})
    const r = new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup })
    await failure(r.resolve(bad), "identity_invalid")
    expect(h.calls).toHaveLength(0)
    expect(h.lookups).toHaveLength(0)
  })
})

describe("redirects", () => {
  const routes = {
    "https://example.com/bot/did.json": { status: 302, location: "https://keys.example.net/bot.json" },
    "https://keys.example.net/bot.json": { body: doc(ED) },
  }

  it("redirect fails by default and is not followed", async () => {
    const h = harness(routes)
    const e = await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup }).resolve("https://example.com/bot"))
    expect(e.message).toMatch(/redirect/)
    expect(h.calls).toHaveLength(1)
  })

  it("followed when opted in, with each hop resolved and pinned", async () => {
    const h = harness(routes, { "keys.example.net": ["2606:4700::1111"] })
    const r = new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup, followRedirects: 1 })
    expect(await r.resolve("https://example.com/bot")).toEqual([ED])
    expect(h.lookups).toEqual(["example.com", "keys.example.net"])
    expect(h.calls[1]).toMatchObject({ address: "2606:4700::1111", family: 6 })
  })

  it("hop to a private address is rejected", async () => {
    const h = harness(routes, { "keys.example.net": ["10.1.2.3"] })
    const e = await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup, followRedirects: 3 }).resolve("https://example.com/bot"))
    expect(e.message).toMatch(/blocked/)
    expect(h.calls).toHaveLength(1)
  })

  it("hop to a non-443 port is rejected", async () => {
    const h = harness({ "https://example.com/bot/did.json": { status: 302, location: "https://keys.example.net:8443/bot.json" } })
    const e = await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup, followRedirects: 3 }).resolve("https://example.com/bot"))
    expect(e.message).toMatch(/port 8443/)
    expect(h.calls).toHaveLength(1)
  })

  it("hop to an IP literal in a blocked range is rejected without DNS", async () => {
    const h = harness({ "https://example.com/bot/did.json": { status: 307, location: "https://169.254.169.254/latest" } })
    await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup, followRedirects: 3 }).resolve("https://example.com/bot"))
    expect(h.lookups).toEqual(["example.com"])
    expect(h.calls).toHaveLength(1)
  })

  it("hop to http is rejected", async () => {
    const h = harness({ "https://example.com/bot/did.json": { status: 301, location: "http://example.com/bot/did.json" } })
    const e = await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup, followRedirects: 3 }).resolve("https://example.com/bot"))
    expect(e.message).toMatch(/non-https/)
    expect(h.calls).toHaveLength(1)
  })

  it("relative Location resolved against the hop URL", async () => {
    const h = harness({
      "https://example.com/bot/did.json": { status: 308, location: "/v2/did.json" },
      "https://example.com/v2/did.json": { body: doc(ED) },
    })
    expect(await new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup, followRedirects: 1 }).resolve("https://example.com/bot")).toEqual([ED])
  })

  it("depth is bounded and clamped to 3", async () => {
    const loop: Record<string, Reply> = {}
    for (let i = 0; i < 10; i++) loop[i === 0 ? "https://example.com/bot/did.json" : `https://example.com/r${i}`] = { status: 302, location: `https://example.com/r${i + 1}` }
    const h = harness(loop)
    const r = new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup, followRedirects: 50 })
    expect(r.followRedirects).toBe(3)
    await failure(r.resolve("https://example.com/bot"))
    expect(h.calls).toHaveLength(4) // original + 3 hops
  })

  it("3xx without Location fails even when opted in", async () => {
    const h = harness({ "https://example.com/bot/did.json": { status: 302 } })
    await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup, followRedirects: 2 }).resolve("https://example.com/bot"))
  })
})

describe("SSRF", () => {
  it.each([
    ["127.0.0.1"],
    ["10.0.0.5"],
    ["169.254.169.254"],
    ["::1"],
    ["fd00::1"],
    ["::ffff:10.0.0.1"],
    ["::ffff:127.0.0.1"],
    ["192.168.1.1"],
    ["172.20.0.1"],
    ["100.64.0.1"],
    ["0.0.0.0"],
    ["fe80::1"],
    ["224.0.0.1"],
  ])("host resolving to %s is rejected with no connection", async (addr) => {
    const h = harness({ "https://evil.example/bot/did.json": { body: doc(ED) } }, { "evil.example": [addr] })
    const e = await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup }).resolve("https://evil.example/bot"))
    expect(e.message).toMatch(/blocked address/)
    expect(h.calls).toHaveLength(0)
  })

  it("rejects if ANY resolved address is blocked", async () => {
    const h = harness({ "https://mixed.example/bot/did.json": { body: doc(ED) } }, { "mixed.example": ["93.184.216.34", "127.0.0.1"] })
    await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup }).resolve("https://mixed.example/bot"))
    expect(h.calls).toHaveLength(0)
  })

  it("resolves DNS exactly once and passes the checked address to the transport", async () => {
    let n = 0
    const lookup = async () => (n++ === 0 ? ["93.184.216.34"] : ["127.0.0.1"]) // rebinding attempt
    const h = harness({ "https://rebind.example/bot/did.json": { body: doc(ED) } })
    await new DidWebResolver({ fetchImpl: h.fetchImpl, lookup }).resolve("https://rebind.example/bot")
    expect(n).toBe(1)
    expect(h.calls[0]!.address).toBe("93.184.216.34")
    expect(h.calls[0]!.url.hostname).toBe("rebind.example")
  })

  it("rejects private IP-literal identity hosts without DNS", async () => {
    const h = harness({})
    for (const host of ["127.0.0.1", "10.0.0.1", "192.168.0.1"]) await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup }).resolve(`https://${host}/bot`))
    expect(h.lookups).toHaveLength(0)
    expect(h.calls).toHaveLength(0)
  })

  it("rejects numeric IPv4 shorthand hosts", async () => {
    const h = harness({})
    await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup }).resolve("https://2130706433/bot"))
    await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup }).resolve("https://0x7f.1/bot"))
    expect(h.lookups).toHaveLength(0)
  })

  it("DNS failure and empty answers fail", async () => {
    const h = harness({})
    await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: async () => { throw new Error("ENOTFOUND") } }).resolve("https://x.example/bot"))
    await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: async () => [] }).resolve("https://x.example/bot"))
    expect(h.calls).toHaveLength(0)
  })

  it("pinnedLookup answers with the pinned address in both callback shapes", () => {
    const fn = pinnedLookup("93.184.216.34", 4) as unknown as (h: string, o: object, cb: (...a: unknown[]) => void) => void
    let single: unknown[] = []
    let all: unknown[] = []
    fn("evil.example", {}, (...a) => (single = a))
    fn("evil.example", { all: true }, (...a) => (all = a))
    expect(single).toEqual([null, "93.184.216.34", 4])
    expect(all).toEqual([null, [{ address: "93.184.216.34", family: 4 }]])
  })
})

describe("isBlockedAddress", () => {
  it.each([
    "127.0.0.1", "127.255.255.254", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.0.1", "169.254.169.254",
    "100.64.0.1", "100.127.255.255", "0.0.0.0", "224.0.0.251", "255.255.255.255", "::", "::1", "fc00::1", "fd12:3456::1",
    "fe80::1", "fe80::1%eth0", "ff02::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
    "::127.0.0.1", "64:ff9b::10.0.0.1", "2002:0a00:0001::1", "2001:db8::1", "[::1]", "not-an-ip", "", "1.2.3", "01.2.3.4",
  ])("blocks %s", (ip) => expect(isBlockedAddress(ip)).toBe(true))

  it.each(["93.184.216.34", "8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::8.8.8.8", "2a00:1450::1"])(
    "allows %s",
    (ip) => expect(isBlockedAddress(ip)).toBe(false),
  )
})

describe("transport limits", () => {
  it("oversize body is rejected while streaming", async () => {
    const big = new Uint8Array(1024).fill(0x20)
    const h = harness({ "https://example.com/bot/did.json": { body: Array(80).fill(big) } })
    const e = await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup }).resolve("https://example.com/bot"))
    expect(e.message).toMatch(/byte cap/)
    expect(h.closed).toHaveLength(1)
  })

  it("oversize declared Content-Length is rejected before reading", async () => {
    const h = harness({ "https://example.com/bot/did.json": { body: doc(ED), contentLength: 10_000 } })
    await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup, maxBytes: 1000 }).resolve("https://example.com/bot"))
  })

  it("timeout is rejected", async () => {
    const h = harness({ "https://example.com/bot/did.json": { hang: true } })
    const e = await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup, timeoutMs: 30 }).resolve("https://example.com/bot"))
    expect(e.message).toMatch(/timed out/)
    expect(h.calls[0]!.signal.aborted).toBe(true)
  })

  it("timeout covers a stalled body", async () => {
    const fetchImpl: Transport = async () => ({
      status: 200,
      body: { [Symbol.asyncIterator]: () => ({ next: () => new Promise<IteratorResult<Uint8Array>>(() => {}) }) },
      close() {},
    })
    await failure(new DidWebResolver({ fetchImpl, lookup: async () => ["93.184.216.34"], timeoutMs: 30 }).resolve("https://example.com/bot"))
  })

  it("timeout covers a hanging DNS lookup", async () => {
    const h = harness({})
    await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: () => new Promise(() => {}), timeoutMs: 30 }).resolve("https://example.com/bot"))
    expect(h.calls).toHaveLength(0)
  })

  it("transport errors become resolution_failed", async () => {
    const fetchImpl: Transport = async () => {
      throw new Error("ECONNRESET")
    }
    await failure(new DidWebResolver({ fetchImpl, lookup: async () => ["93.184.216.34"] }).resolve("https://example.com/bot"))
  })
})

describe("document parsing", () => {
  it.each([
    ["not json", "{nope"],
    ["not an object", "[]"],
    ["no verificationMethod", JSON.stringify({ id: "did:web:example.com" })],
    ["no publicKeyJwk", JSON.stringify({ verificationMethod: [{ id: "#a", publicKeyMultibase: "z6Mk..." }] })],
    ["only junk jwks", JSON.stringify({ verificationMethod: [{ publicKeyJwk: "str" }, { publicKeyJwk: [ED] }, { publicKeyJwk: { crv: "Ed25519" } }, null, 7] })],
  ])("%s is malformed", async (_n, body) => {
    const h = harness({ "https://example.com/bot/did.json": { body } })
    await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup }).resolve("https://example.com/bot"))
  })

  it("invalid UTF-8 is rejected", async () => {
    const h = harness({ "https://example.com/bot/did.json": { body: [new Uint8Array([0x7b, 0xff, 0x7d])] } })
    await failure(new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup }).resolve("https://example.com/bot"))
  })

  it("non-JWK entries are ignored, other members untouched", () => {
    const text = JSON.stringify({
      verificationMethod: [null, "x", { publicKeyMultibase: "z" }, { publicKeyJwk: null }, { publicKeyJwk: ED, controller: "did:web:x" }, { publicKeyJwk: { kty: "RSA", n: "a", e: "AQAB" } }],
      service: [{ id: "#s" }],
    })
    expect(parseDidDocument(text)).toEqual([ED, { kty: "RSA", n: "a", e: "AQAB" }])
  })

  it("body split across chunks is reassembled", async () => {
    const bytes = new TextEncoder().encode(doc(ED))
    const h = harness({ "https://example.com/bot/did.json": { body: [bytes.slice(0, 7), bytes.slice(7, 30), bytes.slice(30)] } })
    expect(await new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup }).resolve("https://example.com/bot")).toEqual([ED])
  })
})

describe("cache", () => {
  const routes = { "https://example.com/bot/did.json": { body: doc(ED) } }

  it("hits within TTL, refetches after", async () => {
    let t = 1_000_000
    const h = harness(routes)
    const r = new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup, now: () => t })
    await r.resolve("https://example.com/bot")
    t += 59_000
    await r.resolve("https://EXAMPLE.com/bot")
    expect(h.calls).toHaveLength(1)
    t += 1_000
    await r.resolve("https://example.com/bot")
    expect(h.calls).toHaveLength(2)
  })

  it("TTL is clamped to 300 seconds", async () => {
    let t = 0
    const h = harness(routes)
    const r = new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup, now: () => t, cacheTtlSec: 3600 })
    expect(r.cacheTtlSec).toBe(300)
    await r.resolve("https://example.com/bot")
    t += 299_999
    await r.resolve("https://example.com/bot")
    expect(h.calls).toHaveLength(1)
    t += 1
    await r.resolve("https://example.com/bot")
    expect(h.calls).toHaveLength(2)
  })

  it("TTL 0 disables caching; negative clamps to 0", async () => {
    const h = harness(routes)
    const r = new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup, cacheTtlSec: -5 })
    expect(r.cacheTtlSec).toBe(0)
    await r.resolve("https://example.com/bot")
    await r.resolve("https://example.com/bot")
    expect(h.calls).toHaveLength(2)
  })

  it("invalidate forces a refetch", async () => {
    const h = harness(routes)
    const r = new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup })
    await r.resolve("https://example.com/bot")
    r.invalidate("https://example.com/bot")
    await r.resolve("https://example.com/bot")
    expect(h.calls).toHaveLength(2)
  })

  it("failures are not cached", async () => {
    let ok = false
    const fetchImpl: Transport = async (req) => {
      const body = ok ? doc(ED) : ""
      return { status: ok ? 200 : 503, body: (async function* () { yield new TextEncoder().encode(body) })(), close() {}, ...{ url: req.url } }
    }
    const r = new DidWebResolver({ fetchImpl, lookup: async () => ["93.184.216.34"] })
    await failure(r.resolve("https://example.com/bot"))
    ok = true
    expect(await r.resolve("https://example.com/bot")).toEqual([ED])
  })

  it("callers cannot mutate the cached key set", async () => {
    const h = harness(routes)
    const r = new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup })
    const a = await r.resolve("https://example.com/bot")
    a.push({ kty: "oct" })
    ;(a[0] as { x?: string }).x = "tampered"
    expect(await r.resolve("https://example.com/bot")).toEqual([ED])
  })

  it("concurrent resolves share one fetch", async () => {
    const h = harness(routes)
    const r = new DidWebResolver({ fetchImpl: h.fetchImpl, lookup: h.lookup })
    await Promise.all([r.resolve("https://example.com/bot"), r.resolve("https://example.com/bot")])
    expect(h.calls).toHaveLength(1)
  })
})

describe("StaticResolver", () => {
  it("maps normalized identities to keys", async () => {
    const r = new StaticResolver({ "https://example.com/bot": [ED] })
    expect(await r.resolve("https://EXAMPLE.com/bot")).toEqual([ED])
    await failure(r.resolve("https://example.com/other"))
    await failure(r.resolve("https://example.com:1/bot"), "identity_invalid")
  })

  it("accepts a Map", async () => {
    const r = new StaticResolver(new Map([["https://example.com", [EC]]]))
    expect(await r.resolve("https://example.com")).toEqual([EC])
  })
})
