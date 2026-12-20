/**
 * ACK-ID core Section 3.2 key resolution (did:web), with the Section 10 SSRF and
 * redirect protections.
 *
 * - Exactly one location per identity (didDocumentUrl). No fallback on 404 or any other failure.
 * - HTTPS only, total timeout, response size cap, 200 required.
 * - Redirects end resolution by default. With `followRedirects` > 0 (capped at 3) each hop
 *   is handled here: it must be https and pass the same address checks.
 * - DNS is resolved once per hop; if ANY resolved address is blocked the hop fails. The
 *   connection is pinned to the checked address (custom `lookup` on node:https), while
 *   SNI and Host stay the hostname, so DNS rebinding cannot swap the address after the check.
 * - Cache per identity, at most `cacheTtlSec` (default 60, clamped to the spec's 300 s ceiling).
 */
import { lookup as dnsLookup } from "node:dns/promises"
import { request as httpsRequest } from "node:https"
import { isIP, type LookupFunction } from "node:net"
import type { JWK } from "jose"
import { AckError } from "./errors.js"
import { didDocumentUrl, fromUrl } from "./identity.js"
import type { KeyResolver } from "./types.js"

const SECTION = "ACK-ID core 3.2"
/** Spec ceiling: a verifier MUST NOT use a read older than 300 seconds. */
export const MAX_CACHE_TTL_SEC = 300
/** Spec-recommended redirect depth limit; also the hard cap here. */
export const MAX_REDIRECTS = 3
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])

const fail = (message: string): never => {
  throw new AckError("resolution_failed", message, SECTION)
}

// ---------------------------------------------------------------------------
// Transport seam
// ---------------------------------------------------------------------------

export interface TransportRequest {
  /** The URL being fetched (https). Host/SNI must be taken from here. */
  url: URL
  /** The already-checked address the connection MUST use (no further DNS). */
  address: string
  family: 4 | 6
  /** Aborted when the overall timeout fires. */
  signal: AbortSignal
}

export interface TransportResponse {
  status: number
  /** Raw Location header, if any. */
  location?: string
  /** Declared Content-Length, if any (checked early against maxBytes). */
  contentLength?: number
  /** Response body chunks. Read by the resolver, which enforces maxBytes. */
  body: AsyncIterable<Uint8Array>
  /** Release the underlying connection. Called once the resolver is done with the response. */
  close(): void
}

export type Transport = (req: TransportRequest) => Promise<TransportResponse>

/** A node `lookup` that always answers with the pinned address. */
export function pinnedLookup(address: string, family: 4 | 6): LookupFunction {
  return ((_hostname: string, options: { all?: boolean } | undefined, cb: (...args: unknown[]) => void) => {
    if (typeof options === "function") {
      ;(options as (...args: unknown[]) => void)(null, address, family)
      return
    }
    if (options?.all) cb(null, [{ address, family }])
    else cb(null, address, family)
  }) as unknown as LookupFunction
}

const stripBrackets = (h: string) => (h.startsWith("[") && h.endsWith("]") ? h.slice(1, -1) : h)

/** Default transport: node:https with the connection pinned to the checked address. */
export const httpsTransport: Transport = (req) =>
  new Promise<TransportResponse>((resolve, reject) => {
    const hostname = stripBrackets(req.url.hostname)
    const r = httpsRequest(
      {
        protocol: "https:",
        hostname,
        port: req.url.port ? Number(req.url.port) : 443,
        path: req.url.pathname + req.url.search,
        method: "GET",
        headers: {
          host: req.url.host,
          accept: "application/did+json, application/json",
          "accept-encoding": "identity",
        },
        // SNI stays the hostname (never an IP literal, which TLS forbids in SNI).
        servername: isIP(hostname) ? undefined : hostname,
        lookup: pinnedLookup(req.address, req.family),
        agent: false,
        signal: req.signal,
      },
      (res) => {
        const cl = res.headers["content-length"]
        const loc = res.headers.location
        resolve({
          status: res.statusCode ?? 0,
          location: typeof loc === "string" ? loc : undefined,
          contentLength: cl !== undefined && /^\d+$/.test(cl) ? Number(cl) : undefined,
          body: res,
          close: () => res.destroy(),
        })
      },
    )
    r.on("error", reject)
    r.end()
  })

// ---------------------------------------------------------------------------
// Address checks
// ---------------------------------------------------------------------------

function parseIPv4(s: string): number[] | null {
  const parts = s.split(".")
  if (parts.length !== 4) return null
  const out: number[] = []
  for (const p of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return null
    const n = Number(p)
    if (n > 255) return null
    out.push(n)
  }
  return out
}

/** Parse IPv6 (optionally bracketed, with zone id or dotted IPv4 tail) into 16 bytes. */
function parseIPv6(input: string): number[] | null {
  let s = stripBrackets(input)
  const zone = s.indexOf("%")
  if (zone >= 0) s = s.slice(0, zone)
  if (isIP(s) !== 6) return null
  const lastColon = s.lastIndexOf(":")
  const last = s.slice(lastColon + 1)
  if (last.includes(".")) {
    const v4 = parseIPv4(last)
    if (!v4) return null
    const hex = (hi: number, lo: number) => ((hi << 8) | lo).toString(16)
    s = s.slice(0, lastColon + 1) + hex(v4[0]!, v4[1]!) + ":" + hex(v4[2]!, v4[3]!)
  }
  const halves = s.split("::")
  if (halves.length > 2) return null
  const toGroups = (x: string | undefined) => (x ? x.split(":") : [])
  const h = toGroups(halves[0])
  const t = toGroups(halves[1])
  let groups: string[]
  if (halves.length === 1) groups = h
  else {
    const fill = 8 - h.length - t.length
    if (fill < 1) return null
    groups = [...h, ...Array<string>(fill).fill("0"), ...t]
  }
  if (groups.length !== 8) return null
  const bytes: number[] = []
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null
    const n = parseInt(g, 16)
    bytes.push(n >> 8, n & 0xff)
  }
  return bytes
}

function v4Blocked([a, b, c]: number[]): boolean {
  if (a === undefined || b === undefined || c === undefined) return true
  return (
    a === 0 || // 0.0.0.0/8 "this network", incl. unspecified
    a === 10 || // RFC 1918
    a === 127 || // loopback
    (a === 100 && b >= 64 && b <= 127) || // CGNAT 100.64/10
    (a === 169 && b === 254) || // link-local (incl. cloud metadata 169.254.169.254)
    (a === 172 && b >= 16 && b <= 31) || // RFC 1918
    (a === 192 && b === 168) || // RFC 1918
    (a === 192 && b === 0 && c === 0) || // IETF protocol assignments
    (a === 192 && b === 0 && c === 2) || // TEST-NET-1
    (a === 198 && (b === 18 || b === 19)) || // benchmarking
    (a === 198 && b === 51 && c === 100) || // TEST-NET-2
    (a === 203 && b === 0 && c === 113) || // TEST-NET-3
    a >= 224 // multicast 224/4, reserved 240/4, broadcast
  )
}

/**
 * True when a connection to `ip` must be refused. Unparseable input is blocked.
 * IPv4: 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16, test/benchmark nets,
 * multicast and reserved. IPv6: only global unicast 2000::/3 is allowed (so ::, ::1, fc00::/7,
 * fe80::/10, fec0::/10, ff00::/8 are out), minus documentation 2001:db8::/32 and Teredo
 * 2001::/32; forms embedding IPv4 (::ffff:0:0/96 mapped, ::/96 compatible, 64:ff9b::/96 NAT64,
 * 2002::/16 6to4) are judged by their embedded IPv4 address.
 */
export function isBlockedAddress(ip: string): boolean {
  if (typeof ip !== "string") return true
  const v4 = parseIPv4(ip)
  if (v4) return v4Blocked(v4)
  const b = parseIPv6(ip)
  if (!b) return true
  const zeroTo = (n: number) => b.slice(0, n).every((x) => x === 0)
  // ::ffff:a.b.c.d (mapped) and ::a.b.c.d (compatible, which also covers :: and ::1)
  if (zeroTo(10) && b[10] === 0xff && b[11] === 0xff) return v4Blocked(b.slice(12))
  if (zeroTo(12)) return true
  // 64:ff9b::/96 well-known NAT64 prefix
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && b.slice(4, 12).every((x) => x === 0))
    return v4Blocked(b.slice(12))
  if ((b[0]! & 0xe0) !== 0x20) return true // outside 2000::/3
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return true // 2001:db8::/32
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x00 && b[3] === 0x00) return true // Teredo 2001::/32
  if (b[0] === 0x20 && b[1] === 0x02) return v4Blocked(b.slice(2, 6)) // 6to4
  return false
}

/** Hosts like "2130706433" or "0x7f.1" that a resolver may read as IPv4 shorthand. */
function looksLikeNumericIPv4(host: string): boolean {
  return host.split(".").every((l) => /^(0x[0-9a-f]*|\d+)$/i.test(l))
}

// ---------------------------------------------------------------------------
// Document parsing
// ---------------------------------------------------------------------------

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

/** Read only verificationMethod[*].publicKeyJwk. No parseable entries => malformed. */
export function parseDidDocument(text: string): JWK[] {
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch {
    return fail("DID document is not valid JSON")
  }
  if (!isPlainObject(doc)) return fail("DID document is not a JSON object")
  const vms = doc.verificationMethod
  if (!Array.isArray(vms)) return fail("DID document has no verificationMethod array")
  const keys: JWK[] = []
  for (const vm of vms) {
    if (!isPlainObject(vm)) continue
    const jwk = vm.publicKeyJwk
    if (!isPlainObject(jwk) || typeof jwk.kty !== "string") continue
    keys.push(jwk as JWK)
  }
  if (keys.length === 0) return fail("DID document has no parseable publicKeyJwk entries")
  return keys
}

// ---------------------------------------------------------------------------
// Resolver
// ---------------------------------------------------------------------------

export interface DidWebResolverOptions {
  /** Total budget for one resolution (DNS, connect, all hops, body). Default 5000. */
  timeoutMs?: number
  /** Maximum response body size in bytes. Default 64 KiB. */
  maxBytes?: number
  /** Cache lifetime per identity. Default 60; clamped to [0, 300] (spec ceiling). 0 disables. */
  cacheTtlSec?: number
  /** Redirect hops to follow, each handled and checked here. Default 0; clamped to [0, 3]. */
  followRedirects?: number
  /** DNS resolution. Default: node:dns/promises lookup({ all: true }). */
  lookup?: (host: string) => Promise<string[]>
  /** Low-level transport (tests). Default: node:https pinned to the checked address. */
  fetchImpl?: Transport
  /** Clock in milliseconds. Default Date.now. */
  now?: () => number
}

const defaultLookup = async (host: string): Promise<string[]> =>
  (await dnsLookup(host, { all: true, verbatim: true })).map((a) => a.address)

const clampInt = (v: number | undefined, def: number, min: number, max: number) => {
  const n = v === undefined || !Number.isFinite(v) ? def : Math.floor(v)
  return Math.min(max, Math.max(min, n))
}

class Aborted extends Error {}

function untilAborted(signal: AbortSignal): Promise<never> {
  return new Promise((_, reject) => {
    if (signal.aborted) reject(new Aborted())
    else signal.addEventListener("abort", () => reject(new Aborted()), { once: true })
  })
}

export class DidWebResolver implements KeyResolver {
  readonly timeoutMs: number
  readonly maxBytes: number
  readonly cacheTtlSec: number
  readonly followRedirects: number
  private readonly lookup: (host: string) => Promise<string[]>
  private readonly transport: Transport
  private readonly now: () => number
  private readonly cache = new Map<string, { keys: JWK[]; at: number }>()
  private readonly inflight = new Map<string, Promise<JWK[]>>()

  constructor(opts: DidWebResolverOptions = {}) {
    this.timeoutMs = clampInt(opts.timeoutMs, 5000, 1, 60_000)
    this.maxBytes = clampInt(opts.maxBytes, 64 * 1024, 1, 16 * 1024 * 1024)
    this.cacheTtlSec = clampInt(opts.cacheTtlSec, 60, 0, MAX_CACHE_TTL_SEC)
    this.followRedirects = clampInt(opts.followRedirects, 0, 0, MAX_REDIRECTS)
    this.lookup = opts.lookup ?? defaultLookup
    this.transport = opts.fetchImpl ?? httpsTransport
    this.now = opts.now ?? Date.now
  }

  async resolve(identityUrl: string): Promise<JWK[]> {
    const id = fromUrl(identityUrl) // throws identity_invalid before any network work
    const key = id.url
    const hit = this.cache.get(key)
    if (hit && this.now() - hit.at < this.cacheTtlSec * 1000) return structuredClone(hit.keys)
    if (hit) this.cache.delete(key)

    let p = this.inflight.get(key)
    if (!p) {
      p = this.fetchKeys(didDocumentUrl(id)).finally(() => this.inflight.delete(key))
      this.inflight.set(key, p)
    }
    const keys = await p
    if (this.cacheTtlSec > 0) this.cache.set(key, { keys, at: this.now() })
    return structuredClone(keys)
  }

  /** Drop the cached read for an identity (e.g. after a signature fails against it). */
  invalidate(identityUrl: string): void {
    this.cache.delete(fromUrl(identityUrl).url)
  }

  private async fetchKeys(location: string): Promise<JWK[]> {
    const ac = new AbortController()
    const timer = setTimeout(() => ac.abort(), this.timeoutMs)
    try {
      return await Promise.race([this.fetchChain(location, ac.signal), untilAborted(ac.signal)])
    } catch (e) {
      if (e instanceof AckError) throw e
      if (e instanceof Aborted || ac.signal.aborted) return fail(`timed out after ${this.timeoutMs} ms fetching ${location}`)
      return fail(`fetch of ${location} failed: ${(e as Error)?.message ?? String(e)}`)
    } finally {
      clearTimeout(timer)
      ac.abort()
    }
  }

  private async fetchChain(location: string, signal: AbortSignal): Promise<JWK[]> {
    let url = new URL(location)
    for (let hop = 0; ; hop++) {
      // Identity URLs carry no port; an opted-in redirect hop may not introduce one either.
      if (url.port !== "" && url.port !== "443") return fail(`redirect to port ${url.port} at ${url.href} is not allowed`)
      const { address, family } = await this.checkTarget(url, signal)
      const res = await Promise.race([this.transport({ url, address, family, signal }), untilAborted(signal)])
      try {
        if (REDIRECT_STATUSES.has(res.status) || (res.status >= 300 && res.status < 400)) {
          if (hop >= this.followRedirects) return fail(`redirect (${res.status}) from ${url.href}; redirects are not followed`)
          if (!res.location || !REDIRECT_STATUSES.has(res.status)) return fail(`unusable redirect (${res.status}) from ${url.href}`)
          let next: URL
          try {
            next = new URL(res.location, url)
          } catch {
            return fail(`invalid redirect target from ${url.href}`)
          }
          url = next
          continue
        }
        if (res.status !== 200) return fail(`HTTP ${res.status} from ${url.href} (no fallback location)`)
        if (res.contentLength !== undefined && res.contentLength > this.maxBytes)
          return fail(`response from ${url.href} declares ${res.contentLength} bytes, over the ${this.maxBytes} byte cap`)
        const body = await this.readCapped(res.body, signal, url.href)
        let text: string
        try {
          text = new TextDecoder("utf-8", { fatal: true }).decode(body)
        } catch {
          return fail(`response from ${url.href} is not valid UTF-8`)
        }
        return parseDidDocument(text)
      } finally {
        try {
          res.close()
        } catch {
          /* ignore */
        }
      }
    }
  }

  /** HTTPS only, no userinfo, DNS once, every address checked; returns the address to pin. */
  private async checkTarget(url: URL, signal: AbortSignal): Promise<{ address: string; family: 4 | 6 }> {
    if (url.protocol !== "https:") return fail(`refusing non-https URL ${url.href}`)
    if (url.username || url.password) return fail(`refusing URL with userinfo`)
    const host = stripBrackets(url.hostname)
    if (!host) return fail(`URL has no host`)
    let addresses: string[]
    if (isIP(host)) {
      addresses = [host]
    } else {
      if (looksLikeNumericIPv4(host)) return fail(`refusing numeric host ${host}`)
      try {
        addresses = await Promise.race([this.lookup(host), untilAborted(signal)])
      } catch (e) {
        if (e instanceof Aborted) throw e
        return fail(`DNS lookup failed for ${host}`)
      }
    }
    if (!Array.isArray(addresses) || addresses.length === 0) return fail(`no addresses for ${host}`)
    for (const a of addresses) {
      if (isBlockedAddress(a)) return fail(`${host} resolves to blocked address ${a}`)
    }
    const address = addresses[0]!
    const v = isIP(stripBrackets(address).split("%")[0]!)
    return { address, family: v === 6 ? 6 : 4 }
  }

  private async readCapped(body: AsyncIterable<Uint8Array>, signal: AbortSignal, where: string): Promise<Uint8Array> {
    const it = body[Symbol.asyncIterator]()
    const chunks: Uint8Array[] = []
    let total = 0
    try {
      for (;;) {
        const r = await Promise.race([it.next(), untilAborted(signal)])
        if (r.done) break
        total += r.value.byteLength
        if (total > this.maxBytes) return fail(`response from ${where} exceeds the ${this.maxBytes} byte cap`)
        chunks.push(r.value)
      }
    } catch (e) {
      void it.return?.()
      throw e
    }
    const out = new Uint8Array(total)
    let off = 0
    for (const c of chunks) {
      out.set(c, off)
      off += c.byteLength
    }
    return out
  }
}

/** Fixed identity → keys map, for tests and demos. Unknown identity => resolution_failed. */
export class StaticResolver implements KeyResolver {
  private readonly map = new Map<string, JWK[]>()

  constructor(entries: Record<string, JWK[]> | Iterable<[string, JWK[]]> = {}) {
    const it = Symbol.iterator in Object(entries) ? (entries as Iterable<[string, JWK[]]>) : Object.entries(entries)
    for (const [k, v] of it) this.set(k, v)
  }

  set(identityUrl: string, keys: JWK[]): this {
    this.map.set(fromUrl(identityUrl).url, structuredClone(keys))
    return this
  }

  async resolve(identityUrl: string): Promise<JWK[]> {
    const keys = this.map.get(fromUrl(identityUrl).url)
    if (!keys) return fail(`no DID document for ${identityUrl}`)
    return structuredClone(keys)
  }
}
