/**
 * ACK-ID core Section 3.1: an identity has a URL spelling and a did:web spelling,
 * mapped one-to-one by string manipulation, after strict validation.
 */
import { reject } from "./errors.js"

const SEGMENT = /^[A-Za-z0-9._-]+$/

export interface Identity {
  /** e.g. https://acme.com/invoice-bot (lowercased scheme and host) */
  url: string
  /** e.g. did:web:acme.com:invoice-bot */
  did: string
  host: string
  path: string[]
}

function check(host: string, path: string[], original: string): Identity {
  if (!host || !/^[a-z0-9.-]+$/.test(host) || host.startsWith(".") || host.endsWith(".") || host.includes(".."))
    reject("identity_invalid", `invalid host in ${original}`, "ACK-ID core 3.1")
  for (const seg of path) {
    if (seg === "") reject("identity_invalid", `empty path segment in ${original}`, "ACK-ID core 3.1")
    if (seg === "." || seg === "..") reject("identity_invalid", `dot-segment in ${original}`, "ACK-ID core 3.1")
    if (!SEGMENT.test(seg)) reject("identity_invalid", `disallowed character in segment "${seg}"`, "ACK-ID core 3.1")
  }
  if (path[0] === ".well-known") reject("identity_invalid", ".well-known cannot be an identity path", "ACK-ID core 3.1")
  return {
    host,
    path,
    url: `https://${host}${path.length ? "/" + path.join("/") : ""}`,
    did: `did:web:${[host, ...path].join(":")}`,
  }
}

/** Parse the URL spelling. Rejects userinfo, port, query, fragment, trailing slash, percent-encoding, etc. */
export function fromUrl(input: string): Identity {
  if (typeof input !== "string") reject("identity_invalid", "identity must be a string", "ACK-ID core 3.1")
  if (input.includes("%")) reject("identity_invalid", "percent-encoding is not allowed", "ACK-ID core 3.1")
  const m = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/.exec(input)
  if (!m) return reject("identity_invalid", `not a URL: ${input}`, "ACK-ID core 3.1")
  const [, scheme, authority, rawPath, query, fragment] = m
  if (scheme!.toLowerCase() !== "https") reject("identity_invalid", "identity URLs must use https", "ACK-ID core 3.1")
  if (query !== undefined) reject("identity_invalid", "query is not allowed", "ACK-ID core 3.1")
  if (fragment !== undefined) reject("identity_invalid", "fragment is not allowed", "ACK-ID core 3.1")
  if (authority!.includes("@")) reject("identity_invalid", "userinfo is not allowed", "ACK-ID core 3.1")
  if (authority!.includes(":")) reject("identity_invalid", "port is not allowed", "ACK-ID core 3.1")
  if (rawPath === "/") reject("identity_invalid", "trailing slash is not allowed", "ACK-ID core 3.1")
  if (rawPath!.endsWith("/")) reject("identity_invalid", "trailing slash is not allowed", "ACK-ID core 3.1")
  const path = rawPath ? rawPath.slice(1).split("/") : []
  return check(authority!.toLowerCase(), path, input)
}

/** Parse the did:web spelling. */
export function fromDid(input: string): Identity {
  if (typeof input !== "string" || !input.startsWith("did:web:"))
    reject("identity_invalid", `not a did:web DID: ${String(input)}`, "ACK-ID core 3.1")
  if (input.includes("%")) reject("identity_invalid", "percent-encoding is not allowed", "ACK-ID core 3.1")
  const parts = input.slice("did:web:".length).split(":")
  const [host, ...path] = parts
  return check((host ?? "").toLowerCase(), path, input)
}

/** Accept either spelling. */
export function parseIdentity(input: string): Identity {
  return input.startsWith("did:") ? fromDid(input) : fromUrl(input)
}

/** Compare two identities in one spelling, host lowercased, byte-for-byte. */
export function sameIdentity(a: string, b: string): boolean {
  return parseIdentity(a).did === parseIdentity(b).did
}

/** Section 3.2: the single location of an identity's DID document. */
export function didDocumentUrl(id: Identity): string {
  return id.path.length ? `${id.url}/did.json` : `https://${id.host}/.well-known/did.json`
}
