import { describe, expect, it } from "vitest"
import { contentDigest, verifyContentDigest } from "../src/digest.js"
import { AckError } from "../src/errors.js"

const enc = (s: string) => new TextEncoder().encode(s)

function code(fn: () => unknown): string | undefined {
  try {
    fn()
  } catch (e) {
    expect(e).toBeInstanceOf(AckError)
    expect((e as AckError).section).toBe("ACK-ID core 6")
    return (e as AckError).code
  }
  return undefined
}

describe("RFC 9530 Content-Digest", () => {
  // Digests computed independently with `openssl dgst -sha256 -binary | base64`.
  const body = enc('{"amount":100}')
  const sha256 = "sha-256=:TUu+Wcaq0iRCzeGZpqil8DRAX814+1qBwk7ySd4cRfE=:"
  const sha512 = "sha-512=:CAUx9nwtNz6bUVZxBSIcCIPLcGD2XHIU5jKUpp60pG+2hbBl2K7f/VLpJdtKnHy2vHQ5MTbuYhPzodQFHw/twQ==:"

  it("produces the sf dictionary value for sha-256 (default) and sha-512", () => {
    expect(contentDigest(body)).toBe(sha256)
    expect(contentDigest(body, "sha-512")).toBe(sha512)
  })

  it("matches the RFC 9421 / RFC 9530 example body digest", () => {
    expect(contentDigest(enc('{"hello": "world"}'), "sha-512")).toBe(
      "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:",
    )
  })

  it("verifies matching digests, including multiple members and unknown algorithms", () => {
    expect(() => verifyContentDigest(sha256, body)).not.toThrow()
    expect(() => verifyContentDigest(sha512, body)).not.toThrow()
    expect(() => verifyContentDigest(`md5=:AAAA:, ${sha256}`, body)).not.toThrow()
    expect(() => verifyContentDigest(`${sha256}, ${sha512}`, body)).not.toThrow()
  })

  it("rejects a mismatched body", () => {
    expect(code(() => verifyContentDigest(sha256, enc('{"amount":999}')))).toBe("content_digest_mismatch")
    expect(code(() => verifyContentDigest(`${sha256}, sha-512=:${Buffer.alloc(64).toString("base64")}:`, body))).toBe(
      "content_digest_mismatch",
    )
  })

  it("rejects unparseable values, non-byte-sequence members, and no supported algorithm", () => {
    expect(code(() => verifyContentDigest("sha-256=TUu+", body))).toBe("content_digest_invalid")
    expect(code(() => verifyContentDigest('sha-256="abc"', body))).toBe("content_digest_invalid")
    expect(code(() => verifyContentDigest("md5=:AAAA:", body))).toBe("content_digest_invalid")
    expect(code(() => verifyContentDigest("", body))).toBe("content_digest_invalid")
  })
})
