/**
 * Hono middleware: one line to put ACK-ID core in front of a route.
 *
 *   app.post("/invoices/:id/pay", ackAuth(verifier, { scope: "invoices:pay", singleUse: true }), handler)
 *
 * The handler reads the proven agent and grant from `c.get("ack")`.
 */
import type { MiddlewareHandler } from "hono"
import { AckError } from "./errors.js"
import { GrantRejected, type AckVerifier, type Authorization, type AuthorizeOptions } from "./verify.js"

export interface AckAuthOptions extends Omit<AuthorizeOptions, "context"> {
  /** Build constraint-evaluator context from the request (e.g. the parsed amount). */
  context?: (body: Uint8Array, url: URL) => unknown
  /** The URL the agent signed, when a proxy rewrites it (e.g. behind a TLS terminator). */
  publicUrl?: (requestUrl: string) => string
}

export type AckVariables = { ack: Authorization }

export function ackAuth(verifier: AckVerifier, opts: AckAuthOptions): MiddlewareHandler<{ Variables: AckVariables }> {
  return async (c, next) => {
    const raw = c.req.raw
    // Read the exact bytes once: Content-Digest is recomputed over what we received.
    const body = raw.body ? new Uint8Array(await raw.clone().arrayBuffer()) : undefined
    const url = opts.publicUrl ? opts.publicUrl(raw.url) : raw.url
    try {
      const auth = await verifier.authorize(
        { method: raw.method, url, headers: raw.headers, body: body && body.length > 0 ? body : undefined },
        { scope: opts.scope, singleUse: opts.singleUse, context: opts.context?.(body ?? new Uint8Array(), new URL(url)) },
      )
      c.set("ack", auth)
    } catch (e) {
      if (!(e instanceof AckError)) throw e
      const reasons = e instanceof GrantRejected ? e.reasons.map((r) => ({ code: r.code, message: r.message, section: r.section })) : undefined
      // 401 for "who are you", 403 for "you may not".
      const status = e instanceof GrantRejected ? 403 : 401
      return c.json({ error: e.code, message: e.message, section: e.section, reasons }, status)
    }
    await next()
  }
}
