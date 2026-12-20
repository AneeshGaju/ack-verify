/**
 * 60-second demo: a bank API protected by one line of ACK-ID middleware, then a gallery of
 * attacks against it, then a payment receipt walked back to the owner who authorized it.
 *
 *   npm run demo
 */
import { Hono } from "hono"
import type { JWK } from "jose"
import { ackAuth, type AckVariables } from "../src/hono.js"
import { AckVerifier } from "../src/verify.js"
import { DidWebResolver, StaticResolver } from "../src/resolve.js"
import { generateKey, mintGrant, signAgentRequest, type GrantClaims, type KeyMaterial } from "../src/agent.js"
import { signOffer, signReceipt } from "../src/seller.js"
import { verifyReceipt } from "../src/pay.js"
import { artifactReference } from "../src/reference.js"
import { AckError } from "../src/errors.js"
import type { HttpRequestLike } from "../src/httpsig.js"
import type { KeyResolver } from "../src/types.js"

const tty = process.stdout.isTTY
const c = (code: number) => (s: string) => (tty ? `\x1b[${code}m${s}\x1b[0m` : s)
const green = c(32), red = c(31), dim = c(2), bold = c(1), cyan = c(36)
const pause = (ms: number) => new Promise((r) => setTimeout(r, process.env.FAST ? 0 : ms))

const AUD = "https://api.examplebank.com"
const OWNER = "did:web:acme.com"
const AGENT_URL = "https://acme.com/invoice-bot"
const AGENT = "did:web:acme.com:invoice-bot"
const now = () => Math.floor(Date.now() / 1000)

/** Known agents from a static map; anything else goes through the real did:web resolver. */
class DemoResolver implements KeyResolver {
  constructor(private known: StaticResolver, private web = new DidWebResolver()) {}
  async resolve(url: string): Promise<JWK[]> {
    try {
      return await this.known.resolve(url)
    } catch {
      return this.web.resolve(url)
    }
  }
}

async function main() {
  const owner = await generateKey()
  const agent = await generateKey()
  const thief = await generateKey()
  const seller = await generateKey("ES256")
  const known = new StaticResolver({ [AGENT_URL]: [agent.publicJwk], "https://evil.example/bot": [thief.publicJwk], "https://api.weather.example": [seller.publicJwk] })

  const verifier = new AckVerifier({
    audience: AUD,
    owners: new Map([[OWNER, [owner.publicJwk]]]),
    resolver: new DemoResolver(known),
    maxLifetimeSec: 3600,
    constraints: { maxAmount: (max, ctx) => Number((ctx.request as { amount: string }).amount) <= Number(max) },
  })

  const app = new Hono<{ Variables: AckVariables }>()
  app.post(
    "/invoices/:id/pay",
    ackAuth(verifier, { scope: "invoices:pay", singleUse: true, context: (b) => JSON.parse(new TextDecoder().decode(b)) }),
    (c) => c.json({ paid: c.req.param("id"), by: c.get("ack").agent.did }),
  )

  let n = 0
  const claims = (over: Partial<GrantClaims> = {}): GrantClaims => ({
    iss: OWNER, sub: AGENT, aud: AUD, scope: "invoices:pay", cnfJkt: agent.jkt,
    jti: `grn_${++n}`, iat: now() - 5, exp: now() + 600, constraints: { maxAmount: "500" }, ...over,
  })
  const body = (amount: string) => new TextEncoder().encode(JSON.stringify({ amount, currency: "USD" }))
  const sign = (grants: string[], o: { key?: KeyMaterial; as?: string; amount?: string; created?: number; id?: string } = {}) =>
    signAgentRequest(
      { method: "POST", url: `${AUD}/invoices/${o.id ?? "inv_42"}/pay`, headers: { "content-type": "application/json" }, body: body(o.amount ?? "125.00") },
      o.key ?? agent, o.as ?? AGENT_URL, grants, { created: o.created ?? now() },
    )
  const send = async (r: HttpRequestLike) => {
    const res = await app.request(new Request(r.url, { method: r.method, headers: r.headers as Record<string, string>, body: r.body as BodyInit }))
    const j = (await res.json()) as { error?: string; section?: string; reasons?: { code: string; section?: string }[]; by?: string }
    const first = j.reasons?.[0]
    return { status: res.status, code: first?.code ?? j.error, section: first?.section ?? j.section, by: j.by }
  }
  const row = async (label: string, attempt: () => Promise<{ status: number; code?: string; section?: string; by?: string }>, expectOk = false) => {
    const r = await attempt()
    const ok = r.status === 200
    const mark = ok ? green("  PASS ") : red("  BLOCK")
    const detail = ok ? dim(`paid, agent ${r.by}`) : `${r.status} ${bold(r.code ?? "")} ${dim(r.section ?? "")}`
    console.log(`${mark}  ${label.padEnd(52)} ${detail}${ok !== expectOk ? red("  <-- unexpected") : ""}`)
    await pause(450)
  }

  console.log(bold("\nack-verify: ACK v2 (ACK-ID core + ACK-Pay core) reference verifier\n"))
  console.log(dim(`  Bank API ${AUD}  |  owner ${OWNER} pinned  |  agent ${AGENT}`))
  console.log(dim(`  route: POST /invoices/:id/pay  ->  ackAuth(verifier, { scope: "invoices:pay", singleUse: true })\n`))
  await pause(800)

  const grant = await mintGrant(owner, claims())
  const legit = await sign([grant])
  await row("Agent pays $125 with a fresh grant", () => send(legit), true)

  console.log(cyan("\n  Attack gallery\n"))
  await row("Replay the exact same signed request", () => send(legit))
  await row("Spend the same single-use grant on a new request", async () => send(await sign([grant], { id: "inv_43", created: now() + 1 })))
  await row("Middlebox swaps the body to $125,000", async () => {
    const r = await sign([await mintGrant(owner, claims())])
    return send({ ...r, body: body("125000.00") })
  })
  await row("Grant says maxAmount 500, agent asks for $900", async () => send(await sign([await mintGrant(owner, claims())], { amount: "900.00" })))
  await row("Thief steals the grant, signs with its own key", async () => send(await sign([await mintGrant(owner, claims())], { key: thief, as: "https://evil.example/bot" })))
  await row("Thief claims to be the agent without its key", async () => send(await sign([await mintGrant(owner, claims())], { key: thief })))
  await row("Grant expired 5 minutes ago", async () => send(await sign([await mintGrant(owner, claims({ iat: now() - 900, exp: now() - 300 }))])))
  await row("Grant names an extension this RP can't evaluate", async () => send(await sign([await mintGrant(owner, claims({ chain: ["x"], crit: ["chain"] }))])))
  await row("Grant asks for the reserved 'control' scope", async () => send(await sign([await mintGrant(owner, claims({ scope: "invoices:pay control" }))])))
  await row("Grant added after signing (not covered)", async () => {
    const r = await sign([])
    return send({ ...r, headers: { ...(r.headers as Record<string, string>), Grant: await mintGrant(owner, claims()) } })
  })
  await row("Stale signature (6 minutes old)", async () => send(await sign([await mintGrant(owner, claims())], { created: now() - 360 })))
  await row("SSRF: Signature-Agent points at cloud metadata", async () => send(await sign([await mintGrant(owner, claims())], { as: "https://169.254.169.254/latest" })))

  console.log(cyan("\n  ACK-Pay: walk a receipt back to the owner\n"))
  const SELLER = "did:web:api.weather.example"
  const payGrant = await mintGrant(owner, claims({ aud: "https://api.weather.example", scope: "weather:buy", constraints: undefined }))
  const resource = "https://api.weather.example/forecast?city=austin"
  const offer = await signOffer({ version: 1, resourceUrl: resource, scheme: "exact", network: "eip155:8453", asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", payTo: "0x209693Bc6afc0C5328bA36FaF03C514EF312287C", amount: "10000", validUntil: now() + 300 }, seller, SELLER)
  const receipt = await signReceipt({ version: 1, network: "eip155:8453", resourceUrl: resource, payer: "0x857b06519E91e3A54538791bDbb0E22373e36b66", issuedAt: now(), ack: { agent: AGENT, grant: artifactReference(payGrant) } }, seller, SELLER)
  const pins = new Map([[OWNER, [owner.publicJwk]]])
  const audit = async (label: string, grantToShow: string) => {
    try {
      const v = await verifyReceipt({ receipt, offer, grant: grantToShow }, { resolver: known, owners: pins, requireTrail: true })
      console.log(`${green("  PASS ")}  ${label.padEnd(52)} ${dim(`seller ${v.seller} -> agent ${v.grant?.sub} -> owner ${v.grant?.iss}`)}`)
    } catch (e) {
      const err = e as AckError
      console.log(`${red("  BLOCK")}  ${label.padEnd(52)} ${bold(err.code)} ${dim(err.section ?? "")}`)
    }
    await pause(450)
  }
  await audit("Auditor verifies offer + receipt + grant", payGrant)
  await audit("Presenter swaps in a different grant", await mintGrant(owner, claims({ aud: "https://api.weather.example", scope: "weather:buy" })))

  console.log(dim("\n  Full suite: npm test   Published vectors: vectors/ack-v2-core-vectors.json\n"))
}

main().catch((e) => {
  console.error(e)
  process.exit(1)
})
