/**
 * Generates vectors/ack-v2-core-vectors.json: the "1.2 test vectors" deliverable the ACK-ID
 * README tracks. Keys come from fixed seeds and Ed25519 signatures are deterministic, so the
 * Ed25519 artifacts are byte-reproducible. ES256 signatures are randomized by design; those
 * vectors are verify-only.
 *
 *   npm run vectors
 */
import { createHash, createPrivateKey } from "node:crypto"
import { writeFileSync } from "node:fs"
import { importJWK, type CryptoKey, type JWK } from "jose"
import { thumbprint } from "../src/keys.js"
import { fromDid, fromUrl, didDocumentUrl } from "../src/identity.js"
import { artifactReference } from "../src/reference.js"
import { mintGrant, signAgentRequest, didDocument, type KeyMaterial, type GrantClaims } from "../src/agent.js"
import { signReceipt, signOffer } from "../src/seller.js"
import { AckVerifier } from "../src/verify.js"
import { StaticResolver } from "../src/resolve.js"
import { verifyReceipt } from "../src/pay.js"
import { AckError } from "../src/errors.js"

const seed = (label: string) => createHash("sha256").update(`ack-v2-test-vectors/${label}`).digest()

async function ed25519(label: string): Promise<KeyMaterial & { privateJwk: JWK }> {
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed(label)])
  const privateJwk = createPrivateKey({ key: der, format: "der", type: "pkcs8" }).export({ format: "jwk" }) as JWK
  const publicJwk: JWK = { kty: "OKP", crv: "Ed25519", x: privateJwk.x! }
  const privateKey = (await importJWK(privateJwk, "EdDSA", { extractable: true })) as CryptoKey
  return { alg: "Ed25519", privateKey, publicJwk, jkt: await thumbprint(publicJwk), privateJwk }
}
async function p256(label: string): Promise<KeyMaterial & { privateJwk: JWK }> {
  // PKCS#8 for P-256 with only the private scalar; Node derives the public point.
  const der = Buffer.concat([Buffer.from("3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420", "hex"), seed(label)])
  const privateJwk = createPrivateKey({ key: der, format: "der", type: "pkcs8" }).export({ format: "jwk" }) as JWK
  const publicJwk: JWK = { kty: "EC", crv: "P-256", x: privateJwk.x!, y: privateJwk.y! }
  const privateKey = (await importJWK(privateJwk, "ES256", { extractable: true })) as CryptoKey
  return { alg: "ES256", privateKey, publicJwk, jkt: await thumbprint(publicJwk), privateJwk }
}

const NOW = 1781035200
const OWNER_URL = "https://acme.com"
const OWNER_DID = "did:web:acme.com"
const AGENT_URL = "https://acme.com/invoice-bot"
const AGENT_DID = "did:web:acme.com:invoice-bot"
const AUD = "https://api.examplebank.com"
const SELLER_URL = "https://api.weather.example"
const SELLER_DID = "did:web:api.weather.example"
const POLICY = { audience: AUD, maxLifetimeSec: 86400, skewSec: 60, maxSignatureAgeSec: 300, now: NOW }

async function outcome(p: Promise<unknown>): Promise<{ result: "accept" } | { result: "reject"; code: string; section?: string }> {
  try {
    await p
    return { result: "accept" }
  } catch (e) {
    if (e instanceof AckError) return { result: "reject", code: e.code, section: e.section }
    throw e
  }
}

async function main() {
  const owner = await ed25519("owner")
  const agent = await ed25519("agent")
  const other = await ed25519("other-agent")
  const seller = await p256("seller")

  // --- identities -----------------------------------------------------------
  const goodIds = ["https://acme.com", "https://acme.com/invoice-bot", "https://agent.company.service.com", "https://ACME.com/Invoice_Bot.v2"]
  const badIds = [
    "http://acme.com",
    "https://user@acme.com",
    "https://acme.com:8443",
    "https://acme.com/?x=1",
    "https://acme.com/#k",
    "https://acme.com/",
    "https://acme.com/invoice-bot/",
    "https://acme.com/a//b",
    "https://acme.com/./a",
    "https://acme.com/a/..",
    "https://acme.com/a%3Ab",
    "https://acme.com/a:b",
    "https://acme.com/.well-known",
    "did:web:acme.com:a%2Fb",
    "did:web:acme.com::a",
  ]
  const identities = {
    valid: goodIds.map((u) => {
      const id = fromUrl(u)
      return { input: u, url: id.url, did: id.did, didDocument: didDocumentUrl(id), roundTrip: fromDid(id.did).url === id.url }
    }),
    invalid: await Promise.all(badIds.map(async (input) => ({ input, ...(await outcome(Promise.resolve().then(() => (input.startsWith("did:") ? fromDid(input) : fromUrl(input))))) }))),
  }

  // --- grants ---------------------------------------------------------------
  const claims = (over: Partial<GrantClaims> = {}): GrantClaims => ({
    iss: OWNER_DID,
    sub: AGENT_DID,
    aud: AUD,
    scope: "invoices:read invoices:pay",
    cnfJkt: agent.jkt,
    jti: "grn_4kq8",
    iat: NOW - 60,
    exp: NOW + 3540,
    ...over,
  })
  const grantCases: Array<[string, Partial<GrantClaims>, Record<string, unknown>?]> = [
    ["valid", {}],
    ["valid-with-nbf-at-skew-edge", { jti: "grn_nbf", nbf: NOW + 60 }],
    ["wrong-typ", {}, { typ: "JWT" }],
    ["kid-not-thumbprint", {}, { kid: "owner-key-1" }],
    ["embedded-jwk-header", {}, { jwk: owner.publicJwk }],
    ["issuer-not-onboarded", { iss: "did:web:stranger.com" }],
    ["sub-is-another-agent", { sub: "did:web:acme.com:other-bot" }],
    ["aud-array", { aud: [AUD] as unknown as string }],
    ["aud-mismatch", { aud: "https://api.examplebank.com/" }],
    ["reserved-scope-control", { scope: "invoices:read control" }],
    ["malformed-scope", { scope: "invoices:read  invoices:pay" }],
    ["iat-beyond-skew", { iat: NOW + 61, exp: NOW + 600 }],
    ["expired-beyond-skew", { iat: NOW - 3600, exp: NOW - 60 }],
    ["empty-interval", { iat: NOW, exp: NOW }],
    ["lifetime-over-max", { iat: NOW - 60, exp: NOW - 60 + 86401 }],
    ["cnf-other-key", { cnfJkt: other.jkt }],
    ["crit-names-core-claim", { crit: ["scope"] }],
    ["crit-names-absent-claim", { crit: ["status"] }],
    ["crit-unsupported-extension", { chain: ["x"], crit: ["chain"] }],
    ["unknown-constraint", { constraints: { region: "us" } }],
    ["unknown-claim-ignored", { jti: "grn_extra", note: "ignored" }],
  ]
  const pins = new Map<string, JWK[]>([[OWNER_DID, [owner.publicJwk]]])
  const resolver = new StaticResolver({ [AGENT_URL]: [agent.publicJwk], [SELLER_URL]: [seller.publicJwk] })
  const verifierFor = () => new AckVerifier({ ...POLICY, owners: pins, resolver, clock: () => NOW })
  const grants = []
  for (const [name, over, header] of grantCases) {
    const compact = await mintGrant(owner, claims(over), header)
    const req = await signAgentRequest(
      { method: "GET", url: `${AUD}/invoices?limit=10`, headers: {} },
      agent,
      AGENT_URL,
      [compact],
      { created: NOW },
    )
    const got = await outcome(verifierFor().authorize(req, { scope: "invoices:read" }))
    grants.push({
      name,
      compact,
      artifactReference: artifactReference(compact),
      request: { method: req.method, url: req.url, headers: req.headers },
      requiredScope: "invoices:read",
      expected: got,
    })
  }

  // --- signed requests ------------------------------------------------------
  const theGrant = grants[0]!.compact
  const body = new TextEncoder().encode('{"amount":"125.00","currency":"USD"}')
  const base = { method: "POST", url: `${AUD}/invoices/inv_42/pay`, headers: { "content-type": "application/json" }, body }
  const signed = await signAgentRequest(base, agent, AGENT_URL, [theGrant], { created: NOW, nonce: "n-0001" })
  const requestCases: Array<[string, typeof signed, string]> = [
    ["valid-post", signed, "invoices:pay"],
    ["body-swapped", { ...signed, body: new TextEncoder().encode('{"amount":"125000.00","currency":"USD"}') }, "invoices:pay"],
    ["scope-not-granted", signed, "invoices:refund"],
    ["signed-by-key-not-in-did-document", await signAgentRequest(base, other, AGENT_URL, [theGrant], { created: NOW }), "invoices:pay"],
    ["created-too-old", await signAgentRequest(base, agent, AGENT_URL, [theGrant], { created: NOW - 301 }), "invoices:pay"],
    ["created-in-future", await signAgentRequest(base, agent, AGENT_URL, [theGrant], { created: NOW + 61 }), "invoices:pay"],
    ["grant-header-not-covered", { ...(await signAgentRequest(base, agent, AGENT_URL, [], { created: NOW + 1 })), headers: { ...(await signAgentRequest(base, agent, AGENT_URL, [], { created: NOW + 1 })).headers as Record<string, string>, Grant: theGrant } }, "invoices:pay"],
  ]
  const requests = []
  for (const [name, r, scope] of requestCases) {
    requests.push({
      name,
      requiredScope: scope,
      request: { method: r.method, url: r.url, headers: r.headers, body: r.body ? Buffer.from(r.body).toString("utf8") : undefined },
      expected: await outcome(verifierFor().authorize(r, { scope })),
    })
  }
  const v = verifierFor()
  await v.authorize(signed, { scope: "invoices:pay" })
  requests.push({ name: "replay-of-valid-post", note: "Present valid-post twice to one verifier; the second is rejected.", expected: await outcome(v.authorize(signed, { scope: "invoices:pay" })) })

  // --- ACK-Pay bound receipt -------------------------------------------------
  const payGrant = await mintGrant(owner, claims({ aud: SELLER_URL, scope: "weather:buy", jti: "grn_pay1" }))
  const resource = `${SELLER_URL}/forecast?city=austin`
  const offerPayload = { version: 1, resourceUrl: resource, scheme: "exact", network: "eip155:8453", asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", payTo: "0x209693Bc6afc0C5328bA36FaF03C514EF312287C", amount: "10000", validUntil: NOW + 300 }
  const receiptPayload = { version: 1, network: "eip155:8453", resourceUrl: resource, payer: "0x857b06519E91e3A54538791bDbb0E22373e36b66", issuedAt: NOW + 5, ack: { agent: AGENT_DID, grant: artifactReference(payGrant) } }
  const offer = await signOffer(offerPayload, seller, SELLER_DID)
  const receipt = await signReceipt(receiptPayload, seller, SELLER_DID)
  const payment = {
    note: "ES256 signatures are randomized: verify these, do not expect byte equality after regenerating.",
    offer,
    receipt,
    grant: payGrant,
    expected: await verifyReceipt({ receipt, offer, grant: payGrant }, { resolver, owners: pins, now: NOW + 60, requireTrail: true }).then((r) => ({
      result: "accept",
      trail: r.trail,
      seller: r.seller,
      grantIssuer: r.grant?.iss,
    })),
  }

  const out = {
    title: "ACK v2 core test vectors (unofficial, generated by ack-verify)",
    spec: "agentcommercekit/ack branch ack-id-core-rfc; x402 offer-receipt pinned at 59ac597",
    conventions: {
      now: NOW,
      policy: POLICY,
      reject: "Error codes are this implementation's; the section is the normative anchor. Any rejection for the same reason conforms.",
    },
    keys: {
      owner: { identity: OWNER_URL, did: OWNER_DID, alg: "Ed25519", seed: seed("owner").toString("hex"), publicJwk: owner.publicJwk, thumbprint: owner.jkt },
      agent: { identity: AGENT_URL, did: AGENT_DID, alg: "Ed25519", seed: seed("agent").toString("hex"), publicJwk: agent.publicJwk, thumbprint: agent.jkt },
      otherAgentKey: { alg: "Ed25519", seed: seed("other-agent").toString("hex"), publicJwk: other.publicJwk, thumbprint: other.jkt },
      seller: { identity: SELLER_URL, did: SELLER_DID, alg: "ES256", privateScalar: seed("seller").toString("hex"), publicJwk: seller.publicJwk, thumbprint: seller.jkt },
    },
    didDocuments: { [AGENT_URL]: didDocument(AGENT_URL, [agent]), [SELLER_URL]: didDocument(SELLER_URL, [seller]) },
    pins: { [OWNER_DID]: [owner.publicJwk] },
    identities,
    grants,
    requests,
    payment,
  }
  writeFileSync(new URL("../vectors/ack-v2-core-vectors.json", import.meta.url), JSON.stringify(out, null, 2) + "\n")
  const n = identities.valid.length + identities.invalid.length + grants.length + requests.length + 1
  console.log(`wrote ${n} vectors to vectors/ack-v2-core-vectors.json`)
}

main().catch((e) => {
  console.error(e)
  process.exit(1)
})
