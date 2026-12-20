/** ACK-ID core Section 4.2: an artifact reference is base64url(SHA-256(ASCII compact serialization)). */
import { createHash } from "node:crypto"

export function artifactReference(compact: string): string {
  return createHash("sha256").update(Buffer.from(compact, "ascii")).digest("base64url")
}
