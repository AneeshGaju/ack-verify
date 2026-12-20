import type { JWK } from "jose"

/** Resolves an identity's current public keys from its DID document (ACK-ID core 3.2). */
export interface KeyResolver {
  resolve(identityUrl: string): Promise<JWK[]>
}

/** Atomic check-and-set store for replay and single-use tracking. */
export interface ReplayStore {
  /** Record `key` until `expiresAtSec`. Returns false if it was already present (atomically). */
  claim(key: string, expiresAtSec: number): Promise<boolean>
}

/**
 * Single-process store. `clock` returns seconds; pass the verifier's clock so records
 * expire on the same timeline that accepted them. Use a shared store (Redis SET NX EX,
 * a unique DB row) when more than one process verifies.
 */
export class MemoryReplayStore implements ReplayStore {
  private seen = new Map<string, number>()
  constructor(private readonly clock: () => number = () => Date.now() / 1000) {}
  async claim(key: string, expiresAtSec: number): Promise<boolean> {
    const now = this.clock()
    for (const [k, exp] of this.seen) if (exp <= now) this.seen.delete(k)
    if (this.seen.has(key)) return false
    this.seen.set(key, expiresAtSec)
    return true
  }
}
