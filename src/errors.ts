/** Every rejection carries a stable code and the RFC section it enforces. */
export class AckError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly section?: string,
  ) {
    super(message)
    this.name = "AckError"
  }
}

export const reject = (code: string, message: string, section?: string): never => {
  throw new AckError(code, message, section)
}
