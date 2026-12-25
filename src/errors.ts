/**
 * A request to the provider that failed: `status` is the HTTP status it
 * answered with, or 0 when the request's deadline passed before it was sent.
 */
export class ProviderError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ProviderError";
    this.status = status;
  }
}

export class OAuthTokenError extends ProviderError {
  readonly code: string;
  readonly description: string;

  constructor(status: number, code: string, description: string) {
    super(
      `The provider refused the request: ${status} ${code} ${description}`.trimEnd(),
      status,
    );
    this.name = "OAuthTokenError";
    this.code = code;
    this.description = description;
  }
}

/** The `code` of a response that carries no OAuth error of its own. */
export const UNKNOWN_ERROR = "unknown_error";

const TRANSIENT_STATUSES = new Set([408, 425, 429]);

/**
 * Refusals of the request rather than the grant, which a wrong clock is
 * enough to cause for a DPoP proof. An answer without an OAuth error is not
 * the provider's own.
 */
const REQUEST_ERRORS = new Set([
  UNKNOWN_ERROR,
  "invalid_target",
  "invalid_dpop_proof",
  "use_dpop_nonce",
]);

/**
 * Whether the provider rejected the token, the client, or the user, which
 * ends the login built on them. Any 4xx but a timeout or a rate limit counts:
 * a revoked token is answered with 400 as readily as with 401.
 */
export function isAccessDenied(error: unknown): boolean {
  return (
    error instanceof ProviderError &&
    error.status >= 400 &&
    error.status < 500 &&
    !TRANSIENT_STATUSES.has(error.status) &&
    !(
      error instanceof OAuthTokenError &&
      (REQUEST_ERRORS.has(error.code) ||
        (error.code === "invalid_request" &&
          /resource/i.test(error.description)))
    )
  );
}
