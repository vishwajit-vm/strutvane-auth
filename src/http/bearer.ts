/**
 * `Authorization: Bearer …`: a personal access token request (the scheme is case-insensitive,
 * RFC 6750). One definition for the native engine (which authenticates the token) and the app
 * provider (which lets a token name its team and refuses it on team management), so the two can
 * never disagree about which requests are token requests.
 *
 * @module
 */

/** Matches an `Authorization` header value that uses the Bearer scheme. */
export const BEARER_SCHEME: RegExp = /^\s*bearer(\s|$)/i

/**
 * Does this request carry a bearer token (well-formed or not)?
 *
 * @example
 * isBearerRequest(new Request('http://x.test', { headers: { authorization: 'Bearer svp_…' } })) // true
 */
export function isBearerRequest(request: Request): boolean {
  return BEARER_SCHEME.test(request.headers.get('authorization') ?? '')
}
