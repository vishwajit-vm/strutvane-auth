/**
 * TLS to the integration suite's throwaway MySQL 8.4 and MariaDB 11.4 containers.
 *
 * Why: MySQL 8.4 signs in with `caching_sha2_password`, whose full sign-in needs the server's RSA
 * public key when the connection has no TLS. mysql2 3.26+ (the framework 0.6 peer floor is 3.27)
 * no longer fetches that key over plain text, so a plaintext test connection is refused before it
 * starts. Both images serve a certificate they generate at first start, so the suite connects over
 * TLS, like an app with `DB_SSLMODE=require` (create-strutvane's own MySQL tests do the same). It
 * never turns on `allowPublicKeyRetrieval`: the suite does not model an unsafe setup.
 *
 * `rejectUnauthorized: false` is for THIS TEST HARNESS ONLY: the certificate is the container's
 * own self-signed one, created seconds earlier and reached on 127.0.0.1, so there is no CA to check
 * it against. It is what the framework's `require` mode sends (encrypt, don't verify). Production
 * code never uses this value; an app picks its mode with `DB_SSLMODE` (`verify-ca`, `verify-full`
 * verify), and auth passes that through the framework unchanged.
 *
 * @module
 */

/** mysql2's `ssl` option for a throwaway container (see the module comment: tests only). */
export const CONTAINER_TLS = { rejectUnauthorized: false } as const

/**
 * mysql2 / `connectMysqlFamily` options for a throwaway container: the URI over TLS.
 *
 * @example
 * await mysql.createConnection(containerMysql(server.uri))
 * new Connection(await connectMysqlFamily(containerMysql(server.uri, { connectionLimit: 1 })))
 */
export function containerMysql<T extends Record<string, unknown>>(
  uri: string,
  extra?: T,
): { readonly uri: string; readonly ssl: typeof CONTAINER_TLS } & T {
  return { ...(extra as T), uri, ssl: CONTAINER_TLS }
}
