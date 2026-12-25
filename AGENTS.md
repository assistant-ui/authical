# authical

An OAuth client for apps that sign in through a Better Auth OAuth provider, published on npm; `README.md` is the consumer manual.

## Commands

- `pnpm test` runs the suites against `src/` without a build; after `pnpm build` it also runs `test/dist.test.ts` against `dist/`.
- `pnpm typecheck`, and `pnpm build` followed by a look at `dist/` after touching the entry map in `tsdown.config.ts` and `package.json`.
- `pnpm publish` builds, typechecks and runs every suite, `test/dist.test.ts` with its entry byte budget included, before it uploads.

## Rules

- Take no runtime dependency (`test/dist.test.ts`) and stay on `fetch` and WebCrypto, because the same entries run in Node, Electron and Cloudflare Workers.
- Send every request to the provider through `providerFetch`, because a fetch without its timeout is a hang waiting to happen and one that follows a redirect hands the refresh token to another host.
- Never put a response body in an error, because it can hold tokens or echo the request.
- Join work another call started only through `createSingleFlight` (`src/flight.ts`), because on Cloudflare Workers a cancelled request leaves it unsettled.
- Keep one copy of the error classes across entries (`test/dist.test.ts`), because `isAccessDenied` reads them with `instanceof`.
- Read a failure through `isAccessDenied` everywhere: a 4xx other than 408, 425 or 429 that names an OAuth error about the grant ends a login, anything else keeps it, because a client that retries a refusal is a token endpoint storm and a client that drops a login on an outage signs everyone out.
- Spend a refresh token through `refreshTokens`, the one exception to not retrying a refusal, because Better Auth refuses a refresh racing a rotation until it stores the replay.
- Never repeat a request without the `resource` the provider refused, because the token that comes back is for another audience.
- Apply what a refresh brings back only while the login it was made for is still stored (`src/keeper.ts`), because it would otherwise undo a sign-out or overwrite a new login.
- Answer a token that carries `cnf` only from `verifyRequest`, or from `verifyUnproven` by name, because a bound token taken without its proof is a bearer token.
- Revoke through `revokeOnce` when a refresh may be spending the token (`src/keeper.ts`), because Better Auth ends all of a person's logins with the client when a spent token is revoked.
- Keep the keeper's `refresh` and `write` locks apart, because forgetting a login must not wait for the provider.
- Keep the device login polling at the interval the provider asks for, adding five seconds on `slow_down`.
- Make `createTokenVerifier` answer null for a token that fails any check and throw only for a key set it cannot read with nothing cached, because a bad token is the caller's 401 and an unreadable key set is the verifier's outage.
- Hold a failed read of the key set for `keysRetryMs`, because otherwise a hung provider adds a full timeout to every token verified.
- Share what a read of the key set brought back, never the read in flight, because on Cloudflare Workers a cancelled request leaves its I/O unsettled and every verification waiting on it would hang.
- Give source imports the `.ts` extension, because the tests run on `node --experimental-strip-types` against `src/`.
- Add a test in `test/` with every behaviour change.
- Keep publishing manual and the version on `0.0.x`, and follow a release with a range bump in each consumer, because a caret on `0.0.x` resolves to that single patch.
