# authical

## 0.0.7

### changed

- a refused refresh is tried again after 300 ms and once more a second after that, instead of once after a second. a keeper's `waitMs` is 32.3 seconds by default, to stay longer than a refresh takes. `REFRESH_REFUSAL_RETRY_MS` is now the list `REFRESH_REFUSAL_RETRIES_MS`.

## 0.0.6

### added

- the `fetch` of `createTokenVerifier` may answer the key set from a cache: the answer's `Age` counts towards `keysMaxAgeMs`, so a withdrawn key never lives longer for it, and a read for an unknown key id carries `Cache-Control: no-cache`, which has to reach the provider.

### fixed

- a key set's age counts from before it was asked for, not from when the answer arrived, and a slow read of an older set no longer replaces a newer one.

## 0.0.5

### added

- `authical/keeper`: `createLoginKeeper({ store, login })` keeps one stored login alive for everything that shares it. `fresh` refreshes and stores it when due, one refresh at a time, `save` replaces it, and `signOut` forgets and revokes it. a refresh never undoes a sign-out or overwrites a login saved meanwhile, a sign-out and the refresh it overtakes revoke one token once (Better Auth ends every login the person has with the client when a spent token is revoked), and an outage or a failed write keeps the login.
- `authical/dpop`: `generateDpopKey`, `dpopKeyFromJwk`, `dpopProof` and `withDpop` bind a login's tokens to a P-256 key (RFC 9449). `withDpop` wraps the `fetch` of a device login or token request and rejects tokens the provider did not bind.
- `createTokenVerifier` gains `verifyRequest`, which checks a request's bearer token or its DPoP token and proof, `verifyUnproven` for a gate that leaves the proof to a later check, and `dpopReplay` for a replay store shared between instances. `dpopProofKey` and `createMemoryReplayStore` are exported for a token endpoint.
- `authical/testing`: `createLocalIssuer`, a provider for tests with real signatures, rotation and DPoP binding.
- `isFresh` on the device login says whether the access token has time left.

### changed

- a `resource` the provider refuses now fails with `invalid_target`. `start` and `requestToken` used to ask again without it, which brought back a token for another audience. pass `audience: false` to a device login, or `audience: null` to `requestToken`, for opaque tokens.
- `verify` answers null for a token bound to a key (`cnf`), which is only good with a proof. use `verifyRequest`.

### fixed

- no request to the provider follows a redirect. a 307 from the token endpoint used to send the refresh token and `client_secret` on to wherever it pointed. a redirect now rejects with a `ProviderError`, so `issuer` has to be the origin that serves the provider.
- a successful token response without a usable `access_token` rejects instead of replacing the stored login with it, and so do a device code and a profile without their required fields. a device code without `expires_in` used to be polled forever.
- an `OAuthTokenError` no longer carries the raw response body when there is no `error_description`, because the body can echo the request. its message now starts with `The provider refused the request`, and a refused profile request rejects with one too.
- `refresh` waits only so long for a refresh another call started, then starts its own. on Cloudflare Workers a cancelled request left every later refresh of that token waiting for good.
- `isAccessDenied` no longer reads a token response without an OAuth error as the end of a login, so a firewall's or captive portal's 403 page signs nobody out. a value that is not shaped like an OAuth error code, such as `Forbidden`, is not one. `invalid_target`, `invalid_dpop_proof` and `use_dpop_nonce` keep the login too, because they refuse the request rather than the grant.

## 0.0.4

### fixed

- `createTokenVerifier` no longer shares an in-flight read of the key set between verifications. on Cloudflare Workers the read belongs to the request that started it, and a cancelled request leaves it unsettled, so every later verification in the isolate waited on it until the isolate was recycled. each verification that needs the key set now reads it itself; the keys it brings back are still cached for every verification, and a failed read is still held for `keysRetryMs`.

## 0.0.3

### added

- `createDeviceLogin({ deviceName })` sends what the person calls this device as `device_name` with the device code request, trimmed and left out when blank, for a provider that lists logins by name.

## 0.0.2

### added

- `refreshTokens(options, refreshToken)` spends a refresh token and tries once more a second later after a refusal, because Better Auth marks a token rotated before it stores the answer it replays inside its reuse window, so a refresh racing one in flight is refused until then. a second refusal rejects, and an outage rejects at once.
- `createTokenVerifier({ type })` refuses a token whose `typ` header says otherwise: `at+jwt` accepts only RFC 9068 access tokens.

### changed

- `refresh` and `ensureFresh` on the device login go through `refreshTokens`, and calls for one refresh token share one request.

### fixed

- a failed read of the key set is held for `keysRetryMs` (thirty seconds) instead of being repeated for every token. once cached keys passed their ten minutes, a hung provider added a full request timeout to each verification. with nothing cached, the failure is thrown again without a request until the interval passes.

## 0.0.1

### added

- `authical/device`: the RFC 8628 device authorization grant for a desktop app or CLI. `createDeviceLogin({ issuer, clientId })` gives `start`, which asks for a device code and the user code to show; `wait`, which polls at the interval the provider asks for, adds five seconds on `slow_down`, and resolves with the token set and the profile from userinfo; `refresh` and `ensureFresh` for the token set afterwards; and `revoke`, which revokes the refresh token at the provider (RFC 7009).
- `authical/verify`: `createTokenVerifier({ issuer, audience })` for a server that receives the provider's JWT as a bearer token. it checks the EdDSA signature against the provider's key set, then `iss`, `aud`, `exp`, `nbf` and `sub`, and the scopes an endpoint names, answers null for a token that fails any of them, and throws only when the key set cannot be read with nothing cached.
- `authical`: the token client both are built on (`requestToken`, `fetchUserInfo`, `tokensFromResponse`, `providerFetch`), the errors (`ProviderError`, `OAuthTokenError`) and `isAccessDenied`, which reads a 4xx other than 408, 425 or 429 as the provider refusing the grant and anything else as an outage.
