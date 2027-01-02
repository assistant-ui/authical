# authical

An OAuth client for apps that sign in through a [Better Auth](https://www.better-auth.com) OAuth provider: the device authorization grant for desktop apps and CLIs, and access token verification for resource servers, both with DPoP. It needs nothing but `fetch` and WebCrypto, so it runs in Node, Electron and Cloudflare Workers alike, and has no dependencies.

Every entry takes the provider as its origin in `issuer`. Better Auth serves its API under `/api/auth` there, and `<issuer>/api/auth` is also the issuer identifier its tokens carry as `iss`.

```sh
npm install authical
```

## Signing in without a browser of your own

`authical/device` runs the device authorization grant (RFC 8628): the app shows a code, the person approves it on the provider's device page, and the app receives a token set that belongs to the device rather than to the browser session that approved it.

```ts
import { createDeviceLogin } from "authical/device";

const login = createDeviceLogin({
  issuer: "https://accounts.example.com",
  clientId: "my-app",
  scope: "openid profile email offline_access",
  audience: "https://api.example.com",
});

const authorization = await login.start();
console.log(`Confirm ${authorization.userCode} at ${authorization.verificationUriComplete}`);
let credentials = await login.wait(authorization);

credentials = await login.ensureFresh(credentials);
await fetch("https://api.example.com/items", {
  headers: { Authorization: `Bearer ${credentials.tokens.accessToken}` },
});

await login.revoke(credentials);
```

- `wait` polls at the interval the provider asks for, adds five seconds on `slow_down`, and resolves with the token set and the profile from userinfo. It rejects with `OAuthTokenError` `access_denied` when the person refuses and `expired_token` when nobody answers in time, and stops when the `signal` passed to it aborts.
- `refresh` spends the refresh token, and `ensureFresh` does so once the access token is within five minutes of expiry. Better Auth rotates refresh tokens on every use, so store the credentials they resolve with in place of the old ones. Calls for one refresh token share one request, and a refusal is tried again 300 ms later and once more a second after that, because Better Auth refuses a refresh racing a rotation until it stores the answer it replays.
- A failure that `isAccessDenied` accepts means the login is over: a 4xx other than 408, 425 or 429 that names an OAuth error about the grant. Anything else says nothing about the grant, so keep the credentials and try again later. That covers an outage, a page a firewall or captive portal answers with, a refused resource (`invalid_target`) and a refused DPoP proof (`invalid_dpop_proof`), which a wrong clock is enough to cause.
- `revoke` revokes the refresh token at the provider (RFC 7009). Storing and forgetting the credentials is the app's part, or the login keeper's below.
- `audience` is sent as `resource` and binds the approval. It defaults to the provider's own API base, and `false` asks for opaque tokens. A provider that refuses the resource fails the request with `invalid_target`; the client never falls back to a token for another audience.
- `deviceName` is what the person calls this device. It is sent as `device_name` with the device code request, for a provider that lists logins by name, and a provider that does not know the parameter ignores it.

## Keeping a login

`authical/keeper` keeps one stored login alive for everything that shares it, such as several processes of one CLI. The app brings the store: a file, a keychain, a secrets API.

```ts
import { createLoginKeeper } from "authical/keeper";

const keeper = createLoginKeeper({
  login,
  store: {
    read: async () => JSON.parse((await secrets.get("login")) ?? "null"),
    write: (credentials) => secrets.set("login", JSON.stringify(credentials)),
    remove: () => secrets.delete("login"),
  },
});

await keeper.save(await login.wait(authorization));
const current = await keeper.fresh(); // null when signed out
await keeper.signOut();
```

- `fresh` answers the stored login, refreshed and stored first when it is due. Refreshes take turns, so a refresh token is spent once however many callers find it due. A refusal removes the login and answers null; an outage answers the login as it is until its access token expires, and rejects after.
- What a refresh brings back is applied only while the login it was made for is still stored, so it never undoes a sign-out or overwrites a new login. `save` does not wait for a refresh in flight, and `signOut` forgets the login without waiting for one.
- `signOut` forgets the login before it revokes it, and rejects when the revocation fails. It waits for a refresh in flight in the same process and revokes what that brings back, because Better Auth answers the revocation of a spent token by ending every login the person has with the client. A sign-out in one process while another is refreshing can still do that, or leave a token alive until it expires when someone signs in again at that moment.
- When the store fails to save a refresh, `fresh` rejects and the next call saves what it had brought back, as long as the process lives; if another process signs out before that, it stays alive until it expires.
- A store that several processes share needs `lock(name, action)`, which runs one `action` per `name` at a time across all of them and throws when it gives up waiting. The names are `refresh`, held for the requests of a refresh, and `write`, taken inside it for the store alone, so the two must be separate locks. Without it, calls in this process take turns, and one that spends more than `waitMs` in the store loses its turn, so a store that can stall longer has to time out itself: a write that still lands after that can undo a sign-out.
- A call waits 32.3 seconds (`waitMs`), longer than a refresh takes, for a refresh another call in the process started, then starts its own, because on Cloudflare Workers the work of a cancelled request never finishes.
- The stored value may carry fields of its own, which a refresh keeps. `login` may be a function of it, and a login for which `isUsable` answers false, as when its key is gone, is removed.

## Binding tokens to a key

`authical/dpop` signs DPoP proofs (RFC 9449) with a P-256 key, so a stolen token is worthless without it. Pass a `fetch` wrapped in `withDpop` to a device login or a token request, and the provider binds the tokens it issues to the key.

```ts
import { dpopProof, generateDpopKey, withDpop } from "authical/dpop";

const key = await generateDpopKey();
const login = createDeviceLogin({ issuer, clientId, audience, fetch: withDpop(fetch, key) });

const { accessToken } = credentials.tokens;
await fetch(url, {
  headers: {
    Authorization: `DPoP ${accessToken}`,
    DPoP: await dpopProof(key, "GET", url, accessToken),
  },
});
```

- Store `key.jwk` apart from the credentials and read it back with `dpopKeyFromJwk`, which answers null for anything that is not such a key. `key.jkt` is the thumbprint the tokens carry in `cnf.jkt`; store it with the credentials to tell whether the key is still theirs.
- A proof is good for one request, so sign one for each.
- A provider that asks for DPoP nonces (`use_dpop_nonce`) is not supported; Better Auth asks for none.
- A token response the provider did not bind to the key rejects instead of leaving the app with a bearer token.

## Verifying access tokens

`authical/verify` checks a bearer token without calling the provider: the EdDSA signature against the key set at `<issuer>/api/auth/jwks`, then `iss`, `aud`, `exp`, `nbf` and `sub` with thirty seconds of clock skew, and the scopes an endpoint names against the token's `scope` claim.

```ts
import { createTokenVerifier } from "authical/verify";

const verifier = createTokenVerifier({
  issuer: "https://accounts.example.com",
  audience: "https://api.example.com",
});

const claims = await verifier.verify(bearer, { scopes: ["api:write"] });
if (!claims) return new Response(null, { status: 401 });
```

A token that fails any check answers `null`. Only a key set that cannot be read, with nothing cached to fall back on, throws a `ProviderError`, because that is the verifier's outage rather than the caller's bad token. Keys are cached for ten minutes from when the provider gave them (a `fetch` that answers from a cache says so with `Age`, and lets a request with `Cache-Control: no-cache` through) and read again when a token names a key id the cache does not hold, at most once every thirty seconds, which is how a key rotation shows up. A failed read is held for the same thirty seconds, so an outage adds one bounded request per interval instead of one per token. Pass `type: "at+jwt"` to accept only RFC 9068 access tokens, which an id token never is.

A token bound to a key (`cnf`) stands for its caller only with a proof from that key, so `verify`, which sees the token alone, answers null for it. An API that accepts DPoP passes the request instead:

```ts
const claims = await verifier.verifyRequest(request, { scopes: ["api:write"] });
```

`verifyRequest` takes an unbound token as `Authorization: Bearer`, and a bound one only as `Authorization: DPoP` with a proof for this method and URL, signed within a minute and not seen before. Behind a proxy that rewrites the URL, pass the one the client called as `url`. Proofs are remembered in this process's memory; a server running as several instances shares a store through `dpopReplay`. `verifyUnproven` answers a bound token without its proof, for a gate in front of a handler that calls `verifyRequest`. `dpopProofKey` is the proof check on its own, for a token endpoint. Anyone can send such an endpoint valid proofs, and the store in memory refuses new ones when it is full, so limit the rate of requests in front of it. A `dpopReplay` store that throws makes `verifyRequest` reject.

## The token client

The root entry holds what both flows are built on, for a client that runs another grant: `requestToken` posts a grant to the token endpoint (with `client_secret` when the client has one), `refreshTokens` spends a refresh token with the same retries after a refusal, `fetchUserInfo` reads the profile, `tokensFromResponse` turns a token response into a token set, and `providerFetch` is the request every one of them makes, bounded by a timeout of ten seconds unless `timeoutMs` says otherwise. It never follows a redirect, which would carry the credentials along, so `issuer` has to be the origin that serves the provider. `ProviderError`, `OAuthTokenError` and `isAccessDenied` are the same classes and function `authical/device` exports, and every entry throws those classes.

## Testing

`authical/testing` is a provider for tests: `createLocalIssuer` answers with a real Ed25519 key set and signed tokens, redeems authorization codes (PKCE checked) and device codes, rotates refresh tokens and binds tokens to a DPoP key.

```ts
import { createLocalIssuer } from "authical/testing";

const issuer = await createLocalIssuer();
const login = createDeviceLogin({ issuer: issuer.issuer, clientId: "app", fetch: issuer.fetch });

const authorization = await login.start();
issuer.approveDevice({ sub: "user_1" });
const credentials = await login.wait(authorization);
```

`mintAccessToken` signs a token with any claims, `failNextTokenRequest` makes the next token requests fail, and `requests` lists what was asked.

## License

MIT
