# albumgate: research and plan (milestone 1)

Status: approved. Licence: AGPL-3.0.

Ente source read: `ente/ente` commit `8e0463a5` (27 Dec 2026). Ente run in Docker: `ghcr.io/ente/server` built 15 Dec 2026 and `ghcr.io/ente/web` built 23 Dec 2026, both arm64.
Claims marked **[ran]** were observed on that running stack. Everything else comes from reading the code.

## 1. What Ente really does

### Link types

| Link | URL shape | API prefix | Where the URL is built |
|---|---|---|---|
| Album | `<public-albums>/?t=TOKEN#KEY` | `/public-collection` | `server/pkg/repo/public/collection_link.go` `GetAlbumUrl` |
| Album, alternative | `<public-albums>/TOKEN#KEY` | same | `web/apps/albums/.../PublicAlbumPage.tsx` `accessTokenFromURL` |
| Embedded album | same two shapes, embed app (port 3006) | same | `web/apps/embed/src/pages/index.tsx` |
| Locker collection | `<public-locker>/c/TOKEN` | same | `GetAlbumUrl` |
| Single file | `<public-albums>/file/?t=TOKEN` or `<public-locker>/TOKEN` | `/file-link` | `server/pkg/repo/public/file_link.go` `FileLink` |
| Memory share | `<public-memories>/TOKEN` | `/public-memory` | `server/pkg/repo/memory_share.go` |
| Photobook import | signed token, needs an account to create | `/photobook` | `server/pkg/api/photobook.go` |
| Cast | separate cast token, needs an account to create | `/cast` | `server/pkg/middleware/cast_auth.go` |
| Paste, Space | separate products, not albums | `/paste`, `/spaces`, `/space/public` | `server/cmd/museum/main.go`, `server/space/api/register.go` |

"Collect" is a setting on an album link, not a separate link type.

### Public routes (`server/cmd/museum/main.go`, lines 860-922)

- `/public-collection`: GET `info`, `diff`, `files/preview/:id`, `files/thumbnail/v3/:id`, `files/download/:id`, `files/download/v3/:id`, `files/data/fetch`, `files/data/preview`, `social/diff`, `comments/diff`, `reactions/diff`, `participants/masked-emails`, `anon-profiles`; POST `upload-url`, `multipart-upload-url`, `file`, `verify-password`, `comments`, `reactions`, `anon-identity`; PUT `comments/:id`; DELETE `pending-files/:id`, `comments/:id`, `reactions/:id`.
- `/file-link`: GET `info`, `pass-info`, `thumbnail`, `thumbnail/v3`, `file`, `file/v3`; POST `verify-password`.
- `/public-memory`: GET `info`, `files`, `files/preview/:id`, `files/thumbnail/v3/:id`, `files/download/:id`, `files/download/v3/:id`, `file-data`, `files/data/preview`.
- `/photobook`: GET `diff`, `files/thumbnail/v3/:id`, `files/download/v3/:id`; POST `redeem`.
- `POST /collections/join-link` needs an account **and** a link token (`JoinViaLink`, `server/pkg/controller/collections/share.go:350`).

### Corrections to the brief

1. **The token can also be in the query string.** Museum reads `X-Auth-Access-Token`, then falls back to `?accessToken=` when the header is empty (`server/pkg/utils/auth/auth.go:111`). The web app uses the query form for legacy downloads. **[ran]**
2. **Large files do not pass through museum.** Uploads go from the browser to storage using presigned URLs, and v3 downloads return a storage URL as JSON. **[ran]** Museum caps request bodies at 4 MiB (`server/pkg/middleware/request_body.go`). albumgate will still stream, but it carries little traffic.
3. **`ENTE_API_ORIGIN` is one value for every web app in the container** (`web/Dockerfile`). Pointing it at albumgate also moves the private Photos web app on port 3000. See section 6.
4. **"Allow joining" outlives the gate.** A person who joins becomes an account member, so removing their email later has no effect. Joining is off by default on new links. **[ran]**
5. **"Join" and "file" links are limited on self-hosted Ente.** The join button's web fallback goes to `photos.ente.com` (`join-public-album-redirect.ts`), and the albums app has no `/file` page.
6. **Museum allows any origin with credentials** (`cors()` in `main.go`). **[ran]** albumgate must do its own origin check.
7. **Other headers exist:** `X-Auth-Link-Device-Token`, `X-Anon-User-Token`, and `X-Anon-User-ID`.
8. **No websockets or server-sent events** were found in the albums app or shared web packages.

### How museum parses odd requests **[ran]**

| Request | Museum answers | Consequence |
|---|---|---|
| `/public-collection%2finfo`, `/%70ublic-collection/info` | 200 | Must classify the decoded path |
| `//`, `..`, `%2e%2e`, different letter case, `;x` | 404 | Refuse |
| Trailing slash | 301 without the `/api` prefix | Refuse on gated routes; send `X-Forwarded-Prefix` elsewhere |
| Two token headers | First one wins | Refuse if the values differ |
| Empty header plus query token | Query is used | Inspect both places |
| Lower-case token | 401 | Tokens are case-sensitive |

### The design works on real Ente **[ran]**

A throwaway proxy put the albums app at `/` and museum at `/api` on one origin.

- No cookie: `info` got 403 and no album data was served.
- With a cookie: the album opened and the photo decrypted at its full 1600 px width.
- The fragment survived leaving the origin and coming back, using `sessionStorage`.
- A guest upload succeeded through the gate.
- Removing the cookie blocked the next request. The thumbnail already cached in that browser stayed visible.
- The Photos app also worked with an API address ending in `/api`.

Not run yet: password-protected links, multipart uploads, Safari and Firefox. They are in the test plan.

## 2. Architecture

```
browser ── https://photos.example.com ──> albumgate ──┬─ /            > web:3002 (albums app)
   │                                                  ├─ /api/...     > museum:8080
   │                                                  └─ /_gate/...   sign-in, admin, health
   └──── presigned, short-lived URLs ───> object storage
```

The API is the security boundary. The album page itself is public Ente code with no album data, so gating it is for a clear sign-in screen.

### Rules for `/api`, in order

1. Decode the path once. Refuse encoded slashes, backslashes, NUL, `//`, `.` and `..` segments.
2. Collect every link token from headers and query. Refuse if there are two different values.
3. If the path is under `/public-collection`, `/file-link` or `/public-memory`: it must match a known method and route, else 404. Then apply the link policy.
4. If the path is `/photobook`, `/spaces` or `/space/public`: refuse.
5. If **any other** request carries a link token, apply the link policy too. This covers `join-link` and protects against public routes Ente adds later.
6. Everything else is the account API: pass through, or refuse when `account_api: deny`.

Letter case is compared exactly for forwarding, and a case-insensitive match on a gated prefix is refused.

**Link policy:** hash the token, find the link, check enabled and expiry, load the session, check the email. Every step reads the database on every request, so changes apply at once. Refusals look the same whether or not the album exists.

- Unregistered link with `deny`: same refusal as a private album.
- Unregistered link with `allow`: forwarded without sign-in.
- Requests with an `Origin` other than the public URL are refused on gated routes.

Before forwarding, albumgate removes its own cookie and any client-supplied forwarding headers. It then sets a correct client address, because Ente's rate limits and device limits depend on it. `trusted_proxies` names the tunnel or proxy in front.

### Sign-in

- The page keeps the full link in `sessionStorage` and restores it afterwards. The server never receives a return address, so there is no open redirect to protect.
- **Email code:** 6 digits (12 for people allowed only through a `*@domain` rule, because anyone can invent addresses there and collect guesses), 10 minutes, single use, 5 attempts, limits per email and per IP. Codes stay in memory only. A code is sent only to an address that is allowed somewhere, but the page always says the same thing.
- **Passkeys** (added in milestone 4): offered after a code, so that later visits need no email. A passkey cannot prove an email address, so the first visit still needs a code or a provider. Adding one, and using the admin page, needs a sign-in from the last 24 hours.
- **OIDC** (optional): authorization code with PKCE, `state` and `nonce`, held in a short-lived `HttpOnly` cookie. `email_verified` must be true. Microsoft Entra often omits that claim, so it needs an explicit per-provider `trust_email` setting.
- **Session:** random 256-bit ID in a `__Host-` cookie (`HttpOnly`, `Secure`, `SameSite=Lax`), stored only as a hash. No signing key is needed.

### Technology

Go, standard library first: `net/http`, `httputil.ReverseProxy`, `html/template`, and `http.CrossOriginProtection` for CSRF. Four dependencies: `modernc.org/sqlite` (no C code, so easy arm64 builds), `coreos/go-oidc`, `golang.org/x/oauth2`, `go-webauthn/webauthn`. Configuration is environment variables only, with `_FILE` variants for secrets. YAML is left out because env vars cover it.

## 3. Data model (SQLite)

| Table | Columns |
|---|---|
| `links` | id, token_hash (unique), label, enabled, expires_at, created_at |
| `link_rules` | link_id, value (`ann@x.com` or `*@x.com`) |
| `sessions` | id_hash, email, created_at, expires_at |
| `passkeys` | id, email, handle, data, created_at |
| `access_log` | at, link_id, email, action (`open`, `refused`, `sign_in`), ip |

The log records one `open` per visit (on `info`), not one per photo.

Album tokens are 10 characters, roughly 50 bits. SHA-256 keeps them out of plain sight, but someone who steals the database could recover them with a GPU. They would still need the `#KEY` part and an approved sign-in.

## 4. Threat model

**Protects against:** forwarded or leaked links, guessed tokens, people removed from the list, and crafted requests that try to skip the check.

**Does not protect against:**

- an approved person saving or re-sharing photos, or viewing what their browser already cached;
- presigned storage URLs, which work for anyone until they expire;
- someone who already joined the album with an Ente account;
- museum being reachable another way;
- a compromised server, email account or identity provider.

**Fragment handling:** the admin page removes the `#KEY` part in the browser before sending. The CLI reads the link from a prompt by default, because a link passed as an argument is saved in shell history.

**Shared host names:** cookies ignore ports, so storage on another port of the same host receives albumgate's cookie. This is documented, and state-changing forms reject requests from other ports.

## 5. Tests

- **Unit:** route classifier, token extraction, policy, sessions, codes, OIDC with a fake provider. Go fuzzing on the classifier.
- **Bypass suite:** every row of the parsing table, every public route without a session, a session for link A used on link B, mismatched tokens, `Connection:` header stripping, foreign origins.
- **Integration:** real Ente, Mailpit and a mock OIDC provider in Compose. Links are created by driving the Photos app with Playwright, modelled on Ente's own `web/apps/photos/e2e/share.spec.ts`. This took about 10 seconds in the trial.
- **Browser:** refused visitor, approved visitor with decrypted photo, instant removal, guest upload (including multipart), password-protected link. Chromium and WebKit.
- **Ente drift check:** a weekly CI job runs the suite against the newest Ente images and compares museum's public routes with our list. It fails when a new one appears.

CI runs these groups as parallel jobs.

## 6. Install effects

- `ENTE_API_ORIGIN` becomes `https://<public-host>/api`. `apps.public-albums` and existing links stay the same when the host name does not change.
- Museum's port must be closed to the public. Compose's `8080:8080` also exposes it to the local network, so the docs bind it to a private address.
- **Private Photos web app:** either leave `account_api: allow`, or run a second Ente web container that points straight at museum. That container used about 9 MiB of RAM in the trial. The second option lets the public address refuse all account routes.

**Tailscale Funnel layout** (443 albums, 8443 museum, 10000 storage; mobile apps on the private address):

| Funnel port | Before | After |
|---|---|---|
| 443 | web:3002 | albumgate |
| 8443 | museum:8080 | off |
| 10000 | storage | unchanged |

Mobile apps keep their private address. Recommended here: `account_api: deny` plus the second web container.

**`selftest`** checks that an unauthenticated public request is refused, then probes the public host for museum on common ports and on any address given with `--probe`. It uses public DNS, because a machine on the tailnet would otherwise test the private route. A pass means "no bypass found", not proof, so the docs add a manual check from mobile data.

## 7. Milestones

1. Research and plan (this document).
2. Gate core: proxy, classifier, CLI, email codes, sessions, bypass suite, **and the real-Ente browser tests**. These move here from later because they catch the costliest mistakes.
3. OIDC.
4. Admin page, access log and passkeys.
5. Image, CI publishing, `selftest`, guides.
6. Attacker-style review, fixes, v0.1.0.

**Left out of v0.1.0:** hosting the embed, share (Locker) and memories pages. Their API routes are still gated, so those links do not open through albumgate instead of leaking. Each needs its own host name.
