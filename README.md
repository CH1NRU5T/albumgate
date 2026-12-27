# albumgate

Access control for self-hosted Ente share links: you choose which email addresses may open each public album link.

**Status: in development, not ready for real use.** Working today: the gate, sign-in, the admin page, the access log and the command line. Next: a published image and setup guides. See [docs/PLAN.md](docs/PLAN.md).

albumgate is not affiliated with Ente.

## Signing in

A visitor types their email address and gets a 6-digit code. They can then save a passkey, so that next time a fingerprint, face or screen lock is enough. This needs only a mail account that can send the codes.

Signing in through Google or another identity provider is optional.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `ALBUMGATE_PUBLIC_URL` | required | The address visitors use, such as `https://photos.example.com` |
| `ALBUMGATE_SMTP_HOST`, `_PORT`, `_USER`, `_PASSWORD`, `_FROM` | port `587` | Mail server and sender address for sign-in codes |
| `ALBUMGATE_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET` | none | Identity provider, such as `https://accounts.google.com` |
| `ALBUMGATE_OIDC_NAME` | from the issuer | Text on the "Continue with" button |
| `ALBUMGATE_OIDC_TRUST_EMAIL` | `no` | `yes` accepts emails from a provider that does not say whether they are verified. Only use it for a provider where you control the accounts |
| `ALBUMGATE_ADMIN_EMAILS` | none | Who may use the admin page at `<public URL>/_gate/admin`, separated by commas. Without it, there is no admin page |
| `ALBUMGATE_LOG_DAYS` | `90` | How long the access log is kept. `0` turns it off |
| `ALBUMGATE_UNREGISTERED_LINKS` | `deny` | `allow` leaves links you have not added open to anyone |
| `ALBUMGATE_ACCOUNT_API` | `allow` | `deny` serves only share links under `/api`, not Ente logins and sync |
| `ALBUMGATE_TRUSTED_PROXIES` | none | Addresses of the proxy or tunnel in front, such as `172.16.0.0/12`. Without it, all visitors share one rate limit |
| `ALBUMGATE_SESSION_DAYS` | `30` | How long a sign-in lasts |
| `ALBUMGATE_WEB_URL`, `ALBUMGATE_MUSEUM_URL` | `http://web:3002`, `http://museum:8080` | Ente's containers |

Set up mail, an identity provider, or both. Secrets can come from a file instead: `ALBUMGATE_SMTP_PASSWORD_FILE`, `ALBUMGATE_OIDC_CLIENT_SECRET_FILE`. At the provider, register the redirect address `<public URL>/_gate/oidc/callback`.

Ente's web container needs `ENTE_API_ORIGIN=<public URL>/api`. Museum must not be publicly reachable any other way, or the gate can be bypassed.

## Managing links

Use the admin page, or the command line:

```sh
docker compose exec albumgate /albumgate link add --label "Goa trip" --allow ann@example.com
docker compose exec albumgate /albumgate link list
docker compose exec albumgate /albumgate link deny 1 ann@example.com
```

`link add` asks for the share link. The part after `#` is the album key; albumgate ignores it and never stores it.

## Tests

```sh
go test ./...        # unit tests
test/e2e/run.sh      # real Ente in Docker, driven by Chromium and WebKit
```

Licence: [AGPL-3.0](LICENSE).
