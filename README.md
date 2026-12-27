# albumgate

Access control for self-hosted Ente share links: you choose which email addresses may open each public album link.

**Status: in development, not ready for real use.** Working today: the gate, sign-in with an emailed code, and the command line. Next: Google/OIDC sign-in, an admin page, a published image and setup guides. See [docs/PLAN.md](docs/PLAN.md).

albumgate is not affiliated with Ente.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `ALBUMGATE_PUBLIC_URL` | required | The address visitors use, such as `https://photos.example.com` |
| `ALBUMGATE_SMTP_HOST`, `_PORT`, `_USER`, `_PASSWORD` | port `587` | Mail server for sign-in codes. `_PASSWORD_FILE` reads the password from a file |
| `ALBUMGATE_SMTP_FROM` | required | Sender address |
| `ALBUMGATE_UNREGISTERED_LINKS` | `deny` | `allow` leaves links you have not added open to anyone |
| `ALBUMGATE_ACCOUNT_API` | `allow` | `deny` serves only share links under `/api`, not Ente logins and sync |
| `ALBUMGATE_TRUSTED_PROXIES` | none | Addresses of the proxy or tunnel in front, such as `172.16.0.0/12`. Without it, all visitors share one rate limit |
| `ALBUMGATE_SESSION_DAYS` | `30` | How long a sign-in lasts |
| `ALBUMGATE_WEB_URL`, `ALBUMGATE_MUSEUM_URL` | `http://web:3002`, `http://museum:8080` | Ente's containers |

Ente's web container needs `ENTE_API_ORIGIN=<public URL>/api`. Museum must not be publicly reachable any other way, or the gate can be bypassed.

## Managing links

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
