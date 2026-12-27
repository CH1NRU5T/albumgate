# Settings

albumgate reads environment variables, which the example install keeps in `.env`. After a change, run `docker compose up -d`.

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

If a password contains `$`, put it in single quotes in `.env`.
