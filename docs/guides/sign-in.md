# Signing in

Set up mail, an identity provider, or both.

## Sign-in codes with Gmail

This does not need the Google Cloud console.

1. Turn on 2-Step Verification for the Google account that will send the codes.
2. Create an app password at <https://myaccount.google.com/apppasswords>. Work or school accounts and accounts with Advanced Protection cannot create one.
3. Put it in `.env`:

   ```sh
   ALBUMGATE_SMTP_HOST=smtp.gmail.com
   ALBUMGATE_SMTP_USER=you@gmail.com
   ALBUMGATE_SMTP_PASSWORD='the app password'
   ALBUMGATE_SMTP_FROM='My albums <you@gmail.com>'
   ```

4. Run `docker compose up -d`, then sign in at `<public URL>/_gate/`. If no code arrives, look at `docker compose logs albumgate`.

An app password gives access to the whole mailbox, so a separate Google account for this is safer. Google cancels app passwords when the account's password changes.

Any other mail provider works the same way with its own host, user and password. Port 587 is the default; set `ALBUMGATE_SMTP_PORT=465` if your provider needs it.

People you list by address get a 6-digit code. People allowed only through a `*@example.com` rule get 12 digits, because anyone can make up addresses at a domain. Such a rule also lets strangers use up your mail account's daily limit, so list people by address where you can.

Codes go only to addresses that are allowed on some album or are administrators. The page says the same thing for every address, so check the spelling if someone gets no code.

## Passkeys

There is nothing to set up. After entering a code, visitors can save a passkey, and use `<public URL>/_gate/` to remove it. Passkeys belong to your host name. If the name changes, everyone needs a code again.

## Google (optional)

1. Open <https://console.developers.google.com/auth/clients> and register an application if asked.
2. Choose **Create client**, then **Web application**.
3. Add the redirect address `<public URL>/_gate/oidc/callback`.
4. Copy the client ID and secret. Google shows the secret only once.
5. Put them in `.env` and run `docker compose up -d`:

   ```sh
   ALBUMGATE_OIDC_ISSUER=https://accounts.google.com
   ALBUMGATE_OIDC_CLIENT_ID=...
   ALBUMGATE_OIDC_CLIENT_SECRET=...
   ```

A new redirect address can take from 5 minutes to a few hours to work.

## Another provider (optional)

Any provider that supports OpenID Connect works, such as Authentik or Pocket ID. Use its issuer address and the same redirect address. If sign-in fails because the provider does not say that the email is verified, read about `ALBUMGATE_OIDC_TRUST_EMAIL` in [Settings](../settings.md) first.
