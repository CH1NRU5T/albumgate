# albumgate

Access control for self-hosted Ente share links: you choose which email addresses may open each public album link.

**Status: v0.1.0, the first release.** It has been tested against real Ente in Docker, but not yet by many people on their own servers.

albumgate is not affiliated with Ente.

## What it does

You share an album in Ente as usual, then tell albumgate who may open the link. A visitor enters their email address, gets a code by email, and sees the album. Next time, a saved passkey (fingerprint, face or screen lock) is enough. Anyone else is refused before any album data is sent.

- Works with an unmodified Ente server.
- Removing someone takes effect on their next request.
- The album key, the part of the link after `#`, stays in the visitor's browser.
- Runs as one small container on amd64 and arm64, using about 12 MB of memory in our tests.

It cannot stop an approved person from saving or passing on photos. [SECURITY.md](SECURITY.md) lists what it does and does not protect.

## How it works

```
browser ── https://photos.example.com ──> albumgate ──┬─ /          > Ente's albums app
   │                                                  ├─ /api/...   > Ente's server (museum)
   │                                                  └─ /_gate/... > sign-in and admin pages
   └──── short-lived photo addresses ───> photo storage
```

Every request for album data is checked against your list. **Museum must not be publicly reachable any other way**, or visitors could go around albumgate.

## Install

You need a working Ente install with Docker Compose 2.30 or newer, album links that already work from outside your home, and a mail account that can send codes.

1. In the folder with Ente's `compose.yaml`, save [compose.override.yaml](examples/compose.override.yaml), and save [env.example](examples/env.example) as `.env`. If you already have either file, merge them by hand.
2. Fill in `.env`. For Gmail, follow [Sign-in codes with Gmail](docs/guides/sign-in.md).
3. Start it:

   ```sh
   docker compose up -d
   ```

4. Send your public address to albumgate, on port 8000 of this machine: [Tailscale Funnel](docs/guides/tailscale-funnel.md), [Cloudflare Tunnel](docs/guides/cloudflare-tunnel.md), or [Caddy or Traefik](docs/guides/reverse-proxy.md). Remove the old public address of museum.
5. Check that nobody can go around it:

   ```sh
   docker compose exec albumgate /albumgate selftest --probe museum.example.com
   ```

   Give your old museum address after `--probe`, and repeat `--probe` with your home's public IP address. The check looks names up through public DNS servers (1.1.1.1 and 8.8.8.8).
6. Open `<your public address>/_gate/admin`, sign in, and paste each album link you want to share.

Links you have not added are refused. Existing links keep working once added, as long as your public address stays the same.

**Phone apps:** museum's old address stops working from other machines. In the apps, use `<your public address>/api` as the server. This is untested with the phone apps; the Photos web app works this way. The [Tailscale guide](docs/guides/tailscale-funnel.md) keeps the phone apps on a private address instead.

## Command line

```sh
docker compose exec albumgate /albumgate link add --label "Goa trip" --allow ann@example.com
docker compose exec albumgate /albumgate link list
docker compose exec albumgate /albumgate link deny 1 ann@example.com
```

`link add` asks for the share link, which keeps the album key out of your shell history.

## More

- [Settings](docs/settings.md)
- [Sign-in with Gmail codes, Google or another provider](docs/guides/sign-in.md)
- [Upgrades, backups and problems](docs/guides/maintenance.md)
- [Design and research notes](docs/PLAN.md)

## Development

```sh
go test ./...        # unit tests
test/e2e/run.sh      # real Ente in Docker, driven by Chromium and WebKit
```

Licence: [AGPL-3.0](LICENSE).
