# Upgrades, backups and problems

Run these commands in the folder with your `compose.yaml`.

## Upgrade

```sh
docker compose pull
docker compose up -d
docker compose exec albumgate /albumgate selftest
```

This upgrades Ente too. To upgrade only albumgate, add `albumgate` to the first two commands. Back up first.

A new Ente version may add a feature to shared albums. Until albumgate knows it, that feature is refused, not left open.

## Back up

```sh
docker compose stop albumgate
docker compose cp albumgate:/data ./albumgate-backup
docker compose start albumgate
```

Keep the copy private: it holds email addresses and the access log. The backup does not include Ente's photos or database.

## Restore

This replaces albumgate's current data with the backup.

```sh
docker compose stop albumgate
docker run --rm --volumes-from "$(docker compose ps -aq albumgate)" -v "$PWD/albumgate-backup:/backup:ro" alpine \
  sh -c 'rm -f /data/* && cp /backup/* /data/ && chown 65532:65532 /data/* && chmod 600 /data/*'
docker compose start albumgate
```

## Problems

| What you see | What to do |
|---|---|
| No code arrives | Check the spelling in the album's list, then `docker compose logs albumgate` |
| "This album is private" for someone you allowed | Check the address they signed in with, and that the link is on and not expired |
| The album page opens but never loads | Reload the page. Then check that `ENTE_API_ORIGIN` on Ente's `web` container is `<public URL>/api` |
| A photo does not load, but the album does | Check that your photo storage address is public. Photos do not pass through albumgate |
| Everyone is told to wait before trying again | Set `ALBUMGATE_TRUSTED_PROXIES`; see [Visitor addresses](reverse-proxy.md#visitor-addresses) |
| The admin page is missing | Set `ALBUMGATE_ADMIN_EMAILS` and run `docker compose up -d` |
