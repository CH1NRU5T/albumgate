# Caddy or Traefik

Follow the install steps in the [README](../../README.md#install); this guide is step 4. In both cases, delete the public site or route that pointed at museum.

## Caddy on the same machine

```
photos.example.com {
	reverse_proxy 127.0.0.1:8000
}
```

If Caddy runs in Ente's Compose project instead, use `albumgate:8000`.

## Traefik in Docker

Add this to `albumgate` in `compose.override.yaml`. Replace `websecure` and `myresolver` with the names in your Traefik setup, and make sure that Traefik shares a Docker network with albumgate.

```yaml
    labels:
      traefik.enable: "true"
      traefik.http.routers.albumgate.rule: Host(`photos.example.com`)
      traefik.http.routers.albumgate.entrypoints: websecure
      traefik.http.routers.albumgate.tls.certresolver: myresolver
      traefik.http.services.albumgate.loadbalancer.server.port: "8000"
```

## Visitor addresses

albumgate reads the visitor's address from `X-Forwarded-For`, but only from proxies listed in `ALBUMGATE_TRUSTED_PROXIES`. Check the access log after your first visit. If every visitor has the same address, add that address to the setting.
