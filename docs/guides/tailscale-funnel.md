# Tailscale Funnel

This guide fits an Ente server, such as a Raspberry Pi, that is public through Funnel while the phone apps use its private Tailscale address. Replace these placeholders:

- `myhost.mytailnet.ts.net`: your Funnel host name
- `100.x.y.z`: the server's private Tailscale address, shown by `tailscale ip -4`

| Funnel port | Before | After |
|---|---|---|
| 443 | albums app (port 3002) | albumgate (port 8000) |
| 8443 | museum (port 8080) | off |
| 10000 | photo storage | unchanged |

The phone apps keep `http://100.x.y.z:8080`. `museum.yaml` does not change, so existing links keep the same address.

## Steps

1. In the folder with Ente's `compose.yaml`, save [compose.override.tailscale.yaml](../../examples/compose.override.tailscale.yaml) as `compose.override.yaml`. It adds albumgate and a second web container, so that your own Photos app talks to museum privately.

2. Save [env.example](../../examples/env.example) as `.env`, fill it in, and set:

   ```sh
   ALBUMGATE_PUBLIC_URL=https://myhost.mytailnet.ts.net
   ALBUMGATE_ACCOUNT_API=deny
   ENTE_PRIVATE_API=http://100.x.y.z:8080
   ```

   `deny` means the public address serves only share links, not Ente logins.

3. If Ente's `compose.yaml` sets `ENTE_API_ORIGIN` under `web`, leave it: the new file overrides it. Start everything:

   ```sh
   docker compose up -d
   ```

4. Point Funnel at albumgate and close museum's public port:

   ```sh
   tailscale funnel --bg --https=443 http://127.0.0.1:8000
   tailscale funnel --https=8443 off
   tailscale funnel status
   ```

   The status should show port 443 going to `127.0.0.1:8000`, port 10000 unchanged, and no 8443.

5. Check that nobody can go around it:

   ```sh
   docker compose exec albumgate /albumgate selftest --probe https://myhost.mytailnet.ts.net:8443
   ```

6. Open `https://myhost.mytailnet.ts.net/_gate/admin`, sign in, and add each existing album link.

7. On a phone with Wi-Fi and Tailscale off, open an album link. You should see the sign-in page.

If someone who opened an album before the change sees it fail to load, they should reload the page. Their browser may have kept the old museum address.

## Your home network

Port 8080 stays open to your home network and your tailnet, because the phone apps need it. Someone there who already has a link could open it without signing in. It is not open to the internet, unless your router forwards the port or your server has a public IPv6 address without a firewall. To check, repeat step 5 with `--probe` and your home's public address.

## Going back

```sh
tailscale funnel --bg --https=443 http://127.0.0.1:3002
tailscale funnel --bg --https=8443 http://127.0.0.1:8080
```

Then remove `compose.override.yaml` and run `docker compose up -d --remove-orphans`. Every link is then open to anyone who has it.
