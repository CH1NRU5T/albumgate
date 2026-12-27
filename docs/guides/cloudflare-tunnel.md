# Cloudflare Tunnel

Your domain must already be on Cloudflare. Follow the install steps in the [README](../../README.md#install); this guide is step 4.

1. In the Cloudflare dashboard, open **Networking > Tunnels** and create a tunnel. Copy its token.
2. Add the token to `.env` as `TUNNEL_TOKEN=...`, and add this under `services:` in `compose.override.yaml`:

   ```yaml
     cloudflared:
       image: cloudflare/cloudflared
       restart: unless-stopped
       command: tunnel --no-autoupdate run
       environment:
         TUNNEL_TOKEN: ${TUNNEL_TOKEN:?set it in .env}
   ```

3. Run `docker compose up -d`.
4. In the tunnel's **Routes** tab, add a published application: your host name, with the service URL `http://albumgate:8000`.
5. Delete the public host name that pointed at museum, if you had one.

Photos go to your storage address, not through albumgate. If storage also goes through Cloudflare, its upload limit applies there (100 MB on the free plan), so larger files may fail.

If you already run `cloudflared` outside Docker, use `http://localhost:8000` as the service URL instead of steps 2 and 3.
