# mcpo-internet-fetch

Small FastAPI service that loads a web page and returns it as plain text.
Built as an SSRF-safe companion for the Open WebUI connector **Internet**.

## Endpoints

| Route | Description |
|---|---|
| `GET /openapi.json` | Static OpenAPI 3.0.3 spec (Open WebUI cannot parse 3.1.x) |
| `GET /health` | Health check (open, no API key required) |
| `GET/POST /fetch?url=...` | Fetch a website; URL also accepted as JSON body `{"url": ...}` |

## Safety

- API key required on every endpoint except `/health` (`X-API-Key` header or `Authorization: Bearer <key>`); set via the `API_KEY` environment variable – empty means no auth (LAN-only usage)
- Only `http`/`https` targets
- Every hostname (including every redirect hop) is resolved and checked against private, loopback, link-local and reserved IP ranges
- Redirects followed up to 5 hops, re-validated on each hop
- Response truncated to 4000 characters

## Deploy (mcpo host, port 8010)

```bash
git clone https://github.com/szsifko/mcpo-internet-fetch.git /opt/mcpo-internet-fetch && cd /opt/mcpo-internet-fetch
docker build -t mcpo-internet-fetch .
docker run -d --name mcpo-internet-fetch --restart unless-stopped \
  -p 8010:8010 -e API_KEY="<your-secret-key>" \
  mcpo-internet-fetch
```

Keep port 8010 LAN-only. Behind nginx it is exposed as `https://ai.zsif.eu/mcpo/internet/`. In the Open WebUI connector "Internet" set authentication to **Bearer** with the same key.