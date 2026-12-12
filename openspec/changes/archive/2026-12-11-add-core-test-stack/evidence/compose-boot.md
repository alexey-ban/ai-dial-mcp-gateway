# Compose-boot check

Run on a host with Docker, with the throwaway stack up (`scripts/core.sh up`) and this
repository's own stack started against it:

```
docker compose up -d --build --wait
docker compose ps
docker compose down
```

Result, as reported by the person who ran it: every service healthy.

What had to be in `.env` for the gateway to start, found while running the check:

- `DIAL_COMPOSE_NETWORK=dial-mcp-gateway-test_default`
- `IDP_ISSUER=http://keycloak:8900/realms/dial` and `IDP_BACKCHANNEL_BASE_URL=http://keycloak:8900`
- `DIAL_CORE_BASE_URL=http://core:8080`
- a generated `GATEWAY_SIGNING_KEY` and `GATEWAY_CUSTODY_KEYS` (the example file carries
  placeholders the gateway refuses), and `IDP_CLIENT_SECRET`, which `core.sh up` writes.
