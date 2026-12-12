## Why

The gateway federates to exactly one OpenID Connect identity provider per deployment
(`IDP_ISSUER`). Organisations that serve several user populations (a workforce directory
plus a customer-identity provider, or several tenants' directories) have to run one gateway
per provider. The single-provider generalisation (OIDC discovery, `IDP_*` settings) has
landed; the remaining gap is letting one gateway front several providers side by side while
keeping the property the threat model relies on: every token is verified against exactly one
pinned issuer and its keys.

## What Changes

- A provider registry: several OIDC identity providers configured side by side, each with its
  own id, issuer, client, secret reference, scopes, PKCE toggle, roles claim path and display
  name. Providers come from a file (`IDP_PROVIDERS_FILE`, YAML or JSON). The existing `IDP_*`
  environment variables remain and define one implicit provider with id `default`; setting
  both spellings is a startup error, as are duplicate provider ids and duplicate issuers.
- `/authorize` accepts an optional opaque `idp` hint (a configured provider id, never a URL).
  With several providers and no hint, the gateway shows a minimal chooser page. An unknown or
  disabled id is refused; there is no silent fallback and no domain-based routing. With one
  provider configured, behaviour is unchanged and no chooser is shown.
- The chosen provider id is bound into the flow record, the gateway's authorization code and
  its refresh-token custody. The single `/dial/callback/idp` stays; the ID token's `iss` and
  signing keys are checked only against the bound provider's configuration. A refresh re-reads
  claims from the same provider; a refresh token bound to a provider that is no longer
  configured is refused.
- Minted tokens copy the provider's `sub` bare, exactly as today, so a user's identity stays
  the one Core sees and per-user state (stored toolset credentials, authorization) is shared
  with the DIAL Chat path. A provider may opt in to a `sub_prefix`; that makes its users
  gateway-only identities and is documented as such. No cross-provider account linking is
  performed, and operators are responsible for keeping `sub` spaces disjoint across providers
  that Core also fronts.
- The IdP-facing OAuth2 client mechanics (authorization request with PKCE, code exchange,
  refresh grant, per-provider async client) move to Authlib. All JWT verification and the
  minting of the gateway's own tokens stay on `pyjwt`, and the existing pinned-check tests
  must pass unchanged.
- The chooser is server-rendered with no JavaScript, lists only configured providers by display
  name, reflects no request parameter, and sends `frame-ancestors 'none'` and a strict CSP.
- The threat model and the sign-in spec are updated for per-provider trust isolation.
- Docs: tick the stale P4 item in `docs/production-roadmap.md`, document the new configuration
  in `docs/gateway-configuration.md`.

## Capabilities

### New Capabilities

- `idp-federation`: the provider registry, provider selection, the chooser page, per-provider
  binding of flow state, codes and refresh custody, and the optional subject prefix.

### Modified Capabilities

None. The existing `mcp-signin` requirements that speak of "the identity provider" and "the
configured issuer" stay as written; the new capability states that, for a multi-provider
deployment, each of them applies to the flow's bound provider, and that a single-provider
deployment is unchanged.

## Impact

- Code: `gateway/settings.py` (provider registry and validation), `gateway/idp.py`
  (per-provider client on Authlib; verification stays on `pyjwt`), `gateway/authorize.py`,
  `gateway/flow.py`, `gateway/state.py`, `gateway/codes.py`, `gateway/token.py`,
  `gateway/custody.py`, `gateway/federation.py`, `gateway/pages.py` (chooser), `gateway/audit.py`.
- Dependency: Authlib added to `pyproject.toml` and `uv.lock`; audit with `make audit`.
- Tests: mocked tests for binding, mix-up rejection, `sub` namespacing and configuration
  validation; `tests/core/` gains a second throwaway Keycloak realm as a second provider.
- Docs: `docs/threat-model.md`, `docs/gateway-configuration.md`, `docs/production-roadmap.md`.
- No Dial Core configuration change is assumed; the design verifies how Core keys user data
  by `sub`; the design records that it keys per-user state by the bare `sub`. **Not breaking** for a single-provider deployment.
