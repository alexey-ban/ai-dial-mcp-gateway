# Design

## Context

The gateway builds one `IdentityProviderClient` from `Settings` (`gateway/idp.py`). Discovery,
JWKS, code exchange, refresh and id-token verification all read that single configuration, and
`Settings` validates one issuer, one secret and one PKCE toggle. The flow record
(`gateway/state.py`), the gateway code (`gateway/codes.py`) and the refresh custody
(`gateway/custody.py`) carry the verified subject but no provider identity. The approved-client
registry is keyed by (subject, client id). Core keys per-user state (stored toolset
credentials, authorization, roles) by the bare `sub` of whichever token it validates, and the
gateway copies the user's real `sub` so the gateway path and the Chat path see one user.
See proposal.md for motivation.

## Goals / Non-Goals

**Goals:**
- Several OIDC providers side by side, each verified only against its own issuer and keys.
- Zero behaviour change for a single-provider deployment.
- Preserve Core's view of the user: `sub` stays bare unless a provider opts in to a prefix.

**Non-Goals:**
- SAML, API keys, mTLS or any non-OIDC method.
- Domain-based routing, cross-provider account linking, or a runtime admin API for providers.
- Opaque-token (userinfo) providers and the MCP conformance suite (separate backlog).

## Decisions

1. **A `ProviderRegistry` of per-provider clients.** `IdentityProviderClient` is parameterised
   by a `ProviderConfig` (a validated slice of settings) rather than the whole `Settings`.
   The registry maps id to client and is built once at startup. Alternative: keep one client
   and swap its settings per request; rejected, because shared discovery and JWKS caches
   would cross provider boundaries.
2. **Providers file plus legacy mapping.** `IDP_PROVIDERS_FILE` (YAML or JSON) lists entries;
   the existing `IDP_*` variables synthesise one `default` entry. Both set is a startup error.
   Secrets are file references only. Alternative: numbered env vars; rejected as unwieldy
   for per-provider claim paths.
3. **Provider id bound into the flow, the code and the refresh token.** The provider id is
   stored on the flow record, copied into the gateway code's bindings, and carried as a signed
   member of the refresh token (omitted for the `default` provider, so single-provider tokens
   keep their shape). Callback and refresh resolve the client from that id, so a mix-up cannot
   pick another provider's keys. A token without the member resolves to `default`; an id the
   registry no longer serves refuses the refresh.
4. **Authlib for the OAuth2 client leg only.** Authlib's async httpx client builds the
   authorization request (PKCE S256) and performs the code and refresh grants. All JWT work
   stays on `pyjwt`, including the pinned algorithm, `kid` selection, exact `iss` pin and the
   gateway's own RS256 minting, so spec-pinned checks stay in one place and the existing
   tests run unchanged. `authlib.jose` is not used (its deprecation toward `joserfc` is to be
   confirmed when the dependency is added). Alternative: keep hand-rolled httpx; rejected by
   the maintainers' decision to adopt a maintained client library.
5. **Chooser as a pending-flow step.** `/authorize` validates the request and allocates the
   flow as today, then either redirects (hint or single provider) or renders the chooser whose
   choices are `POST`s carrying the flow id and an opaque provider id. Nothing from the
   original query is reflected. Headers: `frame-ancestors 'none'`, CSP `default-src 'none'`
   with only the form action allowed.
4b. **Subject.** `sub` is copied bare. An optional `sub_prefix` per provider is applied at
   mint time and at refresh, and is part of the custody binding so it cannot drift.
5b. **Specs.** The new `idp-federation` capability states the per-provider scoping rule once,
   instead of editing every long `mcp-signin` requirement; the existing requirements stay
   valid because a single-provider deployment is the degenerate case.

## Risks / Trade-offs

- [Cross-provider `sub` collision merges two people in Core] → documented operator duty; the
  optional prefix isolates providers Core does not front; no linking is ever performed.
- [Authlib defaults looser than the pinned behaviour] → Authlib does not verify id tokens
  here; the swap is covered by unchanged mocked tests plus new binding and mix-up tests.
- [Provider-id confusion at callback] → id bound in the flow record, the code and the signed refresh token; verified
  against the bound provider's issuer only.
- [Chooser abuse (framing, reflection, open redirect)] → fixed headers, no reflected input,
  choices are opaque ids resolved server-side.
- [Larger blast radius from a misconfigured provider entry] → startup validation: unique ids
  and issuers, secret file readable, issuer rules as today.

## Migration Plan

Single-provider deployments change nothing. Operators adopting several providers add a
providers file and remove the `IDP_*` variables. Refresh tokens issued before upgrade carry
no provider id and resolve to `default`. Rollback: remove the file and restore `IDP_*`;
tokens bound to other providers then fail refresh and users sign in again.

## Open Questions

- Whether the audit trail records the provider id as a field (expected: yes, non-credential).
- Exact Authlib version pin once `make audit` is run.
