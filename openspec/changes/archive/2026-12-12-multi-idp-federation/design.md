# Design

## Context

The gateway builds one `IdentityProviderClient` from `Settings` (`gateway/idp.py`). Discovery,
JWKS, code exchange, refresh and id-token verification all read that single configuration, and
`Settings` validates one issuer, one secret and one PKCE toggle. The flow record
(`gateway/state.py`), the gateway code (`gateway/codes.py`) and the refresh custody
(`gateway/custody.py`) carry the verified subject but no provider identity. The approved-client
registry is keyed by (minted subject, client id). Core keys per-user state (stored toolset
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
2. **Providers file, env entries, plus legacy mapping.** `IDP_PROVIDERS_FILE` (JSON) lists
   entries, as a list or as an object keyed by id; the existing `IDP_*` variables synthesise one `default` entry. The same entries can
   come from `IDP_PROVIDERS_<ID>_<FIELD>` variables (the field is recognised as the longest known
   field name at the end of the variable, so ids may contain underscores and no doubled
   separator is needed) or one inline `IDP_PROVIDERS` JSON object, read by a small settings source that merges the process environment over the env
   file. pydantic-settings' own nested parsing was rejected: it fails on the blank values
   compose passes for unset settings and ignores nested keys in the env file once the field
   is marked not to decode. All spellings feed one validation pipeline; env entries are
   listed in alphabetical order of id, the file keeps its own order, and using more than one
   source is a startup error. Secrets are file references only.
3. **Provider id bound into the flow, the code and the refresh token.** The provider id is
   stored on the flow record, copied into the gateway code's bindings, and carried as a signed
   member of the refresh token (omitted for the `default` provider, so single-provider tokens
   keep their shape). Callback and refresh resolve the client from that id, so a mix-up cannot
   pick another provider's keys. A token without the member resolves to `default`; an id the
   registry no longer serves refuses the refresh.
4. **Authlib deferred.** The token calls enforce a capped streaming read of the provider's
   answer, no redirects, and a fixed error vocabulary. Authlib's token fetch reads the whole
   response, so adopting it as the transport would loosen those, and using it only to build
   request bodies adds a dependency for little. The existing client is parameterised per
   provider instead; all JWT work stays on `pyjwt`. Revisit if a feature (for example SAML)
   needs the library.
5. **Chooser as a pending-flow step.** `/authorize` validates the request and allocates the
   flow as today, then either redirects (hint or single provider) or renders the chooser. Each
   choice is a plain link (`GET`) carrying the flow id and an opaque provider id, because the
   page family's `form-action 'self'` stops a browser following a form's redirect to the
   provider. Nothing from the original query is reflected. Headers: `frame-ancestors 'none'`,
   `default-src 'none'` and a style hash. The choice binds the flow once; a second choice
   lands on the expired-flow page.
6. **Subject.** `sub` is copied bare. An optional `sub_prefix` per provider is applied at
   mint time and at refresh, and is part of the custody binding so it cannot drift.
7. **Specs.** The new `idp-federation` capability states the per-provider scoping rule once,
   instead of editing every long `mcp-signin` requirement; the existing requirements stay
   valid because a single-provider deployment is the degenerate case.

## Risks / Trade-offs

- [Cross-provider `sub` collision merges two people in Core] → documented operator duty; the
  optional prefix isolates providers Core does not front; no linking is ever performed.
- [Provider-id confusion at callback] → id bound in the flow record, the code and the signed refresh token; verified
  against the bound provider's issuer only.
- [Chooser abuse (framing, reflection, open redirect)] → fixed headers, no reflected input,
  choices are opaque ids resolved server-side.
- [The callback does not check the RFC 9207 `iss` response parameter, so a mix-up is stopped
  by the flow's bound provider and the identity token's issuer pin rather than by a
  parameter check] -> accepted residual, recorded in the threat model; revisit with the next
  authorization-server hardening change.
- [Larger blast radius from a misconfigured provider entry] → startup validation: unique ids
  and issuers, secret file readable, issuer rules as today.

## Migration Plan

Single-provider deployments change nothing. Operators adopting several providers add a
providers file and remove the `IDP_*` variables. Refresh tokens issued before upgrade carry
no provider id and resolve to `default`. Rollback: remove the file and restore `IDP_*`;
tokens bound to other providers then fail refresh and users sign in again.

## Verified against a real Core

Core keys a stored toolset credential by the caller's `sub`: after a sign-in through a second
identity provider, Core reports a user-level credential for that provider's user and leaves
the first provider's user unchanged (`tests/core/test_signin.py`, the credential-isolation
test). So copying `sub` bare keeps the gateway path and Core's own path on one identity, and
a `sub` shared by two providers would share a credential.

## Open Questions

None.
