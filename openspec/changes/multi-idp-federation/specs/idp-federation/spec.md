# Spec Delta

## Purpose

Lets one gateway federate to several OpenID Connect identity providers side by side while every
token is still verified against exactly one pinned issuer: provider configuration, selection,
the chooser, per-provider binding of sign-in state, and subject handling.

## ADDED Requirements

### Requirement: Providers are configured as a registry with one implicit default

The gateway MUST accept its identity providers as a registry of entries, each with a unique
id, issuer, client id, client-secret file reference, scopes, PKCE toggle, roles claim path and
display name. The entries come from a providers file or from environment variables, and the
existing single-provider settings MUST define one implicit provider with id `default`.

#### Scenario: Legacy settings define the default provider
- **WHEN** only the single-provider settings are configured
- **THEN** the registry holds one provider with id `default` and behaviour is identical to a deployment without a registry

#### Scenario: Both spellings are refused
- **WHEN** the single-provider settings and a providers file are both configured
- **THEN** startup fails with an error naming the conflict

#### Scenario: Providers from environment variables
- **WHEN** provider entries are given as `IDP_PROVIDERS_<ID>_<FIELD>` variables, where `<FIELD>` is one of the provider entry's field names and `<ID>` is the rest, or as one `IDP_PROVIDERS` variable holding a JSON object keyed by provider id
- **THEN** the registry holds one provider per id, validated exactly as a providers file entry is, and listed in alphabetical order of id

#### Scenario: An environment variable that names no known field is refused
- **WHEN** a variable starts with `IDP_PROVIDERS_`, is not `IDP_PROVIDERS_FILE`, and does not end in a known field name after a non-empty id
- **THEN** startup fails naming the variable, never its value

#### Scenario: The providers file may key its entries by id
- **WHEN** the providers file holds `providers` as a JSON object keyed by provider id instead of a list
- **THEN** each key is the entry's id, entries keep the file's order, and a repeated key is refused at startup

#### Scenario: Environment entries are not mixed with another source
- **WHEN** provider entries come from environment variables and a providers file is also configured, or the single-provider settings are also set
- **THEN** startup fails with an error naming the conflict

#### Scenario: Duplicate ids or issuers are refused
- **WHEN** two entries share an id or an issuer
- **THEN** startup fails naming the duplicated value

### Requirement: Provider secrets are file references only

A provider entry MUST reference its client secret by a read-only file path. An inline secret in
the providers file MUST be refused at startup, and no secret value is ever logged or audited.

#### Scenario: Inline secret refused
- **WHEN** an entry carries a literal client secret
- **THEN** startup fails and the error does not echo the value

### Requirement: Authorization requests select a provider by opaque id

`/authorize` MUST accept an optional `idp` parameter that is a configured provider id and never
a URL. An unknown or disabled id MUST be refused with an OAuth error and no redirect to any
provider. With one provider configured the parameter is optional and no chooser appears.

#### Scenario: Valid hint redirects to that provider
- **WHEN** a valid authorization request carries `idp` naming a configured provider
- **THEN** the browser is redirected to that provider's authorization endpoint

#### Scenario: Unknown hint refused without fallback
- **WHEN** the request carries an `idp` value that names no enabled provider
- **THEN** the response is an OAuth error and no provider is contacted

#### Scenario: Single provider needs no hint
- **WHEN** one provider is configured and the request has no `idp`
- **THEN** the flow proceeds to that provider with no chooser

### Requirement: A chooser page is shown when several providers exist and no hint is given

With more than one provider and no `idp` hint, the gateway MUST render a chooser that lists
the configured providers by display name. The page MUST be server-rendered without
JavaScript, MUST reflect no request parameter, MUST send `frame-ancestors 'none'` and a strict
Content-Security-Policy, and each choice MUST carry only an opaque provider id bound to the
pending flow.

#### Scenario: Chooser lists configured providers only
- **WHEN** an authorization request without `idp` arrives and three providers are configured
- **THEN** the page lists exactly those three display names

#### Scenario: Chooser reflects nothing from the request
- **WHEN** the request carries arbitrary extra query parameters
- **THEN** none of their values appear in the page

#### Scenario: Chooser cannot be framed
- **WHEN** the chooser is served
- **THEN** the response forbids framing and carries a strict CSP

### Requirement: The chosen provider is bound to the whole sign-in

The provider chosen for a flow MUST be recorded in the flow record and carried into the
gateway's authorization code and refresh-token custody. The single provider callback MUST
verify the identity token's issuer and signing keys only against the bound provider's
configuration. Every requirement of the sign-in capability that speaks of the identity provider
or the configured issuer applies to the bound provider.

#### Scenario: Token from another provider refused
- **WHEN** a flow bound to provider A returns an identity token issued and signed by provider B
- **THEN** the sign-in is refused and no gateway code is minted

#### Scenario: Binding survives to refresh
- **WHEN** a refresh token is presented
- **THEN** claims are re-read from the provider the original sign-in was bound to

#### Scenario: Removed provider invalidates its refresh tokens
- **WHEN** a refresh token is bound to a provider id no longer in the registry
- **THEN** the refresh is refused

### Requirement: The subject is copied bare unless a provider opts in to a prefix

The minted token's `sub` MUST be the provider's `sub` unchanged, so the identity matches the
one Core sees. A provider entry MAY set a `sub_prefix`, in which case the minted `sub` is the
prefix followed by the provider's `sub`; such users are gateway-only identities. The gateway
MUST NOT link accounts across providers.

#### Scenario: Default keeps bare sub
- **WHEN** a user signs in through a provider with no prefix
- **THEN** the minted `sub` equals the identity token's `sub`

#### Scenario: Opt-in prefix applied
- **WHEN** a provider sets a prefix and a user signs in through it
- **THEN** the minted `sub` is the prefix followed by the identity token's `sub`

#### Scenario: Same person through two providers
- **WHEN** one person signs in through two providers
- **THEN** they are treated as two independent subjects and nothing is merged

### Requirement: The identity-provider client keeps its OAuth and JWT behaviour per provider

Each provider MUST be reached through its own confidential client with the PKCE toggle
governing the challenge only. Identity-token verification MUST keep the pinned algorithm,
key selection by `kid` and exact issuer pin per provider.

#### Scenario: Per-provider PKCE toggle
- **WHEN** provider A enables PKCE and provider B does not
- **THEN** A's authorization request carries a challenge and B's does not, both authenticating with their own client secret
