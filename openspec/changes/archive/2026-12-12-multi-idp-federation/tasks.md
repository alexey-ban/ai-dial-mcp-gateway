## 1. Provider registry and configuration

- [x] 1.1 Add `ProviderConfig` and `ProviderRegistry`; build the `default` provider from the legacy `IDP_*` settings
- [x] 1.2 Load `IDP_PROVIDERS_FILE` (JSON) with validation: unique ids and issuers, file-reference secrets only, both spellings refused
- [x] 1.3 Per-provider settings: scopes, PKCE toggle, roles claim path, display name, optional `sub_prefix`
- [x] 1.4 Mocked tests for config validation and the legacy mapping

## 2. Per-provider client (Authlib deferred)

- [x] 2.1 Build one `IdentityProviderClient` per provider from a per-provider settings view; Authlib is not adopted
- [x] 2.2 Existing `tests/test_idp.py`, `tests/test_federation.py` pass unchanged

## 3. Provider binding

- [x] 3.1 Record the provider id on the flow record and in the gateway code bindings
- [x] 3.2 Carry the provider id as a signed member of the refresh token (absent means `default`); an unknown or disabled id refuses refresh
- [x] 3.3 Callback and refresh resolve the client from the bound id; verify `iss`/JWKS only against it
- [x] 3.4 Apply optional `sub_prefix` at mint and refresh
- [x] 3.5 Add the provider id to audit records
- [x] 3.6 Mocked tests: mix-up rejection, refresh binding, removed provider, bare and prefixed `sub`

## 4. Selection and chooser

- [x] 4.1 `/authorize` accepts opaque `idp`; unknown or disabled id refused with no fallback
- [x] 4.2 Chooser page: server-rendered, no JS, display names only, nothing reflected, `frame-ancestors 'none'` and strict CSP
- [x] 4.3 Single-provider path unchanged (no chooser)
- [x] 4.4 Mocked tests for hint, chooser content, headers and reflection

## 5. Core stack tests

- [x] 5.1 Add a second throwaway Keycloak realm with fake-credential markers; passes `scripts/check_publication_leaks.py`
- [x] 5.2 `@pytest.mark.core` end-to-end sign-in through each provider; Core accepts both gateway tokens as distinct users
- [x] 5.3 Confirm against Core how per-user state is keyed by `sub`; record the result in the design

## 6. Docs and checks

- [x] 6.1 Update `docs/threat-model.md` (per-provider trust isolation, mix-up, chooser, sub collision)
- [x] 6.2 Document the providers file in `docs/gateway-configuration.md` and `.env.example`
- [x] 6.3 Tick P4 in `docs/production-roadmap.md`
- [x] 6.4 `make all`, `uv run mypy`, `uv run bandit -r gateway`, `gitleaks detect`, leak check

## 7. Environment-variable provider entries

- [x] 7.1 A settings source reads `IDP_PROVIDERS_<ID>_<FIELD>` and inline `IDP_PROVIDERS` (environment over env file); startup refuses mixing with the file or the legacy settings
- [x] 7.2 Registry builds from env entries through the same validation pipeline, ordered by id
- [x] 7.3 Mocked tests (env, env file, inline JSON, conflicts, blank values) and a core-stack check that the gateway starts from env entries
- [x] 7.4 Document in `docs/gateway-configuration.md` and `.env.example`
- [x] 7.5 Single-underscore spelling `IDP_PROVIDERS_<ID>_<FIELD>` (field matched against the known names) replaces the doubled one; the providers file also accepts `providers` as an object keyed by id

## 8. Review hardening

- [x] 8.1 Key approved-client records by the minted subject, and read roles at each provider's `roles_source_path`
- [x] 8.2 Enforce `sub_prefix` rules (alphabet, distinct, none starts another, disabled providers included) and refuse a bare provider's prefixed `sub` at sign-in, issuance and refresh
- [x] 8.3 Compare issuers after normalising spelling; refuse a bad issuer port naming the provider
- [x] 8.4 Environment over env file member by member; refuse case-colliding inline ids; the entry key is the id; the entries field's alias cannot be set by accident
- [x] 8.5 Audit chooser choices (`idp_chosen`, `idp_choice_refused`) and record the RFC 9207 `iss` check as an accepted residual
