"""The identity-provider registry: several OIDC providers, each pinned to its own issuer.

A deployment names its providers either through the single-provider `idp_*` settings, which
define one implicit provider with the id `default`, or through a JSON providers file listing
any number of them. Either way the result is a `ProviderRegistry`: a fixed, startup-built map
from an opaque provider id to one `IdentityProviderClient` whose configuration is that
provider's alone, so its discovery cache, key set, client secret and issuer pin never mix with
another provider's.

Validation happens here, at startup, and refuses rather than degrades: a duplicate id or
issuer, an inline secret, an unreadable or blank secret file, a partial direct-endpoint set, a
refresh window longer than the provider's declared session bound. No secret value appears in
any message.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from gateway.idp import IdentityProviderClient
from gateway.settings import Settings, _origin_of, _read_secret_file

DEFAULT_PROVIDER_ID = "default"

# A provider id is an opaque handle that travels in a query parameter and inside sealed
# state, so its alphabet is narrow: nothing that needs escaping, nothing that could pass for
# a URL.
_PROVIDER_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")

# The longest display name the chooser will render.
_DISPLAY_NAME_MAX = 64


# A subject prefix is a short literal in a narrow alphabet, so it can never be mistaken for
# markup or a separator a downstream parser treats specially.
_SUB_PREFIX = re.compile(r"[A-Za-z0-9._:-]{1,32}")

_DEFAULT_PORTS = {"http": 80, "https": 443}


class ProviderConfigError(ValueError):
    """The providers configuration is unusable; the message names the provider and field."""


class SubjectCollisionError(ValueError):
    """A provider asserted a `sub` that would mint another provider's prefixed identity."""


_UNRESERVED_ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})")


def _decode_unreserved(path: str) -> str:
    """Decode percent-escapes of unreserved characters, which name the same path."""

    def one(match: re.Match[str]) -> str:
        char = chr(int(match.group(1), 16))
        return (
            char if re.fullmatch(r"[A-Za-z0-9._~-]", char) else match.group(0).upper()
        )

    return _UNRESERVED_ESCAPE.sub(one, path)


def _issuer_key(issuer: str, provider: str) -> tuple[str, str, int | None, str]:
    """An issuer reduced to what identifies it: scheme and host lowercased (a trailing dot
    on the host dropped), a default port dropped, escapes of unreserved path characters
    decoded and no trailing slash, so two spellings of one issuer compare equal."""
    parts = urlsplit(issuer)
    scheme = parts.scheme.lower()
    try:
        port = parts.port
    except ValueError:
        raise _refuse(
            provider, "the issuer's port is not a valid port number"
        ) from None
    if port == _DEFAULT_PORTS.get(scheme):
        port = None
    host = (parts.hostname or "").lower().rstrip(".")
    return scheme, host, port, _decode_unreserved(parts.path).rstrip("/")


class _RepeatedKeyError(ValueError):
    """A JSON object in the providers file repeats a key."""


def _no_repeated_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    for key in keys:
        if keys.count(key) > 1:
            message = f"the key {key!r} is repeated"
            raise _RepeatedKeyError(message)
    return dict(pairs)


class ProviderConfig(BaseModel):
    """One provider's entry in the providers file."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    issuer: str
    client_id: str = Field(min_length=1)
    # The secret is delivered by a file reference only; there is deliberately no field for a
    # literal, so an inline secret is an unknown key and the file's `extra="forbid"` refuses
    # it without echoing the value.
    client_secret_file: str | None = Field(default=None, min_length=1)
    client_scopes: str = "profile,email"
    pkce_enabled: bool = True
    roles_source_path: str | None = None
    display_name: str | None = None
    sub_prefix: str | None = None
    # A disabled provider stays in the file (its id and issuer still count for uniqueness)
    # but is not offered, not accepted as an `idp` hint, and cannot refresh a session.
    enabled: bool = True
    backchannel_base_url: str | None = None
    authorization_endpoint: str | None = None
    token_endpoint: str | None = None
    jwks_uri: str | None = None
    sso_session_max_seconds: int = Field(gt=0)

    @property
    def label(self) -> str:
        """The name the chooser shows: the display name, or the id when none is set."""
        return self.display_name or self.id


def _refuse(provider: str, message: str) -> ProviderConfigError:
    return ProviderConfigError(f"identity provider {provider!r}: {message}")


def _check_url(provider: str, name: str, value: str) -> None:
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise _refuse(provider, f"{name} is not a well-formed absolute http(s) URL")


def _validate(config: ProviderConfig, settings: Settings) -> str:
    """Check one entry beyond its shape and return its resolved client secret."""
    pid = config.id
    if not _PROVIDER_ID.fullmatch(pid):
        raise _refuse(
            pid,
            "the id must be 1-32 characters of lowercase letters, digits, '-' or '_', "
            "starting with a letter or digit",
        )
    if config.display_name is not None and (
        not config.display_name.strip() or len(config.display_name) > _DISPLAY_NAME_MAX
    ):
        raise _refuse(
            pid,
            f"display_name must be 1-{_DISPLAY_NAME_MAX} characters",
        )
    if config.sub_prefix is not None and not _SUB_PREFIX.fullmatch(config.sub_prefix):
        raise _refuse(
            pid,
            "sub_prefix must be 1-32 characters of letters, digits, '.', '_', ':' or '-'",
        )
    _check_url(pid, "issuer", config.issuer)
    override = config.backchannel_base_url
    if override:
        _check_url(pid, "backchannel_base_url", override)
    if urlsplit(config.issuer).scheme == "http" and not override:
        raise _refuse(
            pid,
            "the issuer is plain http and no backchannel_base_url owns that origin; "
            "set an https issuer or own the plain origin explicitly",
        )

    trio = {
        "authorization_endpoint": config.authorization_endpoint,
        "token_endpoint": config.token_endpoint,
        "jwks_uri": config.jwks_uri,
    }
    configured = {name: value for name, value in trio.items() if value}
    if configured and len(configured) < len(trio):
        missing = sorted(name for name in trio if name not in configured)
        raise _refuse(
            pid,
            f"the direct endpoint set is partial ({', '.join(missing)} missing); "
            f"set all three of the endpoints or none",
        )
    override_origin = _origin_of(override) if override else None
    for name, value in configured.items():
        _check_url(pid, name, value)
        if urlsplit(value).scheme != "https" and _origin_of(value) != override_origin:
            raise _refuse(
                pid,
                f"{name} is plain http and shares no backchannel_base_url origin",
            )

    if settings.gateway_refresh_ttl_seconds > config.sso_session_max_seconds:
        raise _refuse(
            pid,
            f"gateway_refresh_ttl_seconds ({settings.gateway_refresh_ttl_seconds}) "
            f"exceeds sso_session_max_seconds ({config.sso_session_max_seconds}); the "
            f"carried session refresh token must outlive every refresh in the window",
        )

    if config.client_secret_file is None:
        raise _refuse(
            pid, "client_secret_file is required: secrets are file references"
        )
    try:
        secret = _read_secret_file(config.client_secret_file).strip()
    except OSError as exc:
        raise _refuse(
            pid,
            f"client_secret_file {config.client_secret_file!r} cannot be read",
        ) from exc
    if not secret:
        raise _refuse(pid, f"client_secret_file {config.client_secret_file!r} is blank")
    return secret


def _provider_settings(base: Settings, config: ProviderConfig, secret: str) -> Settings:
    """The settings view one provider's client reads: the base with this provider's values.

    The client reads `idp_*` fields (and the roles source path) off whatever `Settings` it is
    given, so a provider's client is built over a copy whose identity-provider fields are
    that provider's alone. Every other setting (timeouts, the public origin, token
    lifetimes) is the deployment's and is shared.
    """
    # `model_copy` skips the `Settings` validators on purpose: `_validate` has already applied
    # the equivalent checks to this provider's entry, and a pinned test keeps the two in step.
    update: dict[str, Any] = {
        "idp_issuer": config.issuer,
        "idp_client_id": config.client_id,
        "idp_client_secret": SecretStr(secret),
        "idp_client_scopes": config.client_scopes,
        "idp_pkce_enabled": config.pkce_enabled,
        "idp_backchannel_base_url": config.backchannel_base_url,
        "idp_authorization_endpoint": config.authorization_endpoint,
        "idp_token_endpoint": config.token_endpoint,
        "idp_jwks_uri": config.jwks_uri,
        "idp_sso_session_max_seconds": config.sso_session_max_seconds,
        "idp_providers_file": None,
    }
    if config.roles_source_path:
        update["roles_source_path"] = config.roles_source_path
    return base.model_copy(update=update)


class ProviderRegistry:
    """The configured providers, keyed by opaque id, built once at startup."""

    def __init__(
        self,
        entries: list[tuple[ProviderConfig, IdentityProviderClient]],
        prefixes: tuple[str, ...] | None = None,
    ) -> None:
        if not entries:
            message = "at least one identity provider must be configured"
            raise ProviderConfigError(message)
        self._configs = {config.id: config for config, _ in entries}
        self._clients = {config.id: client for config, client in entries}
        # Every configured prefix, for the mint-time check that a provider without that
        # prefix cannot assert a `sub` that begins with one.
        # A disabled provider's prefix still counts: its users' minted subjects exist.
        self._prefixes = (
            prefixes
            if prefixes is not None
            else tuple(config.sub_prefix for config, _ in entries if config.sub_prefix)
        )

    @classmethod
    def from_settings(cls, settings: Settings) -> ProviderRegistry:
        """Build the registry from the providers file, the env entries, or the one default."""
        if settings.idp_providers_file:
            return cls._from_raw(
                settings, cls._read_file(settings), "idp_providers_file"
            )
        if settings.idp_providers:
            # Environment entries carry their id as the key and are listed by id, so the
            # chooser's order does not depend on the order the environment happens to hold.
            raw = [
                {**members, "id": provider_id}
                for provider_id, members in sorted(settings.idp_providers.items())
            ]
            return cls._from_raw(settings, raw, "IDP_PROVIDERS")
        config = ProviderConfig(
            id=DEFAULT_PROVIDER_ID,
            issuer=settings.idp_issuer,
            client_id=settings.idp_client_id,
            client_scopes=settings.idp_client_scopes,
            pkce_enabled=settings.idp_pkce_enabled,
            backchannel_base_url=settings.idp_backchannel_base_url,
            authorization_endpoint=settings.idp_authorization_endpoint,
            token_endpoint=settings.idp_token_endpoint,
            jwks_uri=settings.idp_jwks_uri,
            sso_session_max_seconds=settings.idp_sso_session_max_seconds or 1,
        )
        return cls([(config, IdentityProviderClient(settings))])

    @staticmethod
    def _read_file(settings: Settings) -> list[Any]:
        path = settings.idp_providers_file or ""
        try:
            document = json.loads(
                Path(path).read_text(encoding="utf-8"),
                object_pairs_hook=_no_repeated_keys,
            )
        except OSError as exc:
            message = f"idp_providers_file {path!r} cannot be read"
            raise ProviderConfigError(message) from exc
        except ValueError as exc:
            # A repeated key is a ValueError of ours; its text names the key, never a value.
            detail = (
                str(exc) if isinstance(exc, _RepeatedKeyError) else "not valid JSON"
            )
            message = f"idp_providers_file {path!r}: {detail}"
            raise ProviderConfigError(message) from exc
        raw = document.get("providers") if isinstance(document, dict) else None
        if (
            isinstance(raw, dict)
            and raw
            and all(isinstance(v, dict) for v in raw.values())
        ):
            # Keyed by id: the key is the entry's id, in the file's order.
            return [{**members, "id": key} for key, members in raw.items()]
        if not isinstance(raw, list) or not raw:
            message = (
                f"idp_providers_file {path!r} must be an object with a non-empty "
                f"'providers' list, or an object keyed by provider id"
            )
            raise ProviderConfigError(message)
        return raw

    @classmethod
    def _from_raw(
        cls, settings: Settings, raw: list[Any], source: str
    ) -> ProviderRegistry:
        entries: list[tuple[ProviderConfig, IdentityProviderClient]] = []
        seen_ids: set[str] = set()
        seen_issuers: set[tuple[str, str, int | None, str]] = set()
        declared: list[str] = []
        for index, item in enumerate(raw):
            try:
                config = ProviderConfig.model_validate(item)
            except ValidationError as exc:
                # Field names and violation kinds only: an input value in the message
                # could be a misplaced secret.
                problems = "; ".join(
                    f"{'.'.join(str(p) for p in e['loc'])}: {e['type']}"
                    for e in exc.errors()
                )
                label = (
                    item.get("id")
                    if isinstance(item, dict) and item.get("id")
                    else index
                )
                message = f"{source} entry {label} is invalid ({problems})"
                raise ProviderConfigError(message) from None
            secret = _validate(config, settings)
            if config.id in seen_ids:
                message = f"duplicate identity provider id {config.id!r}"
                raise ProviderConfigError(message)
            issuer = _issuer_key(config.issuer, config.id)
            if issuer in seen_issuers:
                message = (
                    f"identity provider {config.id!r} repeats an issuer another "
                    f"provider already uses"
                )
                raise ProviderConfigError(message)
            seen_ids.add(config.id)
            seen_issuers.add(issuer)
            if config.sub_prefix:
                declared.append(config.sub_prefix)
            if not config.enabled:
                continue
            client = IdentityProviderClient(
                _provider_settings(settings, config, secret)
            )
            entries.append((config, client))
        for i, first in enumerate(declared):
            for j, second in enumerate(declared):
                if i != j and second.startswith(first):
                    message = (
                        f"sub_prefix {first!r} is a prefix of {second!r} (or equal): "
                        f"prefixes must be distinct and none may start another, or two "
                        f"providers could mint the same subject"
                    )
                    raise ProviderConfigError(message)
        return cls(entries, tuple(declared))

    @property
    def ids(self) -> tuple[str, ...]:
        return tuple(self._configs)

    @property
    def is_single(self) -> bool:
        return len(self._configs) == 1

    @property
    def only_id(self) -> str:
        """The sole provider's id; meaningful only when `is_single`."""
        return next(iter(self._configs))

    def subject_for(self, provider_id: str, provider_subject: str) -> str:
        """The subject a token carries for a provider's `sub`.

        The provider's `sub` unchanged, unless that provider opts in to a prefix — then the
        prefix followed by the `sub`, which makes its users gateway-only identities.
        """
        config = self._configs.get(provider_id)
        prefix = config.sub_prefix if config else None
        if prefix:
            return f"{prefix}{provider_subject}"
        if any(provider_subject.startswith(other) for other in self._prefixes):
            # Minted as is, this would equal a prefixed provider's identity for another
            # user: the prefix's isolation would be broken by a provider without one.
            message = "the provider's subject begins with another provider's prefix"
            raise SubjectCollisionError(message)
        return provider_subject

    def configs(self) -> list[ProviderConfig]:
        return list(self._configs.values())

    def config(self, provider_id: str) -> ProviderConfig | None:
        return self._configs.get(provider_id)

    def settings_for(self, provider_id: str) -> Settings:
        """The settings view a provider's tokens are minted under (its own roles path)."""
        return self.require(provider_id).settings

    def require(self, provider_id: str) -> IdentityProviderClient:
        """The provider's client, for an id the caller took from the registry itself."""
        return self._clients[provider_id]

    def client(self, provider_id: str) -> IdentityProviderClient | None:
        """The provider's client, or `None` for an id the registry does not hold."""
        return self._clients.get(provider_id)
