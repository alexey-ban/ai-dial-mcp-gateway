"""The provider registry: the legacy default, the providers file, and its refusals."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from gateway.providers import (
    DEFAULT_PROVIDER_ID,
    ProviderConfigError,
    ProviderRegistry,
    SubjectCollisionError,
)
from gateway.settings import Settings
from pydantic import ValidationError

from tests.conftest import (
    CUSTODY_KEY_B64,
    CUSTODY_KEY_ID,
    IDP_LIFESPAN_SECONDS,
    make_settings,
)

ISSUER_A = "https://idp-a.example.com/realms/a"
ISSUER_B = "https://idp-b.example.com/realms/b"


def write_secret(tmp_path: Path, name: str = "secret", value: str = "s3cret\n") -> str:
    path = tmp_path / name
    path.write_text(value, encoding="utf-8")
    return str(path)


def entry(tmp_path: Path, pid: str, issuer: str, **extra: object) -> dict[str, object]:
    return {
        "id": pid,
        "issuer": issuer,
        "client_id": f"client-{pid}",
        "client_secret_file": write_secret(tmp_path, f"secret-{abs(hash(pid))}"),
        "sso_session_max_seconds": IDP_LIFESPAN_SECONDS,
        **extra,
    }


def providers_settings(
    tmp_path: Path, providers: list[dict[str, object]], **more: object
) -> Settings:
    path = tmp_path / "providers.json"
    path.write_text(json.dumps({"providers": providers}), encoding="utf-8")
    return make_settings(
        idp_providers_file=str(path),
        idp_issuer="https://idp.example.com/",
        **more,
    )


def settings_without_legacy(
    tmp_path: Path, providers: list[dict[str, object]]
) -> Settings:
    """Settings in providers-file mode: none of the single-provider values are set."""

    path = tmp_path / "providers.json"
    path.write_text(json.dumps({"providers": providers}), encoding="utf-8")
    return Settings(
        _env_file=None,
        idp_providers_file=str(path),
        roles_source_path="roles",
        gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
    )


def test_legacy_settings_define_one_default_provider() -> None:
    registry = ProviderRegistry.from_settings(make_settings())

    assert registry.ids == (DEFAULT_PROVIDER_ID,)
    assert registry.is_single
    assert registry.client(DEFAULT_PROVIDER_ID) is not None


def test_a_providers_file_defines_several_providers(tmp_path: Path) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [
            entry(tmp_path, "a", ISSUER_A, display_name="Workforce"),
            entry(tmp_path, "b", ISSUER_B),
        ],
    )

    registry = ProviderRegistry.from_settings(settings)

    assert registry.ids == ("a", "b")
    assert not registry.is_single
    assert registry.config("a").label == "Workforce"  # type: ignore[union-attr]
    assert registry.config("b").label == "b"  # type: ignore[union-attr]
    assert registry.client("a").issuer == ISSUER_A  # type: ignore[union-attr]
    assert registry.client("b").issuer == ISSUER_B  # type: ignore[union-attr]
    assert registry.client("nope") is None


def test_each_provider_client_carries_its_own_secret_and_pkce(tmp_path: Path) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [
            entry(tmp_path, "a", ISSUER_A),
            entry(tmp_path, "b", ISSUER_B, pkce_enabled=False),
        ],
    )

    registry = ProviderRegistry.from_settings(settings)

    assert registry.client("a").client_id == "client-a"  # type: ignore[union-attr]
    assert registry.client("b").client_id == "client-b"  # type: ignore[union-attr]
    assert registry.client("a")._settings.idp_pkce_enabled is True  # type: ignore[union-attr]
    assert registry.client("b")._settings.idp_pkce_enabled is False  # type: ignore[union-attr]


def test_both_spellings_are_refused(tmp_path: Path) -> None:
    with pytest.raises(ValidationError) as excinfo:
        providers_settings(tmp_path, [entry(tmp_path, "a", ISSUER_A)])

    assert "idp_providers_file" in str(excinfo.value)
    assert "idp_issuer" in str(excinfo.value)


def test_duplicate_ids_are_refused(tmp_path: Path) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [entry(tmp_path, "a", ISSUER_A), entry(tmp_path, "a", ISSUER_B)],
    )

    with pytest.raises(ProviderConfigError, match="duplicate"):
        ProviderRegistry.from_settings(settings)


def test_duplicate_issuers_are_refused(tmp_path: Path) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [entry(tmp_path, "a", ISSUER_A), entry(tmp_path, "b", ISSUER_A + "/")],
    )

    with pytest.raises(ProviderConfigError, match="issuer"):
        ProviderRegistry.from_settings(settings)


def test_an_inline_secret_is_refused_without_echoing_it(tmp_path: Path) -> None:
    bad = entry(tmp_path, "a", ISSUER_A, client_secret="do-not-print-this")
    settings = settings_without_legacy(tmp_path, [bad])

    with pytest.raises(ProviderConfigError) as excinfo:
        ProviderRegistry.from_settings(settings)

    assert "do-not-print-this" not in str(excinfo.value)
    assert "client_secret" in str(excinfo.value)


@pytest.mark.parametrize("bad_id", ["", "Has Space", "UPPER", "https://x", "a" * 40])
def test_an_id_that_could_pass_for_a_url_or_overflow_is_refused(
    tmp_path: Path, bad_id: str
) -> None:
    settings = settings_without_legacy(tmp_path, [entry(tmp_path, bad_id, ISSUER_A)])

    with pytest.raises(ProviderConfigError):
        ProviderRegistry.from_settings(settings)


def test_a_missing_or_blank_secret_file_is_refused(tmp_path: Path) -> None:
    missing = entry(tmp_path, "a", ISSUER_A, client_secret_file=str(tmp_path / "nope"))
    with pytest.raises(ProviderConfigError, match="cannot be read"):
        ProviderRegistry.from_settings(settings_without_legacy(tmp_path, [missing]))

    blank = entry(
        tmp_path,
        "b",
        ISSUER_B,
        client_secret_file=write_secret(tmp_path, "blank", "\n"),
    )
    with pytest.raises(ProviderConfigError, match="blank"):
        ProviderRegistry.from_settings(settings_without_legacy(tmp_path, [blank]))


def test_a_partial_direct_endpoint_set_is_refused(tmp_path: Path) -> None:
    partial = entry(
        tmp_path, "a", ISSUER_A, token_endpoint="https://idp-a.example.com/token"
    )

    with pytest.raises(ProviderConfigError, match="partial"):
        ProviderRegistry.from_settings(settings_without_legacy(tmp_path, [partial]))


def test_a_refresh_window_beyond_the_provider_bound_is_refused(tmp_path: Path) -> None:
    short = entry(tmp_path, "a", ISSUER_A, sso_session_max_seconds=60)

    with pytest.raises(ProviderConfigError, match="sso_session_max_seconds"):
        ProviderRegistry.from_settings(settings_without_legacy(tmp_path, [short]))


def test_a_plain_http_issuer_needs_an_owned_backchannel(tmp_path: Path) -> None:
    plain = entry(tmp_path, "a", "http://idp.internal/realms/a")

    with pytest.raises(ProviderConfigError, match="plain http"):
        ProviderRegistry.from_settings(settings_without_legacy(tmp_path, [plain]))


def test_an_unreadable_or_malformed_file_is_refused(tmp_path: Path) -> None:

    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    settings = Settings(
        _env_file=None,
        idp_providers_file=str(bad),
        roles_source_path="roles",
        gateway_custody_keys={CUSTODY_KEY_ID: CUSTODY_KEY_B64},
    )

    with pytest.raises(ProviderConfigError, match="not valid JSON"):
        ProviderRegistry.from_settings(settings)


@pytest.mark.parametrize("bad", ["", "has space", "x" * 40, "a/b", "<b>"])
def test_a_prefix_outside_the_narrow_alphabet_is_refused(
    tmp_path: Path, bad: str
) -> None:
    config = entry(tmp_path, "a", ISSUER_A, sub_prefix=bad)

    with pytest.raises(ProviderConfigError):
        ProviderRegistry.from_settings(settings_without_legacy(tmp_path, [config]))


@pytest.mark.parametrize(
    ("first", "second"), [("a:", "a:"), ("a:", "a:b:"), ("x", "xy")]
)
def test_prefixes_must_be_distinct_and_none_may_start_another(
    tmp_path: Path, first: str, second: str
) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [
            entry(tmp_path, "a", ISSUER_A, sub_prefix=first),
            entry(tmp_path, "b", ISSUER_B, sub_prefix=second),
        ],
    )

    with pytest.raises(ProviderConfigError, match="prefix"):
        ProviderRegistry.from_settings(settings)


def test_a_bare_provider_cannot_assert_a_subject_that_starts_with_a_prefix(
    tmp_path: Path,
) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [
            entry(tmp_path, "a", ISSUER_A),
            entry(tmp_path, "b", ISSUER_B, sub_prefix="b:"),
        ],
    )
    registry = ProviderRegistry.from_settings(settings)

    assert registry.subject_for("a", "123") == "123"
    assert registry.subject_for("b", "123") == "b:123"
    with pytest.raises(SubjectCollisionError):
        registry.subject_for("a", "b:123")


@pytest.mark.parametrize(
    "spelling",
    [
        "HTTPS://IDP-B.EXAMPLE.COM/realms/b",
        "https://idp-b.example.com:443/realms/b/",
        "https://idp-b.example.com/realms/b//",
    ],
)
def test_duplicate_issuers_are_found_across_spellings(
    tmp_path: Path, spelling: str
) -> None:
    settings = settings_without_legacy(
        tmp_path,
        [entry(tmp_path, "a", ISSUER_B), entry(tmp_path, "b", spelling)],
    )

    with pytest.raises(ProviderConfigError, match="issuer"):
        ProviderRegistry.from_settings(settings)
