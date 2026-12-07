import pytest
from pydantic import ValidationError

from backend.app.core.config import Settings


VALID_SECRETS = {
    "JWT_SECRET_KEY": "a" * 32,
    "HUMAN_APPROVAL_TOKEN": "b" * 32,
}


def test_settings_rejects_missing_jwt_secret():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            HUMAN_APPROVAL_TOKEN=VALID_SECRETS["HUMAN_APPROVAL_TOKEN"],
        )


def test_settings_rejects_short_jwt_secret():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            JWT_SECRET_KEY="short-key",
            HUMAN_APPROVAL_TOKEN=VALID_SECRETS["HUMAN_APPROVAL_TOKEN"],
        )


def test_settings_rejects_missing_human_approval_token():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            JWT_SECRET_KEY=VALID_SECRETS["JWT_SECRET_KEY"],
        )


def test_settings_rejects_short_human_approval_token():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            JWT_SECRET_KEY=VALID_SECRETS["JWT_SECRET_KEY"],
            HUMAN_APPROVAL_TOKEN="short-key",
        )


def test_settings_accepts_valid_secrets():
    settings = Settings(
        _env_file=None,
        **VALID_SECRETS,
    )

    assert len(settings.JWT_SECRET_KEY) == 32
    assert len(settings.HUMAN_APPROVAL_TOKEN) == 32


def test_settings_rejects_zero_token_expiration():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            **VALID_SECRETS,
            JWT_ACCESS_TOKEN_EXPIRE_MINUTES=0,
        )


def test_settings_rejects_negative_token_expiration():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            **VALID_SECRETS,
            JWT_ACCESS_TOKEN_EXPIRE_MINUTES=-10,
        )


def test_settings_accepts_positive_token_expiration():
    settings = Settings(
        _env_file=None,
        **VALID_SECRETS,
        JWT_ACCESS_TOKEN_EXPIRE_MINUTES=30,
    )

    assert settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES == 30
