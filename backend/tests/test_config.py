import pytest
from pydantic import ValidationError

from backend.app.core.config import Settings


def test_settings_rejects_missing_jwt_secret():
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_settings_rejects_short_jwt_secret():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, JWT_SECRET_KEY="short-key")


def test_settings_accepts_valid_jwt_secret():
    settings = Settings(
        _env_file=None,
        JWT_SECRET_KEY="a" * 32,
    )

    assert len(settings.JWT_SECRET_KEY) == 32


def test_settings_rejects_zero_token_expiration():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            JWT_SECRET_KEY="a" * 32,
            JWT_ACCESS_TOKEN_EXPIRE_MINUTES=0,
        )


def test_settings_rejects_negative_token_expiration():
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            JWT_SECRET_KEY="a" * 32,
            JWT_ACCESS_TOKEN_EXPIRE_MINUTES=-10,
        )


def test_settings_accepts_positive_token_expiration():
    settings = Settings(
        _env_file=None,
        JWT_SECRET_KEY="a" * 32,
        JWT_ACCESS_TOKEN_EXPIRE_MINUTES=30,
    )

    assert settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES == 30
