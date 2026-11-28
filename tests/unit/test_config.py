import pytest

from intentguard.config import ConfigError, load_settings
import secrets

KEYS = [
    "SERVICENOW_INSTANCE_URL",
    "SERVICENOW_USERNAME",
    "SERVICENOW_PASSWORD",
    "IG_POLL_INTERVAL_SECONDS",
    "IG_HTTP_TIMEOUT_SECONDS",
]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for key in KEYS:
        monkeypatch.delenv(key, raising=False)


def write_env(tmp_path, body):
    path = tmp_path / ".env"
    path.write_text(body, encoding="utf-8")
    return path


PASSWORD = secrets.token_urlsafe(12)  # generated per run, so no password literal is in the source
GOOD = "SERVICENOW_INSTANCE_URL=https://dev1.service-now.com/\nSERVICENOW_USERNAME=agent\nSERVICENOW_PASSWORD=" + PASSWORD + "\n"


def test_loads_from_env_file(tmp_path):
    settings = load_settings(write_env(tmp_path, GOOD))
    assert settings.instance_url == "https://dev1.service-now.com"
    assert settings.username == "agent"
    assert settings.poll_interval_seconds == 30.0


def test_password_never_in_repr(tmp_path):
    settings = load_settings(write_env(tmp_path, GOOD))
    assert PASSWORD not in repr(settings)
    assert settings.password == PASSWORD


def test_real_environment_wins_over_file(tmp_path, monkeypatch):
    monkeypatch.setenv("SERVICENOW_USERNAME", "from-env")
    assert load_settings(write_env(tmp_path, GOOD)).username == "from-env"


def test_missing_value_names_the_variable_not_a_secret(tmp_path):
    body = "SERVICENOW_INSTANCE_URL=https://dev1.service-now.com\nSERVICENOW_USERNAME=agent\n"
    with pytest.raises(ConfigError, match="SERVICENOW_PASSWORD"):
        load_settings(write_env(tmp_path, body))


def test_http_url_rejected(tmp_path):
    body = GOOD.replace("https://", "http://")
    with pytest.raises(ConfigError, match="https"):
        load_settings(write_env(tmp_path, body))


@pytest.mark.parametrize("bad", ["abc", "0", "-5"])
def test_bad_poll_interval(tmp_path, bad):
    with pytest.raises(ConfigError, match="IG_POLL_INTERVAL_SECONDS"):
        load_settings(write_env(tmp_path, GOOD + f"IG_POLL_INTERVAL_SECONDS={bad}\n"))


def test_no_env_file_and_nothing_set(tmp_path):
    with pytest.raises(ConfigError):
        load_settings(tmp_path / "missing.env")
