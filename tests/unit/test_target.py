"""The target switch (LocalStack or real AWS). Tested on fakes only: no network, no AWS SDK, no terraform run.

Every test starts from a scrubbed process environment (see `clean_env`) and never reads the real .env file.
"""

import dataclasses

import pytest

from intentguard import target as T
from intentguard.target import TargetError
from tests.creds import ambient_value, make_aws_key_id, make_secret_key, make_token

REAL_KEY = make_aws_key_id()
REAL_SECRET = make_secret_key()
REAL_TOKEN = make_token()
ACCOUNT = "123456789012"
OTHER = "999999999999"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    import os

    for name in list(os.environ):
        if name.startswith(("AWS_", "LOCALSTACK_", "ALLOWED_AWS_", "ALLOW_AWS_")) or name == "TARGET":
            monkeypatch.delenv(name)
    return monkeypatch


def load(tmp_path, **values):
    """Load from a throw-away .env made of `values` (a value of None is left out)."""
    env_file = tmp_path / "t.env"
    env_file.write_text("".join(f"{k}={v}\n" for k, v in values.items() if v is not None), encoding="utf-8")
    return T.load_target_settings(env_file)


def aws_values(**over):
    base = {
        "TARGET": "aws",
        "AWS_REGION": "ap-south-1",
        "AWS_ACCESS_KEY_ID": REAL_KEY,
        "AWS_SECRET_ACCESS_KEY": REAL_SECRET,
        "ALLOWED_AWS_ACCOUNT_IDS": ACCOUNT,
    }
    base.update(over)
    return base


# ----- TARGET itself -----


def test_target_defaults_to_localstack(tmp_path):
    s = load(tmp_path)
    assert s.target == "localstack" and s.endpoint == "http://localhost:4566"


def test_an_empty_target_is_localstack(tmp_path):
    assert load(tmp_path, TARGET="").target == "localstack"


@pytest.mark.parametrize("bad", ["prod", "AWS", "Localstack", "aws,localstack", "true", "1"])
def test_any_other_target_is_an_error_and_the_value_is_not_echoed(tmp_path, bad):
    with pytest.raises(TargetError) as err:
        load(tmp_path, TARGET=bad)
    assert bad not in str(err.value)


def test_the_real_environment_wins_over_the_file(tmp_path, clean_env):
    clean_env.setenv("TARGET", "aws")
    with pytest.raises(TargetError):  # aws with nothing else configured
        load(tmp_path, TARGET="localstack")


# ----- localstack -----


@pytest.mark.parametrize(
    "endpoint",
    ["http://localhost:4566", "http://127.0.0.1:4566", "http://127.1.2.3:4566", "http://[::1]:4566", "https://localhost"],
)
def test_loopback_endpoints_are_accepted(tmp_path, endpoint):
    assert load(tmp_path, LOCALSTACK_ENDPOINT=endpoint).endpoint == endpoint


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://example.com:4566",
        "https://s3.amazonaws.com",
        "http://10.0.0.5:4566",
        "http://192.168.1.10:4566",
        "http://0.0.0.0:4566",
        "http://localhost.evil.com:4566",
        "http://localhost@evil.com:4566",
        "http://user:pw@localhost:4566",
        "localhost:4566",
        "ftp://localhost:4566",
        "http://localhost:notaport",
        "http://",
    ],
)
def test_a_non_loopback_endpoint_is_refused(tmp_path, endpoint):
    with pytest.raises(TargetError):
        load(tmp_path, LOCALSTACK_ENDPOINT=endpoint)


def test_localstack_child_env_has_fake_keys_and_no_profile():
    s = T.TargetSettings(target="localstack", region="us-east-1", endpoint="http://localhost:4566")
    env = T.terraform_env(s, path="/usr/bin")
    assert env["AWS_ACCESS_KEY_ID"] == "test" and env["AWS_SECRET_ACCESS_KEY"] == "test"
    assert env["AWS_ENDPOINT_URL"] == "http://localhost:4566"
    assert env["TF_VAR_target"] == "localstack"
    assert "AWS_PROFILE" not in env and "AWS_SESSION_TOKEN" not in env


def test_localstack_with_real_looking_keys_still_gets_fake_ones(tmp_path, clean_env):
    for name, value in {
        "AWS_ACCESS_KEY_ID": REAL_KEY,
        "AWS_SECRET_ACCESS_KEY": REAL_SECRET,
        "AWS_SESSION_TOKEN": REAL_TOKEN,
        "AWS_PROFILE": "prod-admin",
        "AWS_REGION": "eu-west-1",
        "AWS_ENDPOINT_URL": "https://s3.amazonaws.com",
    }.items():
        clean_env.setenv(name, value)
    s = load(tmp_path, TARGET="localstack", AWS_ACCESS_KEY_ID=REAL_KEY, AWS_SECRET_ACCESS_KEY=REAL_SECRET, AWS_PROFILE="x")
    env = T.terraform_env(s, path="/usr/bin", home="/home/u")
    assert env["AWS_ACCESS_KEY_ID"] == "test" and env["AWS_SECRET_ACCESS_KEY"] == "test"
    assert "AWS_PROFILE" not in env and "AWS_SESSION_TOKEN" not in env
    assert env["AWS_ENDPOINT_URL"] == "http://localhost:4566"
    assert env["AWS_REGION"] == "us-east-1"
    assert "HOME" not in env  # no shared credentials file can be found
    flat = " ".join(map(str, env.values()))
    assert REAL_KEY not in flat and REAL_SECRET not in flat and REAL_TOKEN not in flat and "prod-admin" not in flat


def test_localstack_settings_built_by_hand_with_real_keys_still_get_fake_ones():
    s = T.TargetSettings(
        target="localstack", region="eu-west-1", endpoint="http://localhost:4566", profile="prod-admin",
        access_key_id=REAL_KEY, secret_access_key=REAL_SECRET, session_token=REAL_TOKEN,
    )  # fmt: skip
    env = T.terraform_env(s, path="/usr/bin")
    assert (env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"]) == ("test", "test")
    assert not {"AWS_PROFILE", "AWS_SESSION_TOKEN"} & set(env)
    assert REAL_KEY not in " ".join(env.values()) and REAL_SECRET not in " ".join(env.values())


def test_localstack_ignores_an_ambient_aws_endpoint(tmp_path, clean_env):
    clean_env.setenv("AWS_ENDPOINT_URL", "https://evil.example")
    s = load(tmp_path)
    assert T.terraform_env(s)["AWS_ENDPOINT_URL"] == "http://localhost:4566"


def test_localstack_may_apply(tmp_path):
    assert load(tmp_path).apply_allowed is True


# ----- aws -----


def test_aws_with_keys_is_accepted(tmp_path):
    s = load(tmp_path, **aws_values(AWS_SESSION_TOKEN=REAL_TOKEN))
    assert (s.target, s.region, s.access_key_id, s.session_token) == ("aws", "ap-south-1", REAL_KEY, REAL_TOKEN)
    assert s.allowed_account_ids == (ACCOUNT,)


def test_aws_with_a_profile_is_accepted(tmp_path):
    s = load(tmp_path, **aws_values(AWS_PROFILE="dev", AWS_ACCESS_KEY_ID=None, AWS_SECRET_ACCESS_KEY=None))
    assert s.profile == "dev" and not s.access_key_id


def test_aws_needs_a_region(tmp_path):
    with pytest.raises(TargetError):
        load(tmp_path, **aws_values(AWS_REGION=None))


def test_aws_needs_credentials(tmp_path):
    with pytest.raises(TargetError):
        load(tmp_path, **aws_values(AWS_ACCESS_KEY_ID=None, AWS_SECRET_ACCESS_KEY=None))


@pytest.mark.parametrize("missing", ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"])
def test_half_a_key_pair_is_refused(tmp_path, missing):
    with pytest.raises(TargetError):
        load(tmp_path, **aws_values(**{missing: None}))


def test_a_profile_together_with_keys_is_refused(tmp_path):
    with pytest.raises(TargetError):
        load(tmp_path, **aws_values(AWS_PROFILE="dev"))


def test_a_token_without_keys_is_refused(tmp_path):
    with pytest.raises(TargetError):
        load(tmp_path, **aws_values(AWS_ACCESS_KEY_ID=None, AWS_SECRET_ACCESS_KEY=None, AWS_SESSION_TOKEN=REAL_TOKEN))


def test_aws_without_an_allow_list_refuses(tmp_path):
    with pytest.raises(TargetError):
        load(tmp_path, **aws_values(ALLOWED_AWS_ACCOUNT_IDS=None))


@pytest.mark.parametrize("raw", ["", " ", ",", " , ,"])
def test_aws_with_an_empty_allow_list_refuses(tmp_path, raw):
    with pytest.raises(TargetError):
        load(tmp_path, **aws_values(ALLOWED_AWS_ACCOUNT_IDS=f'"{raw}"'))


@pytest.mark.parametrize("raw", ["12345", "12345678901a", "1234567890123", f"{ACCOUNT},abc", "arn:aws:iam::123456789012:root"])
def test_a_malformed_account_id_refuses_and_is_not_echoed(tmp_path, raw):
    with pytest.raises(TargetError) as err:
        load(tmp_path, **aws_values(ALLOWED_AWS_ACCOUNT_IDS=f'"{raw}"'))
    assert raw not in str(err.value)


def test_the_allow_list_can_hold_several_ids_with_spaces(tmp_path):
    s = load(tmp_path, **aws_values(ALLOWED_AWS_ACCOUNT_IDS=f'"{ACCOUNT}, {OTHER}"'))
    assert s.allowed_account_ids == (ACCOUNT, OTHER)


@pytest.mark.parametrize(
    "name",
    ["AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_S3", "AWS_ENDPOINT_URL_STS", "LOCALSTACK_ENDPOINT", "LOCALSTACK_HOSTNAME"],
)
def test_an_endpoint_override_refuses_with_aws(tmp_path, name):
    with pytest.raises(TargetError):
        load(tmp_path, **aws_values(**{name: "http://localhost:4566"}))


@pytest.mark.parametrize("name", ["AWS_ENDPOINT_URL", "LOCALSTACK_ENDPOINT"])
def test_an_ambient_endpoint_override_refuses_with_aws(tmp_path, clean_env, name):
    clean_env.setenv(name, "http://localhost:4566")
    with pytest.raises(TargetError):
        load(tmp_path, **aws_values())


def test_an_empty_endpoint_variable_is_not_an_override(tmp_path):
    assert load(tmp_path, **aws_values(AWS_ENDPOINT_URL='""')).target == "aws"


def test_apply_defaults_to_false(tmp_path):
    s = load(tmp_path, **aws_values())
    assert s.allow_apply is False and s.apply_allowed is False


@pytest.mark.parametrize("raw", ["True", "TRUE", "1", "yes", "false", "", "true ish", "on"])
def test_apply_is_false_unless_exactly_true(tmp_path, raw):
    assert load(tmp_path, **aws_values(ALLOW_AWS_APPLY=f'"{raw}"')).apply_allowed is False


def test_apply_is_allowed_only_for_exactly_true(tmp_path):
    assert load(tmp_path, **aws_values(ALLOW_AWS_APPLY="true")).apply_allowed is True


def test_the_dataclass_default_for_apply_is_false():
    fields = {f.name: f.default for f in dataclasses.fields(T.TargetSettings)}
    assert fields["allow_apply"] is False


def test_aws_child_env_with_keys(tmp_path):
    s = load(tmp_path, **aws_values(AWS_SESSION_TOKEN=REAL_TOKEN))
    env = T.terraform_env(s, path="/usr/bin", home="/home/u")
    assert env["AWS_ACCESS_KEY_ID"] == REAL_KEY and env["AWS_SECRET_ACCESS_KEY"] == REAL_SECRET
    assert env["AWS_SESSION_TOKEN"] == REAL_TOKEN and env["AWS_REGION"] == "ap-south-1"
    assert env["TF_VAR_target"] == "aws" and "AWS_ENDPOINT_URL" not in env and "AWS_PROFILE" not in env
    assert "HOME" not in env


def test_aws_child_env_with_a_profile_passes_home_only_then(tmp_path):
    s = load(tmp_path, **aws_values(AWS_PROFILE="dev", AWS_ACCESS_KEY_ID=None, AWS_SECRET_ACCESS_KEY=None))
    env = T.terraform_env(s, path="/usr/bin", home="/home/u")
    assert env["AWS_PROFILE"] == "dev" and env["HOME"] == "/home/u"
    assert "AWS_ACCESS_KEY_ID" not in env and "AWS_SECRET_ACCESS_KEY" not in env


# ----- the child environment is built from scratch -----

AMBIENT = {
    "AWS_ACCESS_KEY_ID": make_aws_key_id(),
    "AWS_SECRET_ACCESS_KEY": ambient_value(),
    "AWS_SESSION_TOKEN": ambient_value(),
    "AWS_PROFILE": "ambient-profile",
    "AWS_REGION": "eu-central-1",
    "AWS_DEFAULT_REGION": "eu-central-1",
    "AWS_ENDPOINT_URL_S3": "https://ambient.example",
    "AWS_SHARED_CREDENTIALS_FILE": ambient_value(),
    "AWS_CONFIG_FILE": "/ambient/config",
    "AWS_WEB_IDENTITY_TOKEN_FILE": ambient_value(),
    "AWS_ROLE_ARN": "arn:aws:iam::000000000000:role/ambient",
    "TF_VAR_other": "ambient",
    "TF_CLI_ARGS": "-lock=false",
    "HTTPS_PROXY": "http://ambient-proxy",
}


@pytest.mark.parametrize("mode", ["localstack", "aws"])
def test_ambient_aws_variables_never_leak_into_the_child_env(tmp_path, clean_env, mode):
    values = aws_values() if mode == "aws" else {"TARGET": "localstack"}
    s = load(tmp_path, **values)  # the settings are read first, then the process environment is polluted
    for name, value in AMBIENT.items():
        clean_env.setenv(name, value)
    clean_env.setenv("PATH", "/usr/bin")
    env = T.terraform_env(s, path="/usr/bin")
    flat = " ".join(f"{k}={v}" for k, v in env.items())
    for name, value in AMBIENT.items():
        assert value not in flat, f"{name} leaked in {mode} mode"
    assert not set(env) & {"AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN"}
    assert not set(env) & {"TF_VAR_other", "TF_CLI_ARGS", "HTTPS_PROXY", "AWS_ENDPOINT_URL_S3"}


def test_the_child_env_holds_only_the_expected_names_for_localstack():
    s = T.TargetSettings(target="localstack", region="us-east-1", endpoint="http://localhost:4566")
    assert set(T.terraform_env(s, path="/usr/bin", home="/h")) == {
        "PATH", "TF_VAR_target", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION", "AWS_DEFAULT_REGION",
        "AWS_ENDPOINT_URL", "AWS_EC2_METADATA_DISABLED",
    }  # fmt: skip


def test_the_child_env_holds_only_the_expected_names_for_aws_keys(tmp_path):
    s = load(tmp_path, **aws_values())
    assert set(T.terraform_env(s, path="/usr/bin", home="/h")) == {
        "PATH", "TF_VAR_target", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION", "AWS_DEFAULT_REGION",
    }  # fmt: skip


def test_path_is_passed_through_and_nothing_else_is_taken_from_the_process(tmp_path, clean_env):
    clean_env.setenv("PATH", "/ambient/bin")
    s = load(tmp_path)
    assert T.terraform_env(s, path="/given/bin")["PATH"] == "/given/bin"
    assert "PATH" not in T.terraform_env(s)  # it is not read from os.environ behind the caller's back


# ----- the account allow-list (pure) -----


def test_account_allowed_basic():
    assert T.account_allowed(ACCOUNT, (ACCOUNT, OTHER)) is True
    assert T.account_allowed(OTHER, (ACCOUNT, OTHER)) is True
    assert T.account_allowed("111111111111", (ACCOUNT,)) is False


@pytest.mark.parametrize("bad", ["", None, 123456789012, " 123456789012", "12345678901", "123456789012 ", b"123456789012"])
def test_account_allowed_refuses_odd_input(bad):
    assert T.account_allowed(bad, (ACCOUNT,)) is False


def test_account_allowed_with_an_empty_list_is_false():
    assert T.account_allowed(ACCOUNT, ()) is False


def test_require_allowed_account_raises_for_aws_and_hides_the_id(tmp_path):
    s = load(tmp_path, **aws_values())
    T.require_allowed_account(s, ACCOUNT)
    with pytest.raises(TargetError) as err:
        T.require_allowed_account(s, OTHER)
    assert OTHER not in str(err.value) and ACCOUNT not in str(err.value)
    with pytest.raises(TargetError):
        T.require_allowed_account(s, None)


# ----- secrets stay hidden -----


def test_keys_and_tokens_are_hidden_in_repr_and_str(tmp_path):
    s = load(tmp_path, **aws_values(AWS_SESSION_TOKEN=REAL_TOKEN))
    for text in (repr(s), str(s), f"{s}", f"{s!r}"):
        assert REAL_KEY not in text and REAL_SECRET not in text and REAL_TOKEN not in text


def test_the_child_env_repr_and_str_hide_credentials(tmp_path):
    s = load(tmp_path, **aws_values(AWS_SESSION_TOKEN=REAL_TOKEN))
    env = T.terraform_env(s, path="/usr/bin")
    for text in (repr(env), str(env)):
        assert REAL_KEY not in text and REAL_SECRET not in text and REAL_TOKEN not in text
        assert "ap-south-1" in text  # only credentials are hidden


def test_the_env_is_a_real_dict_for_subprocess(tmp_path):
    assert isinstance(T.terraform_env(load(tmp_path)), dict)


@pytest.mark.parametrize(
    "values",
    [
        aws_values(ALLOWED_AWS_ACCOUNT_IDS=None),
        aws_values(ALLOWED_AWS_ACCOUNT_IDS="12345"),
        aws_values(AWS_ENDPOINT_URL="http://localhost:4566"),
        aws_values(AWS_PROFILE="dev"),
        aws_values(AWS_REGION=None),
        aws_values(AWS_SECRET_ACCESS_KEY=None),
        aws_values(AWS_SESSION_TOKEN=REAL_TOKEN, AWS_PROFILE="dev"),
        {"TARGET": "aws", "AWS_ACCESS_KEY_ID": REAL_KEY, "AWS_SECRET_ACCESS_KEY": REAL_SECRET},
    ],
)
def test_no_error_message_contains_a_key_or_token(tmp_path, values):
    with pytest.raises(TargetError) as err:
        load(tmp_path, **values)
    message = str(err.value) + repr(err.value)
    assert REAL_KEY not in message and REAL_SECRET not in message and REAL_TOKEN not in message


def test_a_bad_loopback_error_does_not_echo_the_endpoint(tmp_path):
    with pytest.raises(TargetError) as err:
        load(tmp_path, LOCALSTACK_ENDPOINT="http://user:topsecretpw@example.com")
    assert "topsecretpw" not in str(err.value)


def test_target_error_is_a_config_error():
    from intentguard.config import ConfigError

    assert issubclass(TargetError, ConfigError)
