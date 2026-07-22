from vibe_audit.checks import secrets
from vibe_audit.loader import load_project

COMMITTED_ENV = (
    "SUPABASE_URL=https://demo.supabase.co\n"
    "SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiJ9.FAKE_ANON.signature\n"
    "SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiJ9.FAKE_SERVICE_ROLE.signature\n"
    "ANTHROPIC_API_KEY=sk-ant-api03-FAKE0000000000000000000000000000000000\n"
    "PORT=8787\n"
)


def _titles(path):
    return [f.title for f in secrets.run(load_project(path))]


def test_committed_env_secrets_are_flagged(tmp_path):
    (tmp_path / ".env").write_text(COMMITTED_ENV)
    titles = _titles(tmp_path)
    committed = [t for t in titles if t == "Secret committed in a tracked .env file"]
    assert len(committed) == 2


def test_example_env_is_not_flagged(tmp_path):
    (tmp_path / ".env.example").write_text(COMMITTED_ENV)
    titles = _titles(tmp_path)
    assert "Secret committed in a tracked .env file" not in titles


def test_anon_key_is_not_treated_as_secret(tmp_path):
    (tmp_path / ".env").write_text(
        "SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiJ9.FAKE_ANON.signature\n"
    )
    assert _titles(tmp_path) == []
