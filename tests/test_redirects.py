import pytest
from pydantic import ValidationError

from mealie_mcp.auth import _redirect_uri_allowed
from mealie_mcp.config import Settings

WILD = "https://chatgpt.com/connector/oauth/*"
ALLOWED = ["https://claude.ai/api/mcp/auth_callback", WILD, "http://localhost/callback"]


@pytest.mark.parametrize("uri", [
    "https://chatgpt.com/connector/oauth/QTOb4VcHdCsW",
    "https://chatgpt.com/connector/oauth/a-b_9",
    "https://claude.ai/api/mcp/auth_callback",
    "http://localhost:51234/callback",
])
def test_allowed(uri):
    assert _redirect_uri_allowed(uri, ALLOWED)


@pytest.mark.parametrize("uri", [
    "http://chatgpt.com/connector/oauth/abc",
    "https://chatgpt.com.evil.com/connector/oauth/abc",
    "https://evil.com/https://chatgpt.com/connector/oauth/abc",
    "https://chatgpt.com@evil.com/connector/oauth/abc",
    "https://user@chatgpt.com/connector/oauth/abc",
    "https://chatgpt.com:8443/connector/oauth/abc",
    "https://sub.chatgpt.com/connector/oauth/abc",
    "https://chatgpt.com/connector/oauth/",
    "https://chatgpt.com/connector/oauth/a/b",
    "https://chatgpt.com/connector/oauth/..",
    "https://chatgpt.com/connector/oauth/../../redirect",
    "https://chatgpt.com/connector/oauth/%2e%2e",
    "https://chatgpt.com/connector/oauth/abc?next=https://evil.com",
    "https://chatgpt.com/connector/oauth/abc#x",
    "https://chatgpt.com/connector/oauth/abc\n",
    "https://chatgpt.com/connector/oauth/*",
    "https://chatgpt.com/other/abc",
    "https://claude.ai/api/mcp/auth_callback/x",
])
def test_rejected(uri):
    assert not _redirect_uri_allowed(uri, ALLOWED)


@pytest.mark.parametrize("bad", [
    "*", "https://*", "https://*/callback", "https://*.chatgpt.com/oauth/*", "https://chatgpt.com/*",
    "http://chatgpt.com/connector/oauth/*", "https://chatgpt.com/*/oauth", "https://chatgpt.com/oauth/x*",
    "https://chatgpt.com/oauth/**", "https://a@chatgpt.com/oauth/*",
])
def test_broad_wildcards_refused_at_startup(bad, monkeypatch):
    monkeypatch.setenv("MCP_ALLOWED_REDIRECT_URIS", bad)
    with pytest.raises(ValidationError):
        Settings()


def test_env_list(monkeypatch):
    monkeypatch.setenv("MCP_ALLOWED_REDIRECT_URIS", ", ".join(ALLOWED))
    assert Settings().mcp_allowed_redirect_uris == ALLOWED
