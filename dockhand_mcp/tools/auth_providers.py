"""
SSO and Enterprise Auth tools.
"""

from mcp.server.fastmcp import Context, FastMCP

from dockhand_mcp.utils import encode_path, get_client, redact_sensitive_dict


async def list_oidc_providers(ctx: Context | None = None) -> list:
    """List configured OIDC providers."""
    client = get_client(ctx)
    data = await client.get("/api/auth/oidc")
    return redact_sensitive_dict(data)

async def test_oidc_provider(provider_id: int, ctx: Context | None = None) -> dict:
    """Test connection to an OIDC provider."""
    client = get_client(ctx)
    return await client.post(f"/api/auth/oidc/{encode_path(str(provider_id))}/test")

async def list_ldap_providers(ctx: Context | None = None) -> list:
    """List configured LDAP providers."""
    client = get_client(ctx)
    data = await client.get("/api/auth/ldap")
    return redact_sensitive_dict(data)

async def test_ldap_provider(provider_id: int, ctx: Context | None = None) -> dict:
    """Test connection to an LDAP provider."""
    client = get_client(ctx)
    return await client.post(f"/api/auth/ldap/{encode_path(str(provider_id))}/test")

def register_auth_provider_tools(mcp: FastMCP) -> None:
    mcp.add_tool(list_oidc_providers)
    mcp.add_tool(test_oidc_provider)
    mcp.add_tool(list_ldap_providers)
    mcp.add_tool(test_ldap_provider)
