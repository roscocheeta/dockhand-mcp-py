"""
Git Credential management tools.
"""

from mcp.server.fastmcp import Context, FastMCP

from dockhand_mcp.utils import encode_path, redact_sensitive_dict


async def list_git_credentials(ctx: Context = None) -> list | dict:
    """List Git credentials (passwords, tokens, and private keys redacted for security)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    creds = await client.get("/api/git/credentials")
    return redact_sensitive_dict(creds)

async def create_git_credential(
    name: str,
    username: str = "",
    ctx: Context = None,
    password: str | None = None,
    private_key: str | None = None,
    ssh_passphrase: str | None = None,
    auth_type: str | None = None,
) -> dict:
    """Create a new Git credential (none/password/ssh auth).

    ⚠️ SECURITY WARNING: Passing password, private_key, or ssh_passphrase exposes secrets in plain text within your chat history.
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    effective_auth_type = auth_type
    if effective_auth_type is None:
        if private_key is not None:
            effective_auth_type = "ssh"
        elif password is not None:
            effective_auth_type = "password"
        else:
            effective_auth_type = "none"
    body: dict = {"name": name, "authType": effective_auth_type}
    if username:
        body["username"] = username
    if password is not None:
        body["password"] = password
    if private_key is not None:
        body["sshPrivateKey"] = private_key
    if ssh_passphrase is not None:
        body["sshPassphrase"] = ssh_passphrase
    data = await client.post("/api/git/credentials", json=body)
    return redact_sensitive_dict(data)

async def update_git_credential(
    credential_id: int,
    ctx: Context = None,
    name: str | None = None,
    username: str | None = None,
    password: str | None = None,
    private_key: str | None = None,
    ssh_passphrase: str | None = None,
    auth_type: str | None = None,
) -> dict:
    """Update an existing Git credential.

    ⚠️ SECURITY WARNING: Passing password, private_key, or ssh_passphrase exposes secrets in plain text within your chat history.
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    body: dict = {}
    if name is not None:
        body["name"] = name
    if auth_type is not None:
        body["authType"] = auth_type
    if username is not None:
        body["username"] = username
    if password is not None:
        body["password"] = password
    if private_key is not None:
        body["sshPrivateKey"] = private_key
    if ssh_passphrase is not None:
        body["sshPassphrase"] = ssh_passphrase
    data = await client.put(f"/api/git/credentials/{encode_path(str(credential_id))}", json=body)
    return redact_sensitive_dict(data)

async def delete_git_credential(credential_id: int, ctx: Context = None) -> dict:
    """Delete a Git credential."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(f"/api/git/credentials/{encode_path(str(credential_id))}")

def register_git_credential_tools(mcp: FastMCP) -> None:
    mcp.add_tool(list_git_credentials)
    mcp.add_tool(create_git_credential)
    mcp.add_tool(update_git_credential)
    mcp.add_tool(delete_git_credential)
