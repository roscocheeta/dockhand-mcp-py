"""
User and Auth/Token management tools.
"""

from typing import Any

from mcp.server.fastmcp import Context, FastMCP
from pydantic import StrictInt

from dockhand_mcp.utils import encode_path, redact_sensitive_dict

_VALID_MFA_ACTIONS = frozenset({"setup", "verify"})


def _compact_user(u: dict) -> dict:
    """Keep only essential fields for token efficiency."""
    return {
        "Id": u.get("Id") or u.get("id"),
        "Username": u.get("Username") or u.get("username"),
        "Email": u.get("Email") or u.get("email"),
        "DisplayName": u.get("DisplayName") or u.get("displayName"),
        "IsAdmin": u.get("isAdmin", u.get("IsAdmin")),
        "Active": u.get("isActive", u.get("Active", u.get("active", True))),
    }

def _compact_token(t: dict) -> dict:
    """Keep only essential fields for token efficiency."""
    return {
        "Id": t.get("Id") or t.get("id"),
        "Name": t.get("Name") or t.get("name"),
        "Created": t.get("Created") or t.get("created"),
        "LastUsed": t.get("LastUsed") or t.get("lastUsed"),
    }


async def list_users(ctx: Context = None) -> list:
    """List all users in the Dockhand instance."""
    client = ctx.request_context.lifespan_context["dockhand"]
    users = await client.get("/api/users")
    if isinstance(users, list):
        return [_compact_user(u) for u in users]
    return users

async def create_user(
    username: str,
    password: str,
    ctx: Context = None,
    email: str | None = None,
    display_name: str | None = None,
) -> dict:
    """Create a new local user in Dockhand.

    Note: Dockhand's POST /api/users ignores role assignments, and Free edition creates every
    user as an Admin (`isAdmin: true`). Use assign_user_role on Enterprise for fine-grained RBAC.
    ⚠️ SECURITY WARNING: The password parameter is passed in plain text and visible in chat history.
    For production credentials, create users via the Dockhand web UI instead.
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    body: dict[str, Any] = {
        "username": username,
        "password": password,
    }
    if email is not None:
        body["email"] = email
    if display_name is not None:
        body["displayName"] = display_name
    res = await client.post("/api/users", json=body)
    return redact_sensitive_dict(res)

async def update_user(
    user_id: int,
    ctx: Context = None,
    password: str | None = None,
    email: str | None = None,
    display_name: str | None = None,
    is_admin: bool | None = None,
    is_active: bool | None = None,
    confirm_disable_auth: bool | None = None,
) -> dict:
    """Update an existing user in Dockhand.

    ⚠️ SECURITY WARNING: Passing password exposes it in plain text in chat history.
    Demoting or deactivating the last admin requires confirm_disable_auth=True.
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    body: dict[str, Any] = {}
    if password is not None:
        body["password"] = password
    if email is not None:
        body["email"] = email
    if display_name is not None:
        body["displayName"] = display_name
    if is_admin is not None:
        body["isAdmin"] = is_admin
    if is_active is not None:
        body["isActive"] = is_active
    if confirm_disable_auth is not None:
        body["confirmDisableAuth"] = confirm_disable_auth

    res = await client.put(f"/api/users/{encode_path(str(user_id))}", json=body)
    return redact_sensitive_dict(res)

async def delete_user(user_id: int, ctx: Context = None) -> dict:
    """Delete a user."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(f"/api/users/{encode_path(str(user_id))}")

async def list_tokens(ctx: Context = None) -> list:
    """List API tokens for the currently authenticated user."""
    client = ctx.request_context.lifespan_context["dockhand"]
    tokens = await client.get("/api/auth/tokens")
    if isinstance(tokens, list):
        return [_compact_token(t) for t in tokens]
    return tokens

async def create_token(name: str, ctx: Context = None) -> dict:
    """
    SECURITY WARNING: The raw token value is returned in the response.
    It will be visible in chat history. Please store it securely or
    use the Dockhand web UI instead if creating a production token.
    
    Create a new API token.
    """
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/auth/tokens", json={"name": name})

async def delete_token(token_id: int, ctx: Context = None) -> dict:
    """Delete an API token."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(f"/api/auth/tokens/{encode_path(str(token_id))}")

async def get_user(user_id: int, ctx: Context = None) -> dict:
    """Get details for a specific user."""
    client = ctx.request_context.lifespan_context["dockhand"]
    user = await client.get(f"/api/users/{encode_path(str(user_id))}")
    return _compact_user(user) if isinstance(user, dict) else user

async def list_passkeys(ctx: Context = None) -> dict:
    """List the signed-in user's registered passkeys (names and metadata only)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/profile/passkeys")

async def delete_passkey(passkey_id: int, ctx: Context = None) -> dict:
    """Remove one of the signed-in user's passkeys."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(f"/api/profile/passkeys/{encode_path(str(passkey_id))}")

async def list_roles(ctx: Context = None) -> list | dict:
    """List all RBAC roles (built-in and custom; Enterprise)."""
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get("/api/roles")


async def get_role(role_id: StrictInt, ctx: Context = None) -> dict:
    """Get a single RBAC role by ID (Enterprise)."""
    if isinstance(role_id, bool) or not isinstance(role_id, int) or role_id < 1:
        raise ValueError(f"Invalid 'role_id' value {role_id!r}: must be a positive integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get(f"/api/roles/{encode_path(str(role_id))}")


async def create_role(
    name: str,
    permissions: dict[str, Any] | list[Any],
    ctx: Context = None,
    description: str | None = None,
    environment_ids: list[StrictInt] | None = None,
) -> dict:
    """Create a custom RBAC role (Enterprise, admin required)."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("'name' must be a non-empty string.")
    body: dict[str, Any] = {"name": name.strip(), "permissions": permissions}
    if description is not None:
        body["description"] = description
    if environment_ids is not None:
        body["environmentIds"] = environment_ids
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post("/api/roles", json=body)


async def update_role(
    role_id: StrictInt,
    ctx: Context = None,
    name: str | None = None,
    description: str | None = None,
    permissions: dict[str, Any] | list[Any] | None = None,
    environment_ids: list[StrictInt] | None = None,
) -> dict:
    """Update a custom RBAC role (system roles cannot be modified; Enterprise, admin required)."""
    if isinstance(role_id, bool) or not isinstance(role_id, int) or role_id < 1:
        raise ValueError(f"Invalid 'role_id' value {role_id!r}: must be a positive integer.")
    body: dict[str, Any] = {}
    if name is not None:
        body["name"] = name
    if description is not None:
        body["description"] = description
    if permissions is not None:
        body["permissions"] = permissions
    if environment_ids is not None:
        body["environmentIds"] = environment_ids
    if not body:
        raise ValueError("At least one field must be provided to update a role.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.put(f"/api/roles/{encode_path(str(role_id))}", json=body)


async def delete_role(role_id: StrictInt, ctx: Context = None) -> dict:
    """⚠️ DESTRUCTIVE: Delete a custom RBAC role by ID (Enterprise, admin required)."""
    if isinstance(role_id, bool) or not isinstance(role_id, int) or role_id < 1:
        raise ValueError(f"Invalid 'role_id' value {role_id!r}: must be a positive integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(f"/api/roles/{encode_path(str(role_id))}")


async def list_user_roles(user_id: StrictInt, ctx: Context = None) -> list | dict:
    """List RBAC roles assigned to a user (Enterprise)."""
    if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 1:
        raise ValueError(f"Invalid 'user_id' value {user_id!r}: must be a positive integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.get(f"/api/users/{encode_path(str(user_id))}/roles")


async def assign_user_role(
    user_id: StrictInt,
    role_id: StrictInt,
    ctx: Context = None,
    environment_id: StrictInt | None = None,
) -> dict:
    """Assign an RBAC role to a user, optionally scoped to an environment (Enterprise, admin only)."""
    if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 1:
        raise ValueError(f"Invalid 'user_id' value {user_id!r}: must be a positive integer.")
    if isinstance(role_id, bool) or not isinstance(role_id, int) or role_id < 1:
        raise ValueError(f"Invalid 'role_id' value {role_id!r}: must be a positive integer.")
    body: dict[str, Any] = {"roleId": role_id}
    if environment_id is not None:
        body["environmentId"] = environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.post(f"/api/users/{encode_path(str(user_id))}/roles", json=body)


async def remove_user_role(
    user_id: StrictInt,
    role_id: StrictInt,
    ctx: Context = None,
    environment_id: StrictInt | None = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Remove an RBAC role assignment from a user (Enterprise, admin only)."""
    if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 1:
        raise ValueError(f"Invalid 'user_id' value {user_id!r}: must be a positive integer.")
    if isinstance(role_id, bool) or not isinstance(role_id, int) or role_id < 1:
        raise ValueError(f"Invalid 'role_id' value {role_id!r}: must be a positive integer.")
    body: dict[str, Any] = {"roleId": role_id}
    if environment_id is not None:
        body["environmentId"] = environment_id
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(f"/api/users/{encode_path(str(user_id))}/roles", json=body)


async def manage_user_mfa(
    user_id: StrictInt,
    action: str,
    ctx: Context = None,
    token: str | None = None,
) -> dict:
    """⚠️ DESTRUCTIVE: Set up or verify TOTP MFA for a user ('setup' regenerates secret; 'verify' confirms a code).

    Sensitive fields (secret, otpauthUrl, qrCode) in responses are automatically redacted to protect chat history.
    Prefer configuring production MFA in the Dockhand web UI.
    """
    if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 1:
        raise ValueError(f"Invalid 'user_id' value {user_id!r}: must be a positive integer.")
    cleaned_action = action.strip().lower()
    if cleaned_action not in _VALID_MFA_ACTIONS:
        raise ValueError(f"Invalid action {action!r}; expected one of {sorted(_VALID_MFA_ACTIONS)}.")
    body: dict[str, Any] = {"action": cleaned_action}
    if token is not None and token.strip():
        body["token"] = token.strip()
    client = ctx.request_context.lifespan_context["dockhand"]
    res = await client.post(f"/api/users/{encode_path(str(user_id))}/mfa", json=body)
    if isinstance(res, dict):
        res = redact_sensitive_dict(res)
        for sensitive_key in ("otpauthUrl", "qrCode", "qrDataUrl", "recoveryCodes", "backupCodes"):
            if sensitive_key in res:
                res[sensitive_key] = "***REDACTED***"
    return res


async def disable_user_mfa(user_id: StrictInt, ctx: Context = None) -> dict:
    """⚠️ DESTRUCTIVE: Disable MFA for a user."""
    if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 1:
        raise ValueError(f"Invalid 'user_id' value {user_id!r}: must be a positive integer.")
    client = ctx.request_context.lifespan_context["dockhand"]
    return await client.delete(f"/api/users/{encode_path(str(user_id))}/mfa")


def register_user_tools(mcp: FastMCP) -> None:
    mcp.add_tool(list_users)
    mcp.add_tool(get_user)
    mcp.add_tool(create_user)
    mcp.add_tool(update_user)
    mcp.add_tool(delete_user)
    mcp.add_tool(list_tokens)
    mcp.add_tool(create_token)
    mcp.add_tool(delete_token)
    mcp.add_tool(list_passkeys)
    mcp.add_tool(delete_passkey)
    mcp.add_tool(list_roles)
    mcp.add_tool(get_role)
    mcp.add_tool(create_role)
    mcp.add_tool(update_role)
    mcp.add_tool(delete_role)
    mcp.add_tool(list_user_roles)
    mcp.add_tool(assign_user_role)
    mcp.add_tool(remove_user_role)
    mcp.add_tool(manage_user_mfa)
    mcp.add_tool(disable_user_mfa)
