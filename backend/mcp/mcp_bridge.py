from dataclasses import dataclass, field
import json
import os
from typing import Any, Callable
import requests


@dataclass
class MCPToolDefinition:
    """Standardized MCP tool contract exposed to agents."""

    name: str
    server_name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    remote_endpoint: str | None = None
    read_only: bool = True
    timeout_sec: float = 8.0

    def to_llm_tool_spec(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": f"[{self.server_name}] {self.description}",
                "parameters": self.parameters,
            },
        }


@dataclass
class MCPResourceRef:
    """Standardized MCP resource URI for runbooks, configs, and incident docs."""

    uri: str
    server_name: str
    title: str
    mime_type: str = "application/json"
    metadata: dict[str, Any] = field(default_factory=dict)


class MCPToolRegistry:
    """Central registry of MCP tools and resources across connected systems."""

    def __init__(self) -> None:
        self._tools: dict[str, MCPToolDefinition] = {}
        self._resources: dict[str, MCPResourceRef] = {}

    def register_tool(self, tool: MCPToolDefinition) -> None:
        self._tools[tool.name] = tool

    def register_resource(self, resource: MCPResourceRef) -> None:
        self._resources[resource.uri] = resource

    def get_tool(self, name: str) -> MCPToolDefinition | None:
        return self._tools.get(name)

    def list_tools(self) -> list[MCPToolDefinition]:
        return list(self._tools.values())

    def list_resources(self) -> list[MCPResourceRef]:
        return list(self._resources.values())

    def to_openai_tools(self, allowed_names: list[str] | None = None) -> list[dict[str, Any]]:
        specs: list[dict[str, Any]] = []
        for tool in self._tools.values():
            if allowed_names is not None and tool.name not in allowed_names:
                continue
            specs.append(tool.to_llm_tool_spec())
        return specs


class MCPClientBridge:
    """
    Executes MCP tool calls either via registered local/adapter handlers
    or over HTTP JSON-RPC MCP servers with timeout and normalized error envelopes.
    """

    def __init__(self, registry: MCPToolRegistry, auth_headers_by_server: dict[str, dict[str, str]] | None = None) -> None:
        self.registry = registry
        self.auth_headers_by_server = auth_headers_by_server or {}

    @staticmethod
    def _redact_sensitive(obj: Any) -> Any:
        sensitive_keys = {"token", "secret", "password", "authorization", "api_key", "apikey", "pat"}
        if isinstance(obj, dict):
            cleaned: dict[str, Any] = {}
            for k, v in obj.items():
                if str(k).lower() in sensitive_keys:
                    cleaned[k] = "[REDACTED]"
                else:
                    cleaned[k] = MCPClientBridge._redact_sensitive(v)
            return cleaned
        if isinstance(obj, list):
            return [MCPClientBridge._redact_sensitive(item) for item in obj]
        return obj

    def call_tool(self, tool_name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        args = arguments or {}
        tool = self.registry.get_tool(tool_name)
        if tool is None:
            return {
                "ok": False,
                "mcp_server": "unknown",
                "tool": tool_name,
                "error": f"MCP tool '{tool_name}' is not registered.",
            }

        try:
            if tool.handler is not None:
                raw_result = tool.handler(args)
            elif tool.remote_endpoint:
                headers = {"Content-Type": "application/json"}
                headers.update(self.auth_headers_by_server.get(tool.server_name, {}))
                rpc_payload = {
                    "jsonrpc": "2.0",
                    "id": f"mcp-{tool.name}",
                    "method": "tools/call",
                    "params": {
                        "name": tool.name,
                        "arguments": args,
                    },
                }
                resp = requests.post(
                    tool.remote_endpoint,
                    headers=headers,
                    json=rpc_payload,
                    timeout=tool.timeout_sec,
                )
                resp.raise_for_status()
                body = resp.json()
                raw_result = body.get("result", body)
            else:
                return {
                    "ok": False,
                    "mcp_server": tool.server_name,
                    "tool": tool.name,
                    "error": "No handler or remote_endpoint configured for MCP tool.",
                }

            return {
                "ok": True,
                "mcp_server": tool.server_name,
                "tool": tool.name,
                "data": self._redact_sensitive(raw_result),
            }
        except Exception as exc:
            return {
                "ok": False,
                "mcp_server": tool.server_name,
                "tool": tool.name,
                "error": str(exc),
            }


def build_default_mcp_registry(
    github_fetcher: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    observability_fetcher: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> MCPToolRegistry:
    """
    Creates a default MCP registry wired to environment-configured remote MCP servers
    if present, or pluggable connector callables.
    """
    registry = MCPToolRegistry()

    github_mcp_url = os.getenv("MCP_GITHUB_SERVER_URL", "").strip() or None
    obs_mcp_url = os.getenv("MCP_OBSERVABILITY_SERVER_URL", "").strip() or None

    registry.register_tool(
        MCPToolDefinition(
            name="mcp_github_recent_commits",
            server_name="github-mcp",
            description="Fetch recent commits, changed files, and authors for a repository or service window.",
            parameters={
                "type": "object",
                "properties": {
                    "repo": {"type": "string", "description": "Repository name or owner/repo."},
                    "path_prefix": {"type": "string", "description": "Optional file/folder path filter."},
                    "limit": {"type": "integer", "description": "Max commits to inspect (default 10)."},
                },
                "required": ["repo"],
            },
            handler=github_fetcher,
            remote_endpoint=github_mcp_url,
        )
    )

    registry.register_tool(
        MCPToolDefinition(
            name="mcp_observability_error_spikes",
            server_name="observability-mcp",
            description="Query error rate spikes, status codes, and recent logs for a service or endpoint.",
            parameters={
                "type": "object",
                "properties": {
                    "service": {"type": "string", "description": "Target service or component identifier."},
                    "window_minutes": {"type": "integer", "description": "Lookback window in minutes (default 30)."},
                },
                "required": ["service"],
            },
            handler=observability_fetcher,
            remote_endpoint=obs_mcp_url,
        )
    )

    registry.register_resource(
        MCPResourceRef(
            uri="runbook://incident-triage/severity-matrix",
            server_name="runbooks-mcp",
            title="Incident Severity & Escalation Matrix",
        )
    )

    return registry