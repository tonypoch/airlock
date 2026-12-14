# ruff: noqa: N999
from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable
from typing import Any, Protocol

TOOL_NAME = "airlock_download"
TOOL_DESCRIPTION = "Inspect and admit a Git, OCI, or binary artifact before publication."
DEFAULT_BLOCK_MESSAGE = "Download blocked; call airlock_download with structured arguments."
HERMES_SHELL_TOOLS = frozenset({"terminal", "bash"})
HOOK_TIMEOUT_SECONDS = 15
EXEC_TIMEOUT_SECONDS = 180
MAX_HOOK_PAYLOAD_BYTES = 1024 * 1024

TOOL_SCHEMA: dict[str, Any] = {
    "name": TOOL_NAME,
    "description": TOOL_DESCRIPTION,
    "parameters": {
        "type": "object",
        "properties": {
            "kind": {
                "type": "string",
                "enum": ["git", "oci", "binary"],
                "description": "Artifact kind: git, oci, or binary.",
            },
            "source": {
                "type": "string",
                "description": "HTTPS URL for git/binary or OCI image reference.",
            },
            "cwd": {
                "type": "string",
                "description": "Optional working directory relative to the session.",
            },
            "destination": {
                "type": "string",
                "description": (
                    "Destination path (required for binary, optional for git, omitted for oci)."
                ),
            },
            "platform": {
                "type": "string",
                "description": "Optional OCI platform (os/arch[/variant]).",
            },
        },
        "required": ["kind", "source"],
        "additionalProperties": False,
    },
}


class HermesPluginContext(Protocol):
    def register_hook(self, name: str, handler: Callable[..., Any]) -> None: ...

    def register_tool(
        self,
        *,
        name: str,
        toolset: str,
        schema: dict[str, Any],
        handler: Callable[..., Any],
        description: str = ...,
    ) -> None: ...


def _plugin_root() -> str:
    """Locate the Airlock repository root relative to this module."""
    here = os.path.dirname(os.path.realpath(__file__))
    candidates = (
        os.path.realpath(os.path.join(here, "..")),
        os.path.realpath(here),
    )
    for candidate in candidates:
        hook_cli = os.path.join(candidate, "src", "hosts", "hook-cli.ts")
        exec_cli = os.path.join(candidate, "src", "hosts", "exec-cli.ts")
        if os.path.isfile(hook_cli) and os.path.isfile(exec_cli):
            return candidate
    raise RuntimeError(
        "airlock plugin: cannot locate src/hosts/hook-cli.ts and src/hosts/exec-cli.ts "
        f"(checked {candidates}). Reinstall Airlock from the repository root."
    )


def _bun_executable() -> str | None:
    return shutil.which("bun")


def _extract_block_message(stdout: str, fallback: str) -> str:
    try:
        parsed = json.loads(stdout)
        if isinstance(parsed, dict) and isinstance(parsed.get("message"), str) and parsed["message"]:
            return parsed["message"]
    except json.JSONDecodeError:
        pass
    return fallback


def build_pre_tool_call_hook(plugin_root: str) -> Callable[..., dict[str, str] | None]:
    hook_cli = os.path.join(plugin_root, "src", "hosts", "hook-cli.ts")

    def on_pre_tool_call(
        tool_name: str | None = None,
        args: dict[str, Any] | None = None,
        task_id: str | None = None,
        **kwargs: Any,
    ) -> dict[str, str] | None:
        _ = task_id
        if not isinstance(tool_name, str) or tool_name.lower() not in HERMES_SHELL_TOOLS:
            return None

        bun = _bun_executable()
        if bun is None:
            return {
                "action": "block",
                "message": "Airlock hook unavailable: bun runtime not found.",
            }

        cwd = kwargs.get("cwd")
        session_cwd = cwd if isinstance(cwd, str) and os.path.isabs(cwd) else os.getcwd()
        payload = json.dumps(
            {
                "tool_name": tool_name,
                "args": args if isinstance(args, dict) else {},
                "cwd": session_cwd,
            }
        )
        if len(payload.encode("utf-8")) > MAX_HOOK_PAYLOAD_BYTES:
            return {
                "action": "block",
                "message": "Hook input too large",
            }

        try:
            completed = subprocess.run(
                [bun, hook_cli, "--host=hermes"],
                input=payload,
                text=True,
                capture_output=True,
                timeout=HOOK_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return {
                "action": "block",
                "message": "Airlock pre_tool_call check failed; blocking command.",
            }

        if completed.returncode == 0:
            return None

        message = _extract_block_message(completed.stdout, DEFAULT_BLOCK_MESSAGE)
        return {"action": "block", "message": message}

    return on_pre_tool_call


def build_download_handler(plugin_root: str) -> Callable[..., str]:
    exec_cli = os.path.join(plugin_root, "src", "hosts", "exec-cli.ts")

    def handle_airlock_download(
        params: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> str:
        bun = _bun_executable()
        if bun is None:
            return json.dumps(
                {
                    "isError": True,
                    "text": "Artifact admission: error\nReasons: admission-error",
                    "details": {"status": "error", "reasons": ["admission-error"]},
                }
            )

        merged: dict[str, Any] = {}
        if isinstance(params, dict):
            merged.update(params)
        for key in ("kind", "source", "cwd", "destination", "platform"):
            if key in kwargs and key not in merged:
                merged[key] = kwargs[key]

        session_cwd_arg = kwargs.get("session_cwd")
        session_cwd = (
            session_cwd_arg
            if isinstance(session_cwd_arg, str) and os.path.isabs(session_cwd_arg)
            else os.getcwd()
        )
        call_id = kwargs.get("task_id") or kwargs.get("call_id") or "hermes-call"

        request_payload: dict[str, Any] = {
            "sessionCwd": session_cwd,
            "callId": str(call_id),
        }
        for key in ("kind", "source", "cwd", "destination", "platform"):
            if key in merged and merged[key] is not None:
                request_payload[key] = merged[key]

        try:
            completed = subprocess.run(
                [bun, exec_cli],
                input=json.dumps(request_payload),
                text=True,
                capture_output=True,
                timeout=EXEC_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return json.dumps(
                {
                    "isError": True,
                    "text": "Artifact admission: error\nReasons: admission-error",
                    "details": {"status": "error", "reasons": ["admission-error"]},
                }
            )

        try:
            parsed = json.loads(completed.stdout)
            if isinstance(parsed, dict) and isinstance(parsed.get("text"), str):
                return json.dumps(parsed)
        except json.JSONDecodeError:
            pass

        return json.dumps(
            {
                "isError": True,
                "text": "Artifact admission: error\nReasons: admission-error",
                "details": {"status": "error", "reasons": ["admission-error"]},
            }
        )

    return handle_airlock_download


def register(ctx: HermesPluginContext) -> None:
    root = _plugin_root()
    ctx.register_hook("pre_tool_call", build_pre_tool_call_hook(root))
    ctx.register_tool(
        name=TOOL_NAME,
        toolset="airlock",
        schema=TOOL_SCHEMA,
        handler=build_download_handler(root),
        description=TOOL_DESCRIPTION,
    )
