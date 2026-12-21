"""Pure configuration builder for Owner-supervised local OpenCode runs."""

import re
from pathlib import Path


MODEL_TAGS = {"mimo-v2.6:9b-q4_K_M", "qwen3:8b"}
PATH_PATTERN = re.compile(r"(?:scripts|src|tests)/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_]+[.]py")


def build_config(model: str, workspace: Path, editable_paths: list[str], *, worktree: Path) -> dict:
    """Return a fresh local-only OpenCode configuration; never execute tools."""
    if not isinstance(model, str) or model not in MODEL_TAGS:
        raise ValueError(f"model tag {model!r} not approved")

    if not isinstance(workspace, Path) or not workspace.is_absolute() \
            or ".." in workspace.parts or workspace == Path("/"):
        raise ValueError("workspace must be an absolute pathlib.Path without '..' and not '/'")
    # Global worktree permission patterns contain the workspace prefix. Reject
    # nonliteral components rather than letting them become wildcard rules.
    if workspace.anchor != "/" or any(
            not re.fullmatch(r"[A-Za-z0-9._-]+", part)
            for part in workspace.parts[1:]):
        raise ValueError("workspace must contain only literal POSIX path components")
    if not isinstance(worktree, Path) or not worktree.is_absolute() \
            or ".." in worktree.parts or worktree not in (workspace, Path("/")):
        raise ValueError("worktree must be an absolute pathlib.Path equal to workspace or '/'")

    if not isinstance(editable_paths, list) or not editable_paths or len(editable_paths) > 16:
        raise ValueError("editable_paths must be a list of 1 to 16 paths")
    exact = {}
    for path in editable_paths:
        if not isinstance(path, str) or not PATH_PATTERN.fullmatch(path) \
                or path in exact or "\\" in path:
            raise ValueError(f"invalid editable path {path!r}")
        exact[path] = None

    edit_rules = {"*": "deny"}
    for path in editable_paths:
        rule = Path(workspace, path).relative_to(worktree).as_posix()
        edit_rules[rule] = "allow"

    return {
        "enabled_providers": ["ollama"],
        "model": "ollama/" + model,
        "small_model": "ollama/" + model,
        "autoupdate": False,
        "provider": {
            "ollama": {
                "npm": "@ai-sdk/openai-compatible",
                "name": "Ollama Local",
                "options": {"baseURL": "http://127.0.0.1:11434/v1"},
                "models": {
                    model: {
                        "name": model,
                        "reasoning": True,
                        "tool_call": True,
                        "limit": {"context": 16384, "output": 8192},
                    }
                },
            }
        },
        "permission": {
            "*": "deny",
            "read": "allow",
            "glob": "allow",
            "grep": "allow",
            "edit": edit_rules,
            "bash": "deny",
            "task": "deny",
            "external_directory": "deny",
            "webfetch": "deny",
            "websearch": "deny",
        },
    }
