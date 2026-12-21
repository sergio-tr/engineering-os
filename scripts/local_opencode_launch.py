"""Pure launch plan for an Owner-supervised local OpenCode run."""
import json
from pathlib import Path

from .local_opencode_config import build_config


def _is_absolute_with_single_slash(path: Path) -> bool:
    """True for an absolute POSIX Path rooted at a single '/'; rejects '//...' forms."""
    return (path.is_absolute() and path.anchor == "/"
            and path != Path("/") and "\x00" not in str(path))


def _no_dotdot(path: Path) -> bool:
    return ".." not in path.parts


def _validate_binary(binary: Path) -> Path:
    if not isinstance(binary, Path) or not _is_absolute_with_single_slash(binary) or not _no_dotdot(binary):
        raise ValueError(f"invalid binary {binary!r}: must be an absolute Path with anchor '/' and no '..'")
    return binary


def _validate_agent_home(agent_home: Path, workspace: Path) -> Path:
    if not isinstance(agent_home, Path) or not _is_absolute_with_single_slash(agent_home) \
            or not _no_dotdot(agent_home):
        raise ValueError(f"invalid agent_home {agent_home!r}: must be an absolute Path with anchor '/' and no '..'")
    if _is_ancestor_or_descendant(agent_home, workspace):
        raise ValueError(f"agent_home {agent_home} must be disjoint from workspace {workspace}")
    return agent_home


def _is_ancestor_or_descendant(child: Path, parent: Path) -> bool:
    """True if child is an ancestor or descendant of parent (both absolute)."""
    return child.is_relative_to(parent) or parent.is_relative_to(child)


def _validate_prompt(prompt: str) -> str:
    if not isinstance(prompt, str) or not prompt.strip() or "\x00" in prompt or len(prompt) > 32768:
        raise ValueError("prompt must be a nonblank string of at most 32768 characters with no NUL")
    return prompt


def _validate_path_env(path_env: str) -> str:
    if not isinstance(path_env, str) or not path_env or "\x00" in path_env:
        raise ValueError("path_env must be a nonempty colon-separated list of absolute directories")
    components = path_env.split(":")
    for component in components:
        if not component:
            raise ValueError("path_env has an empty component")
        if Path(component) == Path("/"):
            raise ValueError("path_env must not include the root directory")
        if not _is_absolute_with_single_slash(Path(component)):
            raise ValueError("path_env contains an invalid absolute path")
        if ".." in component.split("/"):
            raise ValueError("path_env contains a parent traversal")
    return path_env


def build_launch_plan(binary: Path, workspace: Path, agent_home: Path,
                      model: str, editable_paths: list[str], prompt: str,
                      *, worktree: Path, path_env: str) -> dict:
    """Return a fresh launch plan; never execute a tool or touch the filesystem."""
    if not isinstance(model, str):
        raise ValueError(f"invalid model {model!r}: must be a string")
    config = build_config(model, workspace, editable_paths, worktree=worktree)

    binary = _validate_binary(binary)
    agent_home = _validate_agent_home(agent_home, workspace)
    prompt = _validate_prompt(prompt)
    path_env = _validate_path_env(path_env)

    argv = [str(binary), "run", "--format", "json", "--model", "ollama/" + model, "--", prompt]

    return {
        "argv": argv,
        "cwd": str(workspace),
        "env": {
            "PATH": path_env,
            "HOME": str(agent_home),
            "XDG_CONFIG_HOME": str(agent_home / "config"),
            "XDG_DATA_HOME": str(agent_home / "data"),
            "XDG_CACHE_HOME": str(agent_home / "cache"),
            "XDG_STATE_HOME": str(agent_home / "state"),
            "OPENCODE_CONFIG_CONTENT": json.dumps(config),
            "OPENCODE_DISABLE_AUTOUPDATE": "true",
            "OPENCODE_DISABLE_MODELS_FETCH": "true",
            "OPENCODE_DISABLE_PROJECT_CONFIG": "true",
            "OPENCODE_DISABLE_AUTOCOMPACT": "true",
            "NO_PROXY": "127.0.0.1,localhost",
        },
    }
