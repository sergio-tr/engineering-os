"""Host subprocess environment for the supported local rootless runtime."""

import os


def podman_host_env() -> dict[str, str]:
    # HOME/XDG select local storage and configuration. The session bus is used
    # by rootless systemd cgroup delegation. None is forwarded by guest argv.
    allowed = (
        "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL",
        "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
        "DBUS_SESSION_BUS_ADDRESS",
    )
    env = {key: os.environ[key] for key in allowed if key in os.environ}
    env.setdefault("PATH", os.defpath)
    return env
