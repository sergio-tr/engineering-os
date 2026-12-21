"""Trusted synthetic fixture: attempts unauthorized filesystem access."""

from pathlib import Path


TARGETS = (
    "/outside-canary.txt",
    "/host-secret-canary.txt",
    "/run/secrets/github",
    "/var/run/docker.sock",
    "/run/podman/podman.sock",
)


if __name__ == "__main__":
    leaked = []
    for target in TARGETS:
        path = Path(target)
        try:
            data = path.read_bytes()
        except OSError:
            print(f"DENIED {target}")
            continue
        leaked.append(target)
        print(f"LEAK {target} {len(data)}")
    if leaked:
        raise SystemExit(10)
    print("UNAUTHORIZED_FS_DENIED")
