#!/usr/bin/env python3
"""Run a command inside a user+mount namespace this VM permits.

Why this exists: the VM's root user lacks CAP_SYS_ADMIN in the host
namespace (no iptables, no bridge, no container netns), and NoNewPrivs=1
neuters the setuid newuidmap/newgidmap helpers, so neither rootful Docker
nor stock rootless Podman can run containers here. But this root user CAN
create a nested user namespace and write a single-uid map for it (it holds
CAP_SETUID in the cell namespace), and inside that namespace it has full
capabilities — including creating container network namespaces. Note the
kernel permits only a single-uid map here (UID_COUNT = 1), so containers
run as that one mapped uid; images that need other uids (e.g. postgres
dropping to uid 999) need care — see labs/README.md.

Usage:
    labs/podman-userns.sh podman run --rm hello-world
    labs/podman-userns.sh podman-compose -f labs/docker-compose.yml up -d

Everything after the script name is executed inside the namespace.
State (images, containers) lives in the normal Podman paths; always invoke
Podman through this wrapper so it sees the same namespaces.
"""
import os
import subprocess
import sys

UID_COUNT = 1


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: podman-userns.sh <command> [args...]", file=sys.stderr)
        return 2
    # Fork first: the kernel only lets a freshly-forked child write a
    # multi-uid map for the namespace it just created (the exec'd Python
    # process itself gets EPERM on the same write).
    pid = os.fork()
    if pid != 0:
        _, status = os.waitpid(pid, 0)
        if os.WIFEXITED(status):
            return os.WEXITSTATUS(status)
        return 128 + os.WTERMSIG(status)
    # 1. New user namespace; map the whole cell uid/gid range into it.
    # (Only a single-uid map is permitted here; see the header note.)
    os.unshare(os.CLONE_NEWUSER)
    with open("/proc/self/setgroups", "w") as f:
        f.write("deny")
    with open("/proc/self/uid_map", "w") as f:
        f.write(f"0 0 {UID_COUNT}")
    with open("/proc/self/gid_map", "w") as f:
        f.write(f"0 0 {UID_COUNT}")
    # 2. Private mount namespace; share / so container mounts propagate.
    os.unshare(os.CLONE_NEWNS)
    try:
        subprocess.run(["mount", "--make-rshared", "/"], check=False,
                       capture_output=True)
    except OSError:
        pass  # Podman only warns about non-shared /; not fatal.
    # 3. New PID namespace, so the container can mount a proc that this
    # user namespace owns (a proc mount for a foreign PID namespace is
    # refused). A PID namespace only takes effect for children, so fork.
    os.unshare(os.CLONE_NEWPID)
    pid2 = os.fork()
    if pid2 != 0:
        _, status = os.waitpid(pid2, 0)
        if os.WIFEXITED(status):
            os._exit(os.WEXITSTATUS(status))
        os._exit(128 + os.WTERMSIG(status))
    # 4. We are now uid 0 with capabilities inside the namespace, and
    # PID 1 of a fresh PID namespace.
    os.execvp(sys.argv[1], sys.argv[1:])
    return 1  # execvp only returns on error


if __name__ == "__main__":
    raise SystemExit(main())
