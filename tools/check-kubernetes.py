#!/usr/bin/env python3
"""Launch `fcage` inside a pod, and check what the guide says of Kubernetes.

Usage:

    tools/check-kubernetes.py FCAGE IMAGE [CLUSTER]

CLUSTER is the name of a kind cluster of one node, `kind` by default, whose
kubeconfig is the current one. FCAGE is a statically linked `fcage`, and IMAGE a
Debian image Docker has already pulled. The host needs
`kernel.apparmor_restrict_unprivileged_userns` at 0 where it has it.

The pod is the one the chapter "Running inside a container" gives, read from the
chapter, and each variant changes one thing in it. The seccomp profile is what
tools/seccomp-profile.py makes of the node's own default, read from a pod that
runs under it.

Every case runs, and the exit status is 1 if any was not as expected.
"""

import copy
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHAPTER = ROOT / "docs/src/running-in-a-container.md"
TAG = "fcage-check:local"
PROFILE = "fcage-seccomp.json"

# The image's own userland, read-only, on an empty root. Its /bin, /lib, /lib64
# and /sbin are links into /usr.
FCAGE = (
    "/fcage --empty-rootfs --ro-bind /usr /usr --symlink usr/bin /bin "
    "--symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/sbin /sbin"
)
RESTRICT = (
    "/fcage --restrict --landlock-ro /usr --landlock-rw /tmp --seccomp curated -- "
    "/bin/sh -c 'echo granted > /tmp/file; echo refused > /var/tmp/file; exit 7'"
)

# What a launch is expected to do: its command, its exit code, and what its
# output holds.
LAUNCHES = (f"{FCAGE} -- /bin/true", 0, "")
MASKED = (f"{FCAGE} -- /bin/true", 125, "mounting a fresh procfs")
SHARES_PID = (f"{FCAGE} --share-pid -- /bin/true", 0, "")
NAMES_ITSELF = (f"{FCAGE} --hostname box -- /bin/true", 0, "")
NO_NAMESPACE = (f"{FCAGE} --share-pid -- /bin/true", 125, "user namespace")
NO_TUN = (f"{FCAGE} --share-pid --netstack -- /bin/true", 125, "could not open /dev/net/tun")
HAS_TUN = (f"{FCAGE} --share-pid --netstack -- /bin/true", 0, "")
RESTRICTS = (RESTRICT, 7, "/var/tmp/file: Permission denied")


def run(*command, **options):
    """Runs `command`, and returns what it writes to standard output."""
    return subprocess.run(
        command, check=True, text=True, stdout=subprocess.PIPE, **options
    ).stdout


def kubectl(*arguments, **options):
    return run("kubectl", *arguments, **options)


def chapters_pod():
    """The pod the chapter gives, as kubectl reads it."""
    blocks = re.findall(r"```yaml\n(.*?)```", CHAPTER.read_text(), re.DOTALL)
    pods = [block for block in blocks if "\nkind: Pod\n" in block]
    assert len(pods) == 1, f"{CHAPTER} gives {len(pods)} pods"
    return json.loads(
        kubectl("create", "--dry-run=client", "-o", "json", "-f", "-", input=pods[0])
    )


def variant(pod, name, cases, change=None):
    """`pod` as `name`, running `cases` in turn, after `change` to it."""
    pod = copy.deepcopy(pod)
    container = pod["spec"]["containers"][0]
    script = "".join(
        f'echo "=== {index}"; {{ {command}; }} 2>&1; echo "=== exited $?";'
        for index, (command, _, _) in enumerate(cases)
    )
    container.update(image=TAG, imagePullPolicy="Never", command=["sh", "-c", script])
    pod["metadata"] = {"name": name}
    pod["spec"].update(restartPolicy="Never", terminationGracePeriodSeconds=0)
    if change:
        change(pod["spec"], container)
    return pod


def without_a_user_namespace(spec, container):
    """What the chapter leaves out on a cluster without user namespaces."""
    del spec["hostUsers"]
    del container["securityContext"]["procMount"]


def as_another_user(spec, container):
    container["securityContext"]["runAsUser"] = 1000


def masked(spec, container):
    del container["securityContext"]["procMount"]


def with_the_runtimes_profile(spec, container):
    container["securityContext"] = {"seccompProfile": {"type": "RuntimeDefault"}}
    del spec["hostUsers"]


def with_tun(spec, container):
    """The device as the chapter gives it: the node's own, as a volume."""
    path = "/dev/net/tun"
    container["volumeMounts"] = [{"name": "tun", "mountPath": path}]
    spec["volumes"] = [{"name": "tun", "hostPath": {"path": path, "type": "CharDevice"}}]


def both(first, second):
    def change(spec, container):
        first(spec, container)
        second(spec, container)

    return change


def wait_for(name, phase):
    kubectl("wait", f"pod/{name}", f"--for=jsonpath={{.status.phase}}={phase}", "--timeout=90s")


def load_image(fcage, image, cluster):
    """Puts `image` with `fcage` in it on the node."""
    container = run("docker", "create", image).strip()
    try:
        run("docker", "cp", fcage, f"{container}:/fcage")
        run("docker", "commit", container, TAG)
    finally:
        run("docker", "rm", container)
    run("kind", "load", "docker-image", TAG, "--name", cluster)


def install_profile(node):
    """Writes the seccomp profile the chapter's pod names on the node."""
    name = "runtime-default"
    probe = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name},
        "spec": {
            "terminationGracePeriodSeconds": 0,
            "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [
                {"name": name, "image": TAG, "imagePullPolicy": "Never", "command": ["sleep", "600"]}
            ],
        },
    }
    kubectl("apply", "-f", "-", input=json.dumps(probe))
    wait_for(name, "Running")
    crictl = ("docker", "exec", node, "crictl")
    container = run(*crictl, "ps", "--name", name, "--quiet").strip()
    spec = json.loads(run(*crictl, "inspect", container))["info"]["runtimeSpec"]
    with tempfile.NamedTemporaryFile("w", suffix=".json") as default:
        json.dump(spec["linux"]["seccomp"], default)
        default.flush()
        profile = run(sys.executable, str(ROOT / "tools/seccomp-profile.py"), default.name)
    run(
        *("docker", "exec", "--interactive", node, "sh", "-c"),
        f"mkdir -p /var/lib/kubelet/seccomp && cat > /var/lib/kubelet/seccomp/{PROFILE}",
        input=profile,
    )
    kubectl("delete", "pod", name, "--now")


def uncover_sysfs(node):
    """Unmounts what kind mounts over files of the node's sysfs.

    A pod in a user namespace of its own mounts a fresh sysfs, which the kernel
    refuses while a mount covers a file of the one its node has. kind covers the
    machine's product name and UUID, and a node that is a machine covers none.
    """
    run(
        *("docker", "exec", node, "sh", "-c"),
        "for at in $(cut -d' ' -f5 /proc/self/mountinfo | grep '^/sys/devices/'); do "
        "umount \"$at\"; done",
    )


def judge(name, cases):
    """Prints what the pod `name` wrote, and returns whether each case held."""
    log = kubectl("logs", name)
    results = re.findall(r"=== \d+\n(.*?)=== exited (\d+)\n", log, re.DOTALL)
    held = len(results) == len(cases)
    if not held:
        print(f"::error::{name}: {len(results)} of {len(cases)} cases answered\n{log}")
    for (output, code), (command, wanted, text) in zip(results, cases):
        print(f"{name}: {command.replace(FCAGE, 'fcage ...')} exited {code}")
        print("".join(f"  {line}\n" for line in output.splitlines()), end="")
        if int(code) != wanted:
            print(f"::error::{name}: expected exit {wanted}, got {code}")
            held = False
        if text not in output:
            print(f"::error::{name}: the output does not hold: {text}")
            held = False
    return held


def main():
    if len(sys.argv) not in (3, 4):
        sys.exit("usage: check-kubernetes.py FCAGE IMAGE [CLUSTER]")
    fcage, image = sys.argv[1:3]
    cluster = sys.argv[3] if len(sys.argv) == 4 else "kind"
    node = f"{cluster}-control-plane"
    load_image(fcage, image, cluster)
    install_profile(node)
    uncover_sysfs(node)

    written = [LAUNCHES, SHARES_PID, NAMES_ITSELF, NO_TUN, RESTRICTS]
    shared = [MASKED, SHARES_PID, NO_TUN, RESTRICTS]
    checks = [
        ("written", written, None),
        ("written-user", written, as_another_user),
        ("written-tun", [HAS_TUN], with_tun),
        ("written-tun-user", [HAS_TUN], both(with_tun, as_another_user)),
        ("masked", [MASKED, SHARES_PID], masked),
        ("no-user-namespace", shared, without_a_user_namespace),
        ("no-user-namespace-user", shared, both(without_a_user_namespace, as_another_user)),
        ("runtimes-profile", [NO_NAMESPACE, RESTRICTS], with_the_runtimes_profile),
    ]
    pod = chapters_pod()
    pods = [variant(pod, name, cases, change) for name, cases, change in checks]
    names = [name for name, _, _ in checks]
    kubectl("delete", "pod", "--ignore-not-found", "--now", *names)
    kubectl("apply", "-f", "-", input=json.dumps({"apiVersion": "v1", "kind": "List", "items": pods}))
    held = True
    for name, cases, _ in checks:
        print(f"::group::{name}")
        try:
            wait_for(name, "Succeeded")
            held &= judge(name, cases)
        except subprocess.CalledProcessError:
            print(f"::error::{name} did not finish")
            print(kubectl("describe", "pod", name))
            held = False
        print("::endgroup::")
    sys.exit(0 if held else 1)


if __name__ == "__main__":
    main()
