#!/usr/bin/env bash
# Launch `fcage` inside a container engine's containers, and check what the
# guide's "Running inside a container" chapter says of each configuration: the
# diagnosis a launch is refused with, and each remedy the chapter gives.
#
# Usage:
#
#     tools/check-container.sh ENGINE FCAGE SECCOMP_PROFILE IMAGE
#
# ENGINE is `docker`, `podman` for Podman as root, through sudo,
# `podman-rootless` for Podman as the calling user, or `gvisor` for Docker with
# gVisor's runtime. For gVisor, Docker holds that runtime under two names:
# `runsc`, with its own defaults, and `runsc-cage`, with the options the guide
# gives, `--in-sandbox-cgroup=v2` and `--landlock=enabled`. FCAGE is a statically
# linked `fcage`, since the image has a C library of its own. SECCOMP_PROFILE is what
# tools/seccomp-profile.py makes of the engine's default profile. IMAGE is a
# Debian image the engine has already pulled.
#
# Docker, and Podman as root, need `kernel.apparmor_restrict_unprivileged_userns`
# at 0 where the host has it. Rootless Podman does not.
#
# Every case runs, and the exit status is 1 if any was not as expected.
set -uo pipefail

if [ $# -ne 4 ]; then
    echo "usage: $0 docker|podman|podman-rootless|gvisor FCAGE SECCOMP_PROFILE IMAGE" >&2
    exit 2
fi
fcage=$(realpath "$2")
seccomp=(--security-opt "seccomp=$(realpath "$3")")
image=$4
unconfined=(--security-opt apparmor=unconfined)

# needed: what every launch of a sandbox needs under this engine, short of the
# procfs. unmasked: what unmasks the procfs.
case $1 in
    docker)
        engine=(docker)
        needed=("${seccomp[@]}" "${unconfined[@]}")
        unmasked=(--security-opt systempaths=unconfined)
        ;;
    podman)
        engine=(sudo podman)
        needed=("${unconfined[@]}")
        unmasked=(--security-opt 'unmask=/proc/*')
        ;;
    podman-rootless)
        engine=(podman)
        needed=()
        unmasked=(--security-opt 'unmask=/proc/*')
        ;;
    gvisor)
        # gVisor applies the seccomp profile and no AppArmor profile, and its
        # procfs is its own, so a fresh one mounts whatever Docker masks.
        engine=(docker)
        needed=("${seccomp[@]}" --runtime=runsc-cage)
        unmasked=()
        ;;
    *)
        echo "$0: no engine named $1" >&2
        exit 2
        ;;
esac

# The image's own userland, read-only, on an empty root. Its /bin, /lib, /lib64
# and /sbin are links into /usr.
userland=(--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib
    --symlink usr/lib64 /lib64 --symlink usr/sbin /sbin)
stderr=$(mktemp)
trap 'rm -f "$stderr"' EXIT
failed=0

fail() {
    echo "::error::${engine[*]}: $*"
    failed=1
}

# container ENGINE_OPTIONS... IMAGE COMMAND...
container() {
    "${engine[@]}" run --rm --pull=never -v "$fcage:/fcage:ro" "$@"
}

# expect CODE TEXT ACTUAL_CODE
# Checks the exit code of what wrote $stderr, and that it holds TEXT where one
# is given.
expect() {
    sed 's/^/  stderr: /' "$stderr"
    if [ "$3" != "$1" ]; then
        fail "expected exit $1, got $3"
    elif [ -n "$2" ] && ! grep -qF -- "$2" "$stderr"; then
        fail "standard error does not hold: $2"
    fi
}

# launch CODE TEXT -- ENGINE_OPTIONS... -- FCAGE_OPTIONS...
# Runs `/bin/true` in a sandbox inside the image.
launch() {
    local want=$1 text=$2 options=() code=0
    shift 3
    while [ "$1" != -- ]; do options+=("$1"); shift; done
    shift
    container "${options[@]}" "$image" \
        /fcage --empty-rootfs "${userland[@]}" "$@" -- /bin/true 2> "$stderr" || code=$?
    echo "${engine[*]} ${options[*]} / fcage $* exited $code"
    expect "$want" "$text" "$code"
}

# restrict ENGINE_OPTIONS...
# Runs a command under the restriction fallback, which writes to a directory it
# is granted and to one it is not. The container then makes the refused write
# itself, so a refusal that has some other cause fails the case.
restrict() {
    local code=0
    # shellcheck disable=SC2016 # the container's shell expands it
    container "$@" "$image" sh -c '
        /fcage --restrict --landlock-ro /usr --landlock-rw /tmp --seccomp curated -- \
            /bin/sh -c "echo granted > /tmp/file; echo refused > /var/tmp/file; exit 7"
        code=$?
        [ "$code" -eq 7 ] || { echo "the restricted command exited $code, not 7" >&2; exit 1; }
        [ "$(cat /tmp/file)" = granted ] || { echo "the granted write did not land" >&2; exit 1; }
        [ ! -e /var/tmp/file ] || { echo "the write outside the grants landed" >&2; exit 1; }
        echo control > /var/tmp/file || { echo "the control write failed" >&2; exit 1; }
    ' 2> "$stderr" || code=$?
    echo "${engine[*]} $* / fcage --restrict exited $code"
    expect 0 "/var/tmp/file: Permission denied" "$code"
}

if [ "$1" = gvisor ]; then
    echo "::group::The restriction fallback confines a command, where gVisor offers Landlock"
    restrict --runtime=runsc-cage
    restrict --runtime=runsc-cage --user 1000:1000
    echo "::endgroup::"
    echo "::group::A sandbox launches, with its seccomp and Landlock rules"
    confined=(--hostname box --seccomp curated --landlock-ro /usr)
    launch 0 "" -- "${needed[@]}" -- "${confined[@]}"
    launch 0 "" -- "${needed[@]}" --user 1000:1000 -- "${confined[@]}"
    echo "::endgroup::"
    echo "::group::Docker's own seccomp profile refuses the namespaces"
    launch 125 "user namespace" -- --runtime=runsc-cage --
    echo "::endgroup::"
    echo "::group::gVisor's own defaults refuse a cgroup namespace, and offer no Landlock"
    launch 125 "unsharing the namespaces" -- "${seccomp[@]}" --runtime=runsc --
    code=0
    container --runtime=runsc "$image" \
        /fcage --restrict --landlock-ro / -- /bin/true 2> "$stderr" || code=$?
    expect 125 "the kernel offers no Landlock" "$code"
    echo "::endgroup::"
    echo "::group::gVisor holds no seccomp listener, and configures no tap interface"
    launch 125 "" -- "${needed[@]}" -- --seccomp curated --seccomp-reports
    launch 125 "the tap interface" -- "${needed[@]}" --device /dev/net/tun -- --netstack
    report=$(container "${needed[@]}" "$image" /fcage --host-report)
    grep -A2 '^\[seccomp-listener\]' <<< "$report"
    grep -qF 'the kernel installs no seccomp filter with a listener' <<< "$report" \
        || fail "the host report does not say there is no listener"
    echo "::endgroup::"
    exit "$failed"
fi

echo "::group::The restriction fallback confines a command in a container given no options"
restrict
restrict --user 1000:1000
echo "::endgroup::"

echo "::group::The masked procfs refuses a fresh one, with the remedies named"
launch 125 "mounting a fresh procfs" -- "${needed[@]}" --
for remedy in systempaths=unconfined 'unmask=/proc/*'; do
    grep -qF -- "$remedy" "$stderr" || fail "standard error does not name $remedy"
done
echo "::endgroup::"

echo "::group::Sharing the PID namespace launches"
launch 0 "" -- "${needed[@]}" -- --share-pid
launch 0 "" -- "${needed[@]}" --user 1000:1000 -- --share-pid
echo "::endgroup::"

echo "::group::An unmasked procfs launches"
launch 0 "" -- "${needed[@]}" "${unmasked[@]}" --
launch 0 "" -- "${needed[@]}" "${unmasked[@]}" --user 1000:1000 --
echo "::endgroup::"

case $1 in
    docker)
        echo "::group::Docker's own seccomp profile refuses the namespaces"
        launch 125 "user namespace" -- "${unconfined[@]}" -- --share-pid
        echo "::endgroup::"
        echo "::group::Docker's own AppArmor profile refuses the mounts, and is named"
        launch 125 'the AppArmor profile "docker-default" in enforce mode' \
            -- "${seccomp[@]}" "${unmasked[@]}" --
        echo "::endgroup::"
        ;;
    podman*)
        echo "::group::Podman's own seccomp profile refuses a hostname alone"
        launch 125 "setting the hostname" -- "${needed[@]}" "${unmasked[@]}" -- --hostname box
        launch 0 "" -- "${needed[@]}" "${seccomp[@]}" "${unmasked[@]}" -- --hostname box
        echo "::endgroup::"
        ;;
esac
if [ "$1" = podman ]; then
    # The profile's name goes on with Podman's version.
    echo "::group::Podman's own AppArmor profile refuses the mounts, and is named"
    launch 125 'the AppArmor profile "containers-default-' -- "${unmasked[@]}" --
    echo "::endgroup::"
fi

echo "::group::A network stack needs the tun device, and no capability"
launch 125 "could not open /dev/net/tun" -- "${needed[@]}" -- --share-pid --netstack
launch 0 "" -- "${needed[@]}" --device /dev/net/tun -- --share-pid --netstack
launch 0 "" -- "${needed[@]}" --device /dev/net/tun --user 1000:1000 -- --share-pid --netstack
echo "::endgroup::"

echo "::group::The container's cgroup filesystem is read-only"
mounted=$(container "$image" grep ' /sys/fs/cgroup ' /proc/self/mountinfo)
echo "$mounted"
[[ $mounted == *" /sys/fs/cgroup ro,"* ]] || fail "the cgroup filesystem is not read-only"
echo "::endgroup::"

exit "$failed"
