#!/usr/bin/env bash
# Launch `fcage` inside a Firecracker microVM, and check that a sandbox there
# has everything it has on a host.
#
# Usage:
#
#     tools/check-microvm.sh FCAGE FIRECRACKER KERNEL ROOTFS_TARBALL
#
# FCAGE is a statically linked `fcage`. FIRECRACKER is the `firecracker` binary,
# and KERNEL an uncompressed guest kernel for it, built with the tun driver and
# Landlock. ROOTFS_TARBALL is an Alpine minirootfs, which is both the guest's
# root and the sandboxes'. It needs /dev/kvm, cpio, and mkfs.ext4 1.43 or later,
# and no privilege.
#
# The guest boots twice: once from a disk, as a microVM does, and once with the
# initramfs as its root, where the kernel refuses `pivot_root`. Its init is a
# shell script that makes no process group of its own, as many a microVM's is.
#
# Every case runs, and the exit status is 1 if any was not as expected.
set -euo pipefail

if [ $# -ne 4 ]; then
    echo "usage: $0 FCAGE FIRECRACKER KERNEL ROOTFS_TARBALL" >&2
    exit 2
fi
firecracker=$(realpath "$2")
kernel=$(realpath "$3")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir "$work/root"
tar -xzf "$4" --no-same-owner -C "$work/root"
install -m 755 "$1" "$work/root/usr/bin/fcage"

# What both boots run first, and the cases' own helpers.
cat > "$work/common" << 'EOF'
#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root
mount -t proc -o nosuid,nodev,noexec proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs dev /dev 2> /dev/null
# The image was made by a user, whose ids and umask its files have.
chown -R 0:0 /bin /etc /lib /root /sbin /srv /tmp /usr
chmod 1777 /tmp
adduser -D -u 1000 user
touch /etc/resolv.conf
mkdir -p /srv/rootfs
cp -a /bin /etc /lib /sbin /usr /srv/rootfs/
failed=0
fail() { echo "FAIL $*"; failed=1; }
# expect CODE TEXT USER COMMAND: runs COMMAND with a shell as USER, and checks
# its exit code, and that what it writes holds TEXT where one is given.
expect() {
    su "$3" -s /bin/sh -c "$4" > /out 2>&1 < /dev/null
    code=$?
    echo "$3: $4: exited $code"
    sed 's/^/  /' /out
    [ "$code" = "$1" ] || fail "expected exit $1, got $code"
    [ -z "$2" ] || grep -qF -- "$2" /out || fail "the output does not hold: $2"
}
finish() {
    [ "$failed" = 0 ] && echo "MICROVM PASS"
    reboot -f
}
EOF

# The guest's own address, with a page to fetch at it: port 80 a rule allows,
# and port 81 none does.
cat > "$work/disk-init" << 'EOF'
. /common
chmod 666 /dev/net/tun
mkdir -p /dev/shm && mount -t tmpfs -o mode=1777 shm /dev/shm
mount -t cgroup2 cgroup2 /sys/fs/cgroup
ip link set lo up
ip addr add 192.0.2.1/32 dev lo
cat > /serve << 'SERVE'
#!/bin/sh
while read -r line; do case $line in ?) break ;; esac; done
printf 'HTTP/1.0 200 OK\r\n\r\nserved\n'
SERVE
chmod 755 /serve
for port in 80 81; do nc -lk -s 192.0.2.1 -p "$port" -e /serve & done
for try in 1 2 3 4 5 6 7 8 9 10; do
    wget -qO- http://192.0.2.1:80/ && wget -qO- http://192.0.2.1:81/ && break
    sleep 0.1
done > /dev/null 2>&1

# The init is in a process group made outside its PID namespace, which has no
# id there, and so is what it starts.
[ "$(cut -d' ' -f5 /proc/self/stat)" = 0 ] || fail "the init has a process group of its own"

echo "== The host report"
fcage --host-report > /report
cat /report
for facility in user-namespaces seccomp seccomp-listener procfs tun; do
    grep -A1 "^\[$facility\]" /report | grep -q 'available = true' || fail "$facility is not available"
done
grep -q '^abi = [1-9]' /report || fail "there is no Landlock"

echo "== A hardened sandbox with a network stack"
hardened="fcage --rootfs /srv/rootfs --seccomp curated --seccomp-reports"
for tree in /usr /bin /lib /etc; do hardened="$hardened --landlock-ro $tree"; done
hardened="$hardened --netstack --netstack-allow 192.0.2.1:80 --"
for user in root user; do
    expect 0 "" "$user" "fcage --rootfs /srv/rootfs -- /bin/true"
    expect 0 served "$user" "$hardened /usr/bin/wget -T 5 -qO- http://192.0.2.1:80/"
    expect 1 "" "$user" "$hardened /usr/bin/wget -T 5 -qO- http://192.0.2.1:81/"
done

echo "== An overlay root, whose changes stay in its upper layer"
# The launch makes the overlay's work directory beside the upper.
mkdir /srv/overlay && chown user /srv/overlay
expect 0 "" user "fcage --overlay-lower /srv/rootfs --overlay-upper /srv/overlay/upper -- /bin/touch /made"
[ -e /srv/overlay/upper/made ] || fail "the upper layer does not hold the change"
[ ! -e /srv/rootfs/made ] || fail "the lower layer holds the change"

echo "== A cgroup limit"
mkdir /sys/fs/cgroup/fcage
echo +pids > /sys/fs/cgroup/cgroup.subtree_control
echo +pids > /sys/fs/cgroup/fcage/cgroup.subtree_control
limited="fcage --rootfs /srv/rootfs --cgroup-parent /sys/fs/cgroup/fcage --cgroup pids-max=8 --"
expect 0 "" root "$limited /bin/true"
expect 2 "can't fork" root "$limited /bin/sh -c 'for i in 1 2 3 4 5 6 7 8 9; do sleep 1 & done'"

echo "== The restriction fallback"
expect 7 "/etc/refused: Permission denied" root "fcage --restrict --landlock-ro / --landlock-rw /tmp --seccomp curated -- /bin/sh -c 'echo granted > /tmp/granted; echo x > /etc/refused; exit 7'"
[ "$(cat /tmp/granted)" = granted ] || fail "the granted write did not land"
finish
EOF

cat > "$work/initramfs-init" << 'EOF'
. /common
echo "== The initramfs as the root refuses a sandbox, and not the restriction fallback"
expect 125 "pivoting into the rootfs" root "fcage --rootfs /srv/rootfs -- /bin/true"
expect 0 "" root "fcage --restrict --landlock-ro / --seccomp curated -- /bin/true"
finish
EOF

# boot NAME INITRD: boots the guest whose root disk is NAME.ext4, or whose root
# is INITRD where one is given, and shows its console.
boot() {
    local source='"boot_args":"console=ttyS0 reboot=k panic=1 pci=off quiet init=/init"' drives=''
    if [ -n "$2" ]; then
        source="${source/ init=/ rdinit=}"',"initrd_path":"'"$2"'"'
    else
        drives='{"drive_id":"root","path_on_host":"'"$work/$1.ext4"'","is_root_device":true,"is_read_only":false}'
    fi
    cat > "$work/$1.json" << EOF
{"boot-source":{"kernel_image_path":"$kernel",$source},
 "drives":[$drives],
 "machine-config":{"vcpu_count":2,"mem_size_mib":512}}
EOF
    timeout 120 "$firecracker" --no-api --config-file "$work/$1.json" < /dev/null \
        | tr -d '\r' | tee "$work/$1.log" || true
    grep -q '^MICROVM PASS$' "$work/$1.log" || {
        echo "::error::the $1 guest did not pass"
        failed=1
    }
}

failed=0
install -m 755 "$work/common" "$work/root/common"
for name in disk initramfs; do
    { echo '#!/bin/sh'; cat "$work/$name-init"; } > "$work/root/init"
    chmod 755 "$work/root/init"
    echo "::group::A guest whose root is its $name"
    if [ "$name" = disk ]; then
        mkfs.ext4 -q -d "$work/root" "$work/disk.ext4" 256M
        boot disk ""
    else
        (cd "$work/root" && find . | cpio --quiet -o -H newc) > "$work/initramfs.cpio"
        boot initramfs "$work/initramfs.cpio"
    fi
    echo "::endgroup::"
done
exit "$failed"
