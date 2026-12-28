# A foreign-architecture test run

You can test software for another architecture without a second machine. For
example, an x86_64 host can compile and run a test suite in an arm64 root
filesystem. The kernel's `binfmt_misc` feature makes this possible. If a program
is for an architecture the host can't run, the kernel starts it through an
interpreter, `qemu-user`. The rest is an ordinary sandbox.

The [Debian provisioner](debian.md) can create a root for the architectures that
both Debian and `qemu-user` support. Unless the host can run them itself, all
the programs in that root run under emulation. This includes the ones that the
bootstrap runs. The library has an example that does all of this:

```sh
cross-arch-test --rootfs ./trixie-arm64 --cache ./deb-cache
```

It creates an arm64 Debian root with a C compiler, compiles a program in it, and
runs the program. The compiler, the linker and the program are all arm64
binaries on an x86_64 host.

## What the host has to provide

The host needs a `qemu-user` handler for the target architecture. The handler
has to be registered and enabled, with the **fix-binary** (`F`) flag. On Debian
and Ubuntu, install the `qemu-user-static` and `binfmt-support` packages. The
registration then looks like this:

```text
$ cat /proc/sys/fs/binfmt_misc/qemu-aarch64
enabled
interpreter /usr/libexec/qemu-binfmt/aarch64-binfmt-P
flags: POF
offset 0
magic 7f454c460201010000000000000000000200b700
mask ffffffffffffff00fffffffffffffffffeffffff
```

The host chooses the name, so yours can be different, such as
`qemu-aarch64-static`. The kernel compares the start of each program with the
`magic` of every handler, and the library finds the right handler in the same
way.

A foreign sandbox needs the `F` flag. Normally, the kernel looks up the
interpreter's path when it runs a program, in that program's own root
filesystem. In a sandbox, that's the target's root, which has no
`/usr/libexec/qemu-binfmt`. With `F`, the kernel opens the interpreter when the
handler is registered and keeps it open, so it works in any root. The library
never changes the registration.

### Checking the handler

[`foreign_interpreter`] tells you what is registered, so you can check before
you start a bootstrap:

```rust,no_run
use ferroday_cage::provision::debian::foreign_interpreter;

# fn main() {
match foreign_interpreter("arm64") {
    None => println!("run natively, or no handler registered"),
    Some(interpreter) if !interpreter.enabled => {
        println!("qemu-{} is registered but switched off", interpreter.name);
    }
    Some(interpreter) if !interpreter.flags.contains('F') => {
        println!("qemu-{} lacks the fix-binary flag", interpreter.name);
    }
    Some(interpreter) => {
        println!("emulated by {}", interpreter.path.display());
    }
}
# }
```

The three problems need different fixes: install the handler, enable it, or
register it again with the flag. The provisioner makes the same checks before it
downloads anything, and its errors also tell the three apart. The example still
checks on every run. If the root already exists there is no bootstrap, but its
command needs the handler too.

The provisioner also refuses a host in two other cases:

- `/proc/sys/fs/binfmt_misc/status` says `disabled`.
- Two enabled handlers match the architecture, and only one has the `F` flag.

A container that hasn't mounted `binfmt_misc` can still run foreign programs,
because the registrations belong to the host's kernel and not to the mount. The
provisioner can't see them there, so it goes ahead. If there's no handler, the
first foreign program fails with `ENOEXEC`. [`foreign_interpreter`] can't see
them either and returns `None`, so the example stops there. The provisioner also
goes ahead if it finds a registration that it can't read.

### Recording the interpreter

If you record how a build was made, record both the registered path and
[`resolved`], which is the same path with symbolic links followed. The
registered path is usually a symbolic link to the real program. If someone
points that link somewhere else, the kernel uses the new program once the
handler is registered again. That's usually at the next boot. The output of a
build can then change, while the registered path looks the same.

## Where the architecture is decided, and where it is not

Three parts of the library deal with architecture in different ways.

**The host's architecture** comes from [`host_architecture`], which uses `uname`
and returns Debian's name for it. Don't use `std::env::consts::ARCH` for this.
It gives the architecture your program was compiled for, and it says `powerpc64`
for both byte orders. Debian's `ppc64` and `ppc64el` are different
architectures, and their programs aren't compatible.

**The target's architecture** is set with [`architecture`], and the default is
the host's. Only the provisioner uses it. A sandbox gets a root filesystem and a
command, and doesn't need to know what they were built for. That's why there is
no special mode for foreign sandboxes.

**A seccomp filter** works as usual under emulation. The filter checks the
architecture of the process that makes a system call. Under `qemu-user`, that's
the emulator, which is a native program making the host's system calls. A filter
compiled for the host therefore applies as it does to any other process.

An i386 root on an amd64 host is an exception, because the host runs it without
an emulator. Its programs make 32-bit system calls themselves, and the hardening
layer's filters only list the host's own architecture. Any such filter kills the
root's first process at its first system call. [Host
requirements](host-requirements.md#architecture) has more on this.

### Filters that are too narrow

An emulator also makes system calls of its own. It maps the guest's memory, runs
its own threads, and doesn't always turn one guest call into one host call. A
filter that is just wide enough for a native program can be too narrow for the
same program under emulation.

The curated filter is wide enough for the example: `cross-arch-test --harden`
compiles and runs its test program under it. If you write your own list of
allowed calls, test it under emulation too.

## When the binaries cannot run at all

If there's no `qemu-user` handler, or the host has no `binfmt_misc`, you can
still create a root for the architecture. [`extract_only`] unpacks the packages
without running any of their programs. You get the packages' files, and a dpkg
database that lists nothing as installed. That's enough for a cross-build that
only needs headers and libraries. The error you get for a missing handler
suggests it too.

[`resolve`] and [`available`] only talk to the archive and run nothing, so they
need no handler and no identity map. You can ask what an architecture's archive
contains from any host.

## Running it

```sh
# Provision an arm64 root and run the built-in probe in it:
cargo run --example cross-arch-test --features debian,hardening -- \
    --rootfs ./trixie-arm64 --cache ./deb-cache

# The same, under the curated seccomp policy:
cargo run --example cross-arch-test --features debian,hardening -- \
    --rootfs ./trixie-arm64 --harden

# A shell in the foreign root, for looking around:
cargo run --example cross-arch-test --features debian,hardening -- \
    --rootfs ./trixie-arm64 -- /bin/bash
```

The test program, or the command you give after `--`, runs in an overlay over
the root. Anything it writes to the root is gone when the run ends.

The first run says which interpreter it will use and creates the root. Then it
compiles and runs the test program:

```text
cross-arch-test: arm64 runs through /usr/libexec/qemu-binfmt/aarch64-binfmt-P (flags POF)
cross-arch-test: provisioned ./trixie-arm64 for arm64
uname -m inside the cage: aarch64
readelf: machine is AArch64
probe: built for arm64, 64-bit pointers, little-endian
probe: all checks passed
```

The program checks that it was really built for the architecture you asked for.
Its architecture, pointer size and byte order come from the compiler, and the
example passes the expected values when it compiles it. If a toolchain produces
programs for the host by mistake, the check fails. Before the program runs,
`readelf` also reads the architecture from the file itself, which a running
program can't check.

Creating the root is slow because of the emulation, not the download. Every
`dpkg` command and maintainer script is an arm64 program. The root is reused, so
this only happens on the first run.

[`architecture`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.architecture
[`available`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Debian.html#method.available
[`extract_only`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.DebianBuilder.html#method.extract_only
[`foreign_interpreter`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/fn.foreign_interpreter.html
[`host_architecture`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/fn.host_architecture.html
[`resolve`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Debian.html#method.resolve
[`resolved`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/provision/debian/struct.Interpreter.html#structfield.resolved
