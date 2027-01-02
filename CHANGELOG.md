# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) under the
pre-1.0 rules the [stability
chapter](https://gregordinary.github.io/ferroday-cage/stability.html)
describes: while the major version is 0, a breaking change bumps the minor
version.

`ferroday-cage` (the library) and `ferroday-cage-cli` (the `fcage` binary)
version independently. Entries below name the component when only one is
affected, and an entry a consumer must act on is prefixed **Breaking.**

An entry says what changed. Why it changed that way lives in the doc comment of
the thing it explains, or in the [guide](https://gregordinary.github.io/ferroday-cage/),
which is where it stays true; a changelog that carried the reasoning too would
be a third copy of it, and the file a consumer reads to decide whether to
upgrade is the wrong place for a design record.

One section is not Keep a Changelog's. **Internal** records changes with no
effect on the public API or on behaviour, kept because this workspace answers
a question once and a reader needs to know where that answer moved to. A
consumer upgrading can skip it.

## [Unreleased]

### Security

- `hide_matching` over a directory that leads to the root itself hides the names
  it matches in what the profile mounts at the top of the root. It left them in
  view where the root held nothing at the mount's own name.
- The Gentoo layer refuses a stage3 pointer dated more than 10 seconds after the
  system clock, with `GentooError::Document`. Such a pointer passed
  `max_pointer_age` until its date came. The Debian layer allows a release the
  same margin.

### Added

- `Cage::resolved_cgroup` and `Restriction::resolved_cgroup` answer the cgroup a
  launch is placed in, or the limits it runs without, without working out the
  rest of `ResolvedInputs`. `fcage` asks it on every launch, and builds a
  restriction once where it built it twice under its AppArmor profile.
- `RestrictionBuilder` reads back every setting it shares with `CageBuilder`:
  `get_landlock_fs`, `get_landlock_net`, `get_landlock_scope`,
  `get_landlock_resolve_unix`, `get_seccomp` and `get_seccomp_reports`.
- `Reports` and `NetStackRequests` implement `AsFd`. The descriptor is readable
  while a report or a request waits, and once the queue has ended, so an event
  loop waits for them beside a `Running` and needs no thread to read them.
- `Tarball::concurrency` sets how many blocks of an xz archive are decoded at
  once, each on a thread of its own. The default is one for each processor the
  process may use, at most eight, and `1` starts no thread.
- `Cage::explain_path`, `Cage::explain_syscall` and `Cage::explain_destination`
  answer, before anything is launched, what a launch would decide about a path,
  a system call or a network destination of its command, and which setting
  decides it. `Restriction` has the same three. The answer is an `Explanation`:
  a `Finding` for each mechanism with a say, and a `Verdict` over them. Its
  `Display` writes it for a person, `Explanation::display_with` with settings
  named the caller's way, and the `serde` feature serializes it.
  `explain_destination` needs the `netstack` feature.
- `PathQuery`, `SyscallQuery` and `DestinationQuery` name what is asked about,
  each read from text.
- `FlowAdmission` and `FlowRefusal` serialize with the `serde` feature.
- `fcage --die-with-parent` has the kernel kill `fcage` when the thread that
  started it ends, and the sandbox stops with it. A launch and `fcage --exec`
  take it.
- `fcage`'s `failed` event has a `usage` member where the command's outcome was
  lost, as with `supervisor-lost`. It carries what the sandbox's cgroup counted,
  such as how many processes the memory limit killed.
- `RepositoryBuilder::rank`, and `rank=` in `fcage`'s `--debian-repository`,
  give an additional Debian repository a lower rank than its release claims. A
  newer release or a vendor's archive, added for a few packages, then replaces
  nothing else.
- `fcage --print-plan` resolves the packages a `--provision-debian`,
  `--provision-alpine` or `--provision-gentoo` run would install, prints them as
  a plan document, and installs nothing. `--debian-plan`, `--alpine-plan` and
  `--gentoo-plan` install from one.
- `fcage --explain KIND:VALUE` prints what the launch its flags and profile
  describe would decide about `path:PATH`, `syscall:NAME[,ARG...]` or
  `destination:[tcp:|udp:]ADDRESS:PORT`, a name, or a name and port, and exits
  without starting the command. Each setting is named by its flag, by its
  profile key and the profile it came from, or as the default. The flag
  repeats, takes `--json`, and works with `--restrict`.

### Changed

- A `Tarball` decodes an xz archive of several blocks on other threads while
  the calling thread extracts. A Gentoo stage3 extracts in about 2.5 seconds on
  sixteen processors, where it took about 11. The tree is the same, and so is
  what a damaged archive is refused for. The Gentoo provisioner and `fcage`'s
  `--provision-tar` and `--provision-gentoo` use the default. What changes for
  a caller:
  - The run takes more memory. The blocks in flight are held to 256 MiB, or to
    a quarter of what the process's cgroups leave it or of what the host has
    available, where that is less. Where that holds no block, the archive is
    decoded on the calling thread. A stage3's blocks want about 450 MiB of
    room.
  - A reader given to `Tarball::from_reader` is read on another thread, and may
    have been read further than was extracted when a run fails or is cancelled.
    The archive's first block is read whole before anything is extracted.
  - `ProvisionEvent::Read` runs ahead of `ProvisionEvent::Entry`. The observer
    is called on the calling thread alone, as before.
- An xz stream is refused for holding more than 256 MiB that decode to nothing
  by a count of what its framing reads against what its chunk headers say they
  decode to. The count was of what the decoder's buffer had read against what
  had been read of its output, so a stream close to the bound can be refused up
  to 64 KiB sooner or later than it was.
- `fcage` relays a standard input that is a file 64 KiB at a time rather than
  4 KiB, which takes a sixteenth of the system calls: a gibibyte crosses in
  about a third of the time. What the command didn't read still goes back to
  the file. If `fcage` itself is killed with `SIGKILL`, the file's offset is
  left up to 128 KiB past what the command read, where it was up to 8 KiB.
- `--forward-loopback` no longer reads the quiet side of a connection each time
  the other side wakes it. Round trips and bulk copies each take about a tenth
  less time.
- In a session, the thread that hands an exec's seccomp reports to its client
  sleeps until a report comes, the exec ends or the connection does. It woke
  every 50 ms to look. `--netstack-ask` takes the stack's requests on the thread
  that serves its clients, where it had a second thread for them.
- `fcage` names the flag in every refusal of a value. A `--landlock-scope` or
  `--keep-caps` item it does not know was refused with no word of which flag
  held it. Every comma-separated value may have a space after its commas:
  `--run-as` refused one before a supplementary group.
- Building a sandbox with many mounts asks the filesystem far less: each question
  about a mount's source and target is asked once, and only where its answer
  decides something.
- A provisioning run through `IdentityMap::Subordinate` asks for the caller's
  allocation once, in its preflight, and owns the tree through the map it was
  given then, where each package script's sandbox asked again. An allocation
  edited during a run so that it no longer covers the map is refused by the
  helper that writes it. A range map runs `id` once, not once an id space.
- A build with several overlays on one filesystem probes that filesystem once,
  and a maintainer script's sandbox over a layered build does not probe again what
  the build's preflight did.
- `hide_matching` walks a tree through the directories it holds open, not from
  the root again at each directory.
- The error for an unknown Debian priority lists the names that are accepted.
- A build with a cgroup whose policy lets no `clone3` run no longer resolves the
  host paths the sandbox shows, or reads the mount table, to hold the command in
  the cgroup.
- The network stack reads the head of a host's answer to `CONNECT`, or to a
  request to change protocol, once as it arrives, rather than from its first byte
  at each line. `netstack::server_name::HeadLines` reads the lines of a request's
  head and an answer's.
- The network stack no longer copies each packet it reads from the sandbox before
  it handles it. The guide's memory table gives the memory these packets take.
- The network stack makes about half as many empty reads of a TCP flow's host
  socket while the host is slower than the command.
- The guide says what `--netstack-mtu 9000` gains a large transfer, and what it
  means for UDP. The default stays 1500.
- A copy-in, a change set's reading, forking and applying, and a layered
  build's carry read an entry's extended attributes in one call where they
  took two, and read no value they do not keep: on a host that labels every
  file, the label is no longer read. The change set's reader opens a file it
  compares, and a lower's directory it descends into, once.
- A pre-configure overlay (`DebianBuilder::pre_configure_overlay`,
  `AlpineBuilder::pre_configure_overlay`) keeps the holes of a sparse file, and
  copies each file in the kernel rather than through a buffer. A file cut short
  while the overlay is laid in is refused as `ProvisionError::SourceChanged`.
- A pre-configure overlay nested more than 128 directories deep is refused as
  `ProvisionError::EntryRefused`, naming the directory, as `CopyIn` refuses such
  a source. It ran out of descriptors where it was deeper than their limit.
- A provision given no package cache checks each package file once, as it
  arrives, where it read and digested the whole file again to extract it. The
  file is known again by its device, inode, size and change time, and one that
  differs in any is checked whole. A cache the caller names
  (`cache_dir`) is checked at every reading, as before.
- A Debian resolution reads an archive's index in about half the processor
  time and a third of the memory. Resolving over Ubuntu noble's `main` and
  `universe`, 82 MB of index text, peaks at 119 MB where it peaked at 394 MB.
  The index keeps its text and reads a package's stanza when the resolution
  first asks for the package, rather than building every package the archive
  offers. What is refused, and what is counted as left out, is unchanged.
- Staging a Gentoo increment reads its base's package database once, where it
  read it twice.
- Publishing a `.deb` the Debian pool already holds takes one digest where it
  took two, and one that differs from the pool's is read only as far as the
  difference before it is copied.
- A launch with many mounts starts faster. It asked the kernel about every
  earlier mount again for each new one, so the cost grew with the square of
  their number. Now it asks about each mount once. A launch with 100 hides
  beneath a bind makes 121 `statx` calls where it made 5,924, and one with 300
  makes 321 where it made 47,624.
- A launch makes fewer system calls for its mount points. It no longer creates a
  directory that is there already, or takes the lock on a mount point that it
  creates on a mount of its own.
- `Export` and `CopyIn` make far fewer system calls for a tree of small files.
  An export of a tree of 528 entries makes 2,875 where it made 8,259, and a copy
  of it 6,079 where it made 11,441. The archives are the same, byte for byte.
- `Relay` no longer asks which process group has the terminal for every piece of
  output. It asks before it reads input, after a signal, and while another group
  has the terminal.
- A capturing launch reads up to 64 KiB of the command's output at a time, where
  it read 8 KiB. An `Observer` gets the output in correspondingly larger pieces.
- When the helper process of a `CopyIn`, an `Export` or a removal is killed
  before it can report, the error names what the process was doing, such as
  "copying the tree", and says that the process ended without saying why. It
  read as a failure to fork, with a broken pipe or a protocol error, or as
  "failed to fill whole buffer" where an export was partway.
- An `Export` that cannot fork its helper process fails at "spawning the export
  process" rather than at "exporting".
- The channels a `CopyIn`, an `Export` and a removal share with their helper
  process are kept off the numbers of the standard streams, as a launch's are,
  where the caller has closed one of those.
- A process the library forks closes the descriptors it inherited with
  `close_range`, in a call or two where it made one for each descriptor the
  caller had open. Below Linux 5.9 it closes them one at a time, as before.
- **Breaking.** `Debian::stage_layer` refuses an upper that already holds an
  increment's dpkg database, with `DebianError::Config`, as `Alpine::stage_layer`
  does for apk's. A second increment was resolved against the base alone, so it
  laid the packages it shared with the first again, dropped the first one's
  statoverride records, and failed part way where the two conflicted. Stage each
  increment into an upper of its own.
- `Debian::stage_layer` and `Debian::resolve_layer` refuse a base whose own
  `dpkg` is another architecture's than the one the increment is resolved for,
  with `DebianError::Config`, as the Alpine layer refuses such a base.
- `Alpine`'s `Observed::resolve` and `Observed::resolve_layer` report their plan
  as `AlpineEvent::Resolved`, as the Debian and Gentoo layers do. An observer of
  any layer now sees the event once for every call that returns a plan or
  installs one.
- Under a range identity map, the Alpine layer no longer overrules an owner that
  an earlier install script gave a file of a later package. The file keeps the
  script's owner, as it does in the Debian layer.
- The Debian, Alpine and Gentoo errors word a refused configuration, an unusable
  plan document and a pin the resolution cannot be held to the same way, but for
  the layer's name. The variants are the same.

### Fixed

- `fcage --serve` and `--netstack-ask` go on to the next connection when one
  ends before it is taken, as `--forward-loopback` does. They used to report it
  and take no other connection for 250 milliseconds.
- `--netstack-ask` refuses a blank message that comes with a descriptor, as
  `--serve` does. A client of its socket that has gone no longer counts
  against the 16 it serves when another connects at the same moment.
- `fcage --exec` says that the session closed the connection where the session
  ends with a signal of the client's still unread. It used to report a failed
  read, `Connection reset by peer`.
- `fcage --exec` passes over a message of a kind it doesn't know, as `fcage
  --approve` does and as the protocol asks of a reader. It used to end, and the
  command with it.
- The guide says how many descriptors a `--forward-loopback` holds at its
  bound: 259, or 260 to a unix socket, rather than 257.
- The `agent-tools` example goes on serving when a connection to its service
  ends before it is taken.
- `fcage --host-report`, and the remedy a refused launch suggests, tell the
  `fcage` that is running from the ones installed by the program the process
  runs, not by what stands at its path now. Where another file is mounted over
  that path, the two disagreed.
- A number in `/etc/subuid` or `/etc/subgid` with a leading `+` is no longer read
  as though the sign were not there. Its line is no entry, as any other line that
  does not spell one.
- The network stack holds the head of a host's answer to 16 KiB however it is
  split among reads. A longer one that arrived whole was read, and the same one in
  pieces was not.
- An Alpine package's trigger is matched against, and handed, a directory whose
  name is not UTF-8 as the bytes the name is. It was given the name with those
  bytes replaced, which names no directory in the root.
- A client of `--netstack-ask` is told that a request ran out of time before it
  is sent the next one. Where both were due at once, it could be told of the new
  request first.
- With a package cache, a Debian release whose `Codename` spans more than one
  line is refused when it is first read. It was accepted once, recorded by its
  first line, and then refused on the next run as a release of another series.

### Internal

- The names of system calls and errnos, and the evaluator that runs a seccomp
  program as the kernel does, are in every build, since an explanation reads
  the launch's own filters in any. The names are `mechanism::seccomp`'s, where
  they were the hardening layer's. The evaluator hands a test of an argument it
  was not given to its caller, which is how an explanation follows both
  branches.
- The stack's nameserver decides a question by `nameserver::Fate::of`, which an
  explanation of a destination asks too. Every mount op records the builder
  setting it came from beside its label. `roster::write_series` writes a list
  in a sentence, for the two error messages that each had a loop for it.
- An xz file is read a block at a time, by `provision::compress::xz`. It finds
  where each block ends from the block's chunk headers and gives `lzma-rust2`
  the block as a stream of its own, and reads what lies between blocks itself,
  by that reader's rules. What a file decodes to, what is refused and the words
  of a refusal are as they were. A fuzz target and the tests hold the two ways
  of reading to one answer, over the files of `tests/fixtures/xz` among others.
- A session's messages are written without building a tree of JSON values
  first, and an exec's params are read without a copy. A message's members come
  in the order that the event stream writes them, where they were sorted by
  name.
- A line that `fcage` says is escaped as it is formatted, rather than copied
  three times on its way out.
- A path as bytes, the names of the standard streams and the signals that ask
  a program to end are each stated once in `fcage`.
- `ferroday_cage_testkit::process::finish_bounded`, and `run_bounded` over it,
  wait for the child on its pidfd rather than asking every 20 milliseconds, so a
  run is collected as it ends.
- Every example reads its command line through `examples/common`: `option`,
  `path_option` and `string_option` for both spellings of an option, `dispatch`
  as its `main`, and `testing` for the tests of its `parse`. An option an example
  does not know, a stray argument, an empty command after `--` and a missing
  option are each refused in one wording, and `fetch-sandbox` and `overlay-race`
  take `--name=value` too.
- The `agent-tools` example says "1 seccomp report" where one was dropped.
- A test of a suite's own binary run again as a probe reports through
  `ferroday_cage_testkit::probe`, and each has to exit successfully for the test
  that started it to pass. The library's suites start one with `common::probing`,
  `probing_host_root`, `probing_restriction` or `probe_exec`, and `fcage`'s with
  `common::probing`.
- The testkit answers what several suites had each written for themselves:
  `process::process_group_of`, `process::process_name` and `process::pid_of`;
  `sandbox::Milestones`, an observer that keeps a launch's milestones;
  `scratch::through_descriptor`, a path short enough for a socket however deep a
  scratch directory is; `overlay::settle`; `pty::resize`; and `fixture::copy`.
- `ferroday_cage_testkit::process::idle_over` holds a process to sleeping rather
  than spinning over a window, and the library suites' `common::await_listener`
  waits in a sandbox's script until a listener is up.
- `ferroday_cage_testkit::require::acls` and `require::user_attributes` answer
  whether a test's scratch filesystem holds what it needs, reporting the skip
  where it does not, and `scratch::set_mode` gives an entry a mode, beside
  `scratch::mode_of`.
- `ferroday_cage_testkit::dns::wire` is public: the wire form of a dotted name,
  for a test that lays out a DNS message by hand.
- Three quarters of the entries of `fcage`'s flag table name the option they fill
  through one of nine macros. `tools/check-parity.py` reads them, and fails on a
  flag that fills another flag's option.
- `args::ArchiveArgs` holds the thirteen settings `fcage`'s `--debian-*` and
  `--alpine-*` flags share. `args::set_each!` gives a builder the settings the
  flags state, `args::refused_beside` says why one flag does not go with
  another, and `Options::provisions` and `Options::launches_nothing` answer what
  a run does.
- `command::setting!` writes the methods `CageBuilder`, `RestrictionBuilder` and
  `Exec` share, one arm for each. A test names every method the two builders do
  not share, so one added to either alone is a choice.
- `roster::roster_text!` gives an enum with a roster its `Display`, its `FromStr`
  and its parse error, and `roster::parse_error!` an error that holds the text it
  refused.
- A question about the curated seccomp roster no longer builds it, a cgroup's
  handle is made in one place, and `hardening::seccomp::errno_name` and
  `hardening::seccomp::syscall_name` name an errno and a syscall from their
  numbers.
- `netstack::plan::Plan::side` and `Plan::sides` answer for the guest's, the
  gateway's and the nameserver's addresses in one family, or in each that is on.
  The published ports, the fixed refusals and the plan's own questions read them
  there. One macro declares `GuestSubnetV4` and `GuestSubnetV6`, whose API is
  unchanged.
- `netstack::tcp::start_connect` and `netstack::udp::connect_host` open every
  socket the network stack connects to a host destination, the nameserver's
  among them, and `tcp::lost_its_guest` says whether a guest-facing socket is
  still bound to the guest endpoint it was opened for.
- `netstack::dns::Header` reads the fields of a DNS message's header.
- The network stack's tests take a DNS name's wire form from the testkit's
  `dns::wire`, and one test helper, `GuestPeer`, plays the guest's end of a TCP
  connection.
- `lock::take` takes a lock whatever a panic left, in place of ten spellings of it,
  and the idiom check holds the rest to it.
- The xz, gzip and LZMA decoders are compiled once rather than once for each
  kind of source a layer reads an archive from, which takes 152 KB off a
  release `fcage`. An `.apk`'s data segment is read through a 32 KiB buffer in
  place of an 8 KiB one.
- An export's driver is compiled once rather than once for each writer it is
  given.
- The package cache's single download and its batch share the staging, the
  sink and the publishing of an entry, which are compiled once rather than for
  each layer.
- A Gentoo merge takes the MD5 of the files it records through one buffer
  rather than one a file, and a digest is written as hex without a formatter
  call for each byte.
- The bundled HTTP transport reads a body through a 64 KiB buffer in place of
  an 8 KiB one, and sets the socket's timeout only when it changes, so a
  download takes far fewer system calls.
- Applying a change set asks which protected path an entry touches of an index
  rather than of each protected path in turn, and reads an entry's status and
  mount in one call.
- An export builds each entry's name on the path of the directory it is in, and
  a change set's apply reaches the directories it looks in with fewer lookups.
- A lookup through a layered build's merged view answers with the entry's
  status, which its callers no longer read again.
- An extraction no longer copies each entry's path for the errors it could be
  named in, or for an event where no observer is attached.
- A layered build finds an entry's directory through both layers once for a run
  of entries it holds, rather than once for each entry.
- The directory a caller names as the top of a tree is opened in one place by
  every operation that walks one.
- What a read or a removal inside a root does where the root holds no directory
  for the path is written once.
- The Alpine layer checks a pin in one pass over the index, records a package's
  files without searching their directory for each, and writes a base's records
  into an increment's database without copying them on the way.
- Two Gentoo versions are compared without allocating, and a build's dependency
  classes are parsed once however many answers a refused atom has.
- Ranking a virtual package's providers, and ordering the directories an
  extraction gives their modes, work each one's key out once rather than at every
  comparison, which takes 25 KB off a release `fcage`.
- The launch benchmark has cases for a bind, alone and with a hundred hides
  beneath it.
- The kernel's release is read once in a process rather than at each launch, and
  the init sends its reports in fewer writes.
- `Running::launch` and `Pending::launch` share one path with their terminal
  forms.
- The overlay, procfs and user namespace probes share one outcome, and the
  checks that compare namespaces one identity.
- The arm and RISC-V programs of the network, keyring, process and mount filters
  come from one function each. The programs are the same.
- Removing a tree makes one system call less for each directory in it.
- The launch's two forking stages share how they hand the command its half of
  the nested identity map's gate, and every child that makes its mounts private
  does it through one function.
- The plan's frozen paths are read back as paths by `mechanism::frozen_path`, and
  any other bytes by `path::from_bytes`, which the idiom check holds the rest to.
- The build's walk through the mounts of a profile goes through a path by
  `containment::Follow`, as every walk that resolves its links itself does before
  the fork.
- `wire_enum!` generates the test that each step decodes back to itself.
- The unit tests of a running sandbox share one stand-in for a launch.
- `provision::settings` holds the refusals every layer's builder makes of a plan
  or a pin, and `provision::document` reads a required number, a digest and a
  numbered stanza for every plan reader. Gentoo refuses a plan for another
  architecture, and a plan document without a number it needs, in the words the
  other two layers use.
- The provisioners, their builders, a build layer and a removal hold a
  `provision::identity::Ownership`, which applies itself to a sandbox and
  renders its two fields, where each held the map and the delegate apart.
- `provision::layer::Increment::stage` holds the order every layer stages an
  increment in, and `layer::Laying` opens the tree a run's packages are laid
  down in. `layer_observer!` declares `stop_if_cancelled` in each layer.
- `DebianBuilder` and `AlpineBuilder` hold their primary repository's settings
  as a `RepositoryBuilder`, which renders as the `primary` field of each
  builder's `Debug`.
- `provision::compress::inflate_text` reads a package index as text, and
  `Inflate::refusal` words the refusal of a document that does not decompress or
  expands past its bound. The Gentoo index and an Alpine base's `scripts.tar.gz`
  are refused in the words the Debian index is.
- `provision::binfmt::Architectures` maps a host to its architecture and an
  architecture to its `qemu-user` interpreter, and holds the rule for what a
  host runs without emulation, over a table of names each layer states.

## [0.8.0] - 2026-12-28

`fcage` 0.9.0, which requires this release of the library. The network stack can
ask before it refuses a destination, a sandbox can be held to running only what
its root holds, and profiles build on one another. The entries marked
**Breaking.** matter to a command that runs a program or keeps more than a
mebibyte in `/dev`, one that uses vsock or io_uring on the host's network or in a
restriction, a run given several `--profile`s, and a caller of
`host::seccomp_listener_available`.

### Security

- Resolving an Alpine increment over a crafted base no longer takes exponential
  time. A base whose installed database is a few kilobytes could keep the
  resolution busy for days. It affected a build over a base you don't control, and
  not one into an empty root. The fix is ferrata 0.3.0's, which the `alpine`
  feature now requires.

### Added

- `CageBuilder::read_only_rootfs` makes a plain or an overlay root read-only to the
  command, with the profile key `read-only-rootfs` and `fcage`'s
  `--read-only-rootfs` and `--no-read-only-rootfs`. The mounts over the root keep
  their own flags. `ResolvedRoot::Plain` and `ResolvedRoot::Overlay` record it as
  `read_only`, and a failure to apply it is `SetupStep::ReadOnlyRoot`.
- `CageBuilder::noexec_writable` has no mount the command can write run a program,
  with the profile key `noexec-writable` and `fcage`'s `--noexec-writable` and
  `--no-noexec-writable`. The managed `/tmp` and `/dev/shm`, each writable bind and
  each overlay mounted at a path are `noexec`, and the command carries the mount
  filter and a new one, the memfd filter, which refuses it an executable file in
  memory. `build` refuses what would leave another way: a root the command can write
  or `mount_filter(false)`, with `ConfigError::NoexecWritableContradiction`; a raw
  mount that runs what it holds, with `ConfigError::NoexecWritableRawMount`; and a
  host directory in view both writable and executable, with
  `ConfigError::NoexecWritableAliased`. It needs Linux 5.12. New steps are
  `SetupStep::NoexecMount` and `SetupStep::InstallMemfdFilter`.
- A profile's `extends` names another that `fcage` lays it over, by a path
  relative to its own directory. A profile then states only what it adds, and one
  that several share is laid once. The library refuses the key, as it does
  `netstack`, and so does `--restricted-profile`.
- `fcage` holds two profiles, which `--profile` and `extends` name with a leading
  colon. `:confined` runs a command on the host's own tree, read-only, with the
  curated seccomp roster and limits. `:registries` adds the package registries to
  a run that gives `--netstack`. The example profiles `agent-tools.toml`,
  `install-npm.toml`, `install-python.toml` and `install-cargo.toml` extend them,
  and compose to the settings they had. The library cannot load one that extends
  another; `--print-profile` prints one it can.
- `fcage --print-profile` prints the one profile that the `--profile` files
  compose, with what they extend, and names the file each setting came from. The
  TOML it prints is a profile that loads as they do. `--json` prints the profile
  and the origins as one document.
- `Bind::noexec` has nothing in one bind run, read-only input above all, with
  every mount beneath its source, and `Bind::is_noexec` reads it back. A profile's
  bind takes the key `noexec`, and `fcage` gains `--bind-noexec` and
  `--ro-bind-noexec`. It needs Linux 5.12.
- `host::tun_blocker` says why a network stack cannot have `/dev/net/tun`, and
  `host::key_quota` reads the calling user's key quota, with
  `KeyQuota::sandboxes_left` for how many more sandboxes can run at once.
  `fcage --host-report` gives both, as `tun` and `key-quota`.
- `fcage --landlock-fs ACCESS PATH` grants any set of Landlock filesystem accesses
  beneath a path, by the letters a profile's `access` key takes, so a grant can read
  and write without executing. `--landlock-ro`, `--landlock-rw` and
  `--landlock-unix` stay, as `rx`, `rwx` and `u`.
- The guide's "Running only the root's programs" puts `read_only_rootfs` and
  `noexec_writable` together for a service that runs a few known programs over input
  it does not trust, and says what the pair does not stop. The library's
  `examples/fixed-programs.toml` is a profile for it.
- `ResolvedInputs::memfd_filter` records what the memfd filter refuses, and
  `ResolvedMount::Bind` and `ResolvedMount::Overlay` record `noexec`.
- `CageBuilder::tmp_size` and `CageBuilder::shm_size` hold the managed `/tmp`
  and `/dev/shm` to a size in bytes, and to a number of entries that follows from
  it, with the profile keys `tmp-size` and `shm-size` and `fcage`'s `--tmp-size`
  and `--shm-size`. `build` refuses a size the kernel would not hold the mount
  to, with `ConfigError::TmpfsSizeInvalid`, and one for a mount the profile
  declines, with `ConfigError::TmpfsSizeContradiction`.
- `NetStackBuilder::ask` has the network stack ask its caller before it refuses a
  destination no rule matches, and hold the attempt until the answer comes or the
  time given for it passes. `NetStackHandle::take_requests` hands over the
  requests, each a `NetStackRequest` that names what the guest attempted and
  suggests the narrowest rule that admits it. The caller allows that rule or
  another, or refuses, for as long as the stack is attached. A deny rule still
  refuses without asking, and a refusal stands against a broader rule allowed
  later. A profile cannot turn asking on: the builder leaves it out of its
  serialized form and refuses a document that states it.
  `NetStackReport::DestinationAsked` reports a request,
  `FlowAdmission::Granted` what an answer admitted, and `FlowRefusal::Declined`,
  `ServerNameDeclined`, `Unanswered` and `TooManyAsked` what was refused.
- `CageBuilder::resolver_wait` has the sandbox's resolver wait longer for the
  nameservers it is given, with the profile key `resolver-wait` and `fcage`'s
  `--resolver-wait`. The managed `resolv.conf` states it as an `options` line. A
  wait with no nameserver named is refused with
  `ConfigError::ResolverWaitWithoutNameservers`. `NetStack::resolver_wait` returns
  the wait a stack that asks its caller needs, without which a resolver often
  gives up before the answer. While the stack asks, its nameserver asks the
  host's resolver a second time where an answer is lost.
- `fcage --netstack-ask SOCKET` has a launch or a session ask before its network
  stack refuses a destination no rule matches. `fcage` creates the socket under the
  rules a session's has. A client that sends `watch` is sent each request, as
  `allow-destination`, and answers `{"allow": true}` or `{"allow": false}` for the
  rest of the run. An answer allows the rule the request shows and no other. The
  first one counts, and one that comes after its time counts for the next attempt.
  `--netstack-ask-timeout` changes how long a request waits, 120 seconds by
  default. The event stream gains `asking`, `asked`, `answered`, which carries the
  pid of the client that answered, and `granted`, which lists at the end the rules
  that were allowed. Without an event stream each is a line on standard error.
- `fcage --approve SOCKET` answers a `--netstack-ask` run from a terminal. It shows
  each request in turn and takes `y` or `n`. Standard input and output must both be a
  terminal. What was typed before a request was shown does not answer it, and neither
  does a line typed as another client answered the request before it. A request whose
  time runs out stays shown, since an answer still counts for the next attempt.
- `host::peer_pid` answers the pid of the process at the other end of a unix
  socket, for a record of who asked for something.
- The guide's "Asking before a refusal" sets out what the network stack asks about,
  what an answer does and who can give one. "Driving fcage from a program" gives the
  protocol, with a program in Python that answers a run.
- The `agent-tools` example's `--ask PROGRAM` has a program of the caller's answer
  before its network stack refuses a destination.
- `Running::pause` stops every process of a sandbox with a cgroup of its own, and
  `Running::resume` lets them run on. `KillHandle` has both, and a further
  command's handle pauses that command alone. A paused sandbox refuses a further
  command with `Error::SandboxPaused`, and one without a cgroup is refused the
  pause with `ConfigError::PauseWithoutCgroup`. `Error::Pause` and `Error::Resume`
  are the failures of the pause itself. A session takes them as the requests
  `pause` and `resume`.
- `CageBuilder::hide_matching` hides each entry beneath a directory whose name
  matches a pattern, such as `.env*` or `*.pem`, at any depth, with the mount kind
  `hide-matching` in a profile and `fcage`'s `--hide-matching`. The build finds the
  entries, so one made later is not hidden. `Mount::HideMatching` carries a
  `HideMatching`, and a `RestrictedProfile` refuses one. New refusals are
  `ConfigError::HideMatchingInvalid`, `ConfigError::HideMatchingUnread` for a
  directory the build cannot read, and `ConfigError::HideMatchingTooMany`.
- The example profile `mcp-server.toml` runs a local MCP server under `fcage`, with
  the client's standard input, no network and none of the user's files but those the
  command line binds. The guide's "Confining an MCP server" installs one, configures
  a client for it, and gives it a service and a token.
- Three more example profiles install a project's dependencies in two launches, as
  `install-npm.toml` does: `install-pnpm.toml`, `install-yarn.toml` and
  `install-bun.toml`. The fetch runs no dependency's code, a pnpm plugin's hooks
  included, given the command each profile's header states. Yarn 2 and later need
  `--mode=skip-build` in the fetch, pnpm 10 needs
  `--ignore-scripts --ignore-pnpmfile`, and Bun needs `bun pm fetch`. The guide's
  "Installing dependencies" has the steps for each.
- An apply to a tree that holds the caller's home directory protects what the
  caller's own git configuration includes, takes hooks from and has git run, where it
  is named by an absolute path or under `~/`, as it protects what a repository's
  configuration names.

### Changed

- **Breaking.** The managed `/dev` is `noexec`, and holds a mebibyte and 1,024
  entries at most. A command that keeps a program or data there finds that it
  does not run, or that the write fails with `ENOSPC`; `/tmp` and `/dev/shm` take
  both.
- **Breaking.** Several `--profile`s compose, each laid over the ones before it.
  The last one replaced the others, seccomp filter, resource limits and identity
  included, without saying so. A later profile replaces a value and adds to a
  list or a table, as the flags given beside a profile do. The same file given
  twice is refused, and so is a second `--restricted-profile`.
- Stopping a network stack once its sandbox has ended no longer waits for the
  kernel to remove the sandbox's interface, which goes with the sandbox's network
  namespace instead. A `fcage --netstack` run of `/bin/true` takes 5 ms where it
  took 26. A sandbox that shares the caller's PID namespace, or that still runs
  as its stack stops, loses the interface as before.
- `fcage --serve` replaces a socket at its path that nothing listens on, as an
  `fcage` that was killed leaves behind, where it refused the path. A live socket
  and anything else there are refused as before. The socket listens from its bind
  on, so a client that connects before `serving` waits for the session where it
  was refused.
- A sandbox that has ended gives its session keyring back to the calling user's
  key quota at once. It was charged until the `Running` handle was dropped, so a
  program that kept the handles of ended sandboxes met `Error::KeyQuotaExhausted`
  sooner. A sandbox on a terminal is charged until its `Pty` is dropped.
- The network stack always refuses the IPv6 metadata services of Akamai Cloud,
  formerly Linode, `fd00:a9fe:a9fe::1`, and Scaleway, `fd00:42::42`, as it does
  the other clouds'.
- A DNS query over TCP that finds the network stack's nameserver relaying as many
  as it does at once, 64, is reported, as `FlowRefusal::TooManyQuestions`. It gets
  `SERVFAIL` as before.
- The example profile `agent-tools.toml` admits `registry.yarnpkg.com`, the name
  Yarn reaches npm's registry by.
- `Error::ProcfsRefused` and `ProcfsBlocker` name Podman's way to unmask a
  container's procfs beside Docker's and Kubernetes'.
- The guide's "Running inside a container" covers Podman, as root and rootless,
  gVisor and Incus, the restriction fallback in a container started with no
  options, and the map helpers a range map needs in the image. It gives a pod
  `/dev/net/tun` as a volume, and "Host requirements" says what a virtual
  machine's guest needs. CI checks Docker and Podman with
  `tools/check-container.sh` and a Firecracker microVM with
  `tools/check-microvm.sh`, and weekly gVisor, and Kubernetes with
  `tools/check-kubernetes.py`. A table in "Host requirements" gives every place a
  sandbox was tested in, with what works there and what has to be set.
- **Breaking.** `host::seccomp_listener_blocker` replaces
  `host::seccomp_listener_available`, and answers why a process can hold no
  seccomp listener, as a `host::SeccompListenerBlocker`. The host report said that
  another filter held it on a kernel that offers none, as gVisor's is.
- **Breaking.** Every sandbox and every restriction refuses vsock, where only a
  sandbox with a network namespace of its own did. Vsock reaches a virtual
  machine's host from any network, and under WSL2 a command in a restriction could
  start a Windows program over it. The network filter that refuses it also refuses
  `io_uring_setup` with `ENOSYS`, and on x86 socket creation through `socketcall`,
  so under `Network::Host` and in a restriction io_uring is unavailable and a 32-bit
  glibc program creates no socket. `CageBuilder::allow_vsock(true)`,
  `RestrictionBuilder::allow_vsock(true)`, `allow-vsock = true` in a profile and
  `fcage --allow-vsock` allow all three, and a `RestrictedProfile` refuses the key.
  `fcage --no-allow-vsock` turns off what a profile allowed.
  A host that installs no seccomp filter fails either launch without it.
- `Protected::defaults` also holds, at the top of a tree, `.exrc`, `.nvimrc` and
  `.nvim.lua`, which Vim and Neovim can run from the directory they start in;
  `.cargo/config.toml` and `.cargo/config`; and for a home directory
  `.bash_aliases`, `.xprofile`, `.xinitrc`, `.xsession`, `.xsessionrc` and
  `.local/share/dbus-1/services`. An apply that changes one is refused until it is
  filtered out or `protected` gives another set.
- An Alpine resolution follows apk-tools 3.0.15, which Alpine v3.23, v3.24, v3.25
  and edge ship, in place of 3.0.13. `AlpineEvent::Rules` names it, and `fcage`
  prints no line for those releases. As ferrata measures the two versions, they
  choose the same packages.
- The README and the guide are rewritten in plainer English.

### Fixed

- An overlay-rooted launch, and one with an overlay at a path, mount on Linux 5.11
  to 6.4, whose overlay answers a layer handed to it as a descriptor with
  `EOPNOTSUPP`. The launch fell back to naming the layers by path only on `EINVAL`
  and `EBADF`, so on such a kernel, Debian 12's among them, every overlay failed
  with `ConfigError::OverlayUnavailable`.
- A launch, and a relay, work for a caller whose process group has no id in its PID
  namespace, as everything beneath an init that made no group of its own is, in a
  virtual machine or under `unshare --pid`. A debug build panicked there, and a
  release one held an invalid process id.
- A handle dropped, or a wait ended, as a job of a shell inside the sandbox ended
  could leave the caller's terminal with the sandbox's process group. The caller's
  group takes it back then too.
- A launch given an observer while its thread unwinds from a panic, as a cleanup
  command run from a `Drop` is, runs. It was killed as if the observer had panicked,
  and failed with `Error::SupervisorLost`.
- A comment or another user's entry in `/etc/subuid`, `/etc/subgid` or
  `nsswitch.conf` that is not UTF-8 no longer hides the caller's subordinate
  allocation. Such a file that cannot be read is reported as an allocation that is
  not known, `RangeMapBlocker::SubordinateAllocationUnknown`, rather than as none.
- A further command whose setup fails while something in its sandbox holds the
  launch open past its ten seconds is reported by the step that failed and its
  error. It was reported as `ETIMEDOUT` at `SetupStep::JoinSandbox`.
- `CageBuilder::hide` of a path that goes on past a file, such as
  `/etc/hostname/x`, hides nothing, as one of a path with nothing at it does. The
  launch failed at `SetupStep::OpenMountTarget` with `ENOTDIR`.
- A flag that names another root than the host's, `--rootfs`, `--empty-rootfs` or
  `--overlay-lower`, takes a profile's `reveal` with the host's root it replaces.
  The launch was refused, since only the host's own root has anything to reveal.
- `fcage --events` says once on standard error that it cannot write the stream, on a
  full disk for one, and the run goes on. The events were lost in silence, so a
  stream cut short read like a run that was.
- `Pty::resize` leaves a dimension of zero as it is, as `Terminal::size` does, since
  a terminal reports zero for a size it does not know. It set the sandbox's terminal
  to no rows or no columns.
- The Debian resolver takes the next alternative of a dependency, or the next
  provider, where the one before it can't be installed, because something it needs
  is excluded, missing or in conflict. `apt` does the same. The resolution failed
  there, though another choice would have served.
- `Debian::stage_layer` and `resolve_layer` install a package listed in `include`
  where the base only has another that provides its name, as `apt` does. The entry
  was taken as met, and nothing was installed.
- A Gentoo layer merges a package again whose entry in the base the upper hides, as
  portage leaves it after it removed the package in the sandbox. The merge failed
  as it registered the package.
- An Alpine index fetched as `edge` is refused where it describes itself as
  v3.24.0, since v3.25 is out.
- `DebianError::Configure` names each package that dpkg failed to unpack. It gave
  the path of the package's archive in the cache, which is a digest.
- `Pool::publish` with two versions of a package leaves only the newer one in the
  pool, whichever comes first. Where the older one did, it was copied too, and no
  index named it.
- `RepositoryBuilder::name` refuses a name that begins with a `.`. `apt` ignores
  the hidden file it makes in `sources.list.d`, so the finished root had no updates
  from that repository.
- A Debian version with the epoch `-0` compares as one with none, as `dpkg` has it.
- An apply looks again at everything beneath a directory the changes remove, just
  before it removes the directory. An edit saved there while the apply was staging
  was deleted with the directory, and the apply reported success. It now stops with
  `ProvisionError::ApplyIncomplete`, and the directory stays whole.
- An apply refuses an upper whose directory changed after the change set was read
  with `ProvisionError::SourceChanged`, before it writes anything. It wrote every
  change first and then stopped with `ProvisionError::ApplyIncomplete`.
- An apply follows a relative link that climbs out of the target and comes back.
  With the target's `.bashrc` a link to `../project/dotfiles/bashrc`, a change to
  the project's own `dotfiles/bashrc` was applied, where the same link written as an
  absolute path had it refused.
- An apply protects the script that a `hook.<name>.command` in a repository's
  configuration names, which git 2.54 and later runs as a hook, and those named by an
  alias in its `alias.<name>.command` form, by `gpg.ssh.defaultKeyCommand`, and by the
  settings of `tar`, `sendemail`, `guitool`, `browser`, `man`, `instaweb`, `imap`,
  `svn`, `uploadpack` and `gc` that name a program. It accepted a change to each. The
  `agent-tools` example holds them read-only too, and the guide lists every setting
  read.
- Runs of the `agent-tools` example that overlap over a tree that is no
  repository's hold the name `.git` until the last of them ends. The first to end
  took the directory away, and the other's command could make a repository there.
  A `.git` that is no longer empty after a run is refused.
- The `agent-tools` example no longer reports that it could not take in the
  command's `HEAD` from a repository that has no commit.
- The network stack carries a burst of UDP datagrams to one port, and of DNS
  queries, whole. It read up to 32 from the sandbox at a time and kept the first
  eight for each port, so the rest of a burst was lost.
- What a command sends just before it exits reaches the other side. The network
  stack told the command its bytes had arrived, and dropped what the host had yet
  to take as the stack stopped, and `--forward-loopback` did the same as the run
  ended. Both now go on until it is taken, for up to five seconds. A connection
  cut short after that is reported, as `NetStackReport::FlowCut` and as the
  `network` event `flow-cut`, or on a line of the forward's.
- `--forward-loopback` sends small writes on at once, as the network stack does.
  It held the second of two until the first was acknowledged, which a receiver can
  delay by 40 milliseconds.

### Internal

- `benches/launch.rs` measures what a launch costs, by default and with parts of
  the configuration left out. CI's checks job runs it, and it fails only where a
  default launch's median is past 20 ms.
- CI and a checkout build with Rust 1.101.0. The minimum supported version stays
  1.91.
- Dependencies refreshed within their ranges, in the workspace's lockfile and
  the fuzzing harness's alike.

## [0.7.1] - 2026-12-23

`fcage` 0.8.1, which requires this release of the library. The network stack
reports the server each flow asks for, `fcage` learns an allowlist from a run,
and three example profiles install a project's dependencies in a sandbox.

### Added

- The network stack reports the server a flow asks for, as
  `NetStackReport::ServerAsked`: a TLS server name, over TCP or in a QUIC
  connection's Initial packets, or the host of an HTTP/1 request. A flow makes
  one report for each server, beside the one that admitted it, whose name is the
  one last resolved to the address and can be another site's there. The report
  says whether the stack resolved the server to that address. The stack
  makes these reports of the flows a name rule holds.
  `NetStackBuilder::report_servers(true)`, or `report-servers = true` in a
  profile's `[netstack]` table, has it read every other flow the guest opens for
  them too, holding and refusing nothing.
- `fcage --netstack-report-servers` turns that on for a run with
  `--netstack-log`, which it requires, and `--netstack-no-report-servers` turns
  off what a profile turned on. The log and the event stream carry the reports,
  the latter as a `network` event whose `report` is `server-asked`, with
  `server-name` and `server-resolved`.
- `fcage --netstack-learn FILE` writes the allow rules that admit what a run
  reached, as a profile's `[netstack]` table to review: one for each server a
  flow asked for, or for a name or an address where it asked for none. The run is
  held to no allow rule, a profile's own set aside, and still to every deny rule.
  `FILE` must not exist. One that leaves something out says so, as it does of a
  lookup that led to no rule, and a run that reached nothing is written as a
  table that denies everything.
- `NetStack::with_own_networks` reads the host's own networks before an
  attachment does, so `NetStack::forwards` decides an `@local` rule by them.
- Three example profiles install a project's dependencies: `install-npm.toml`,
  `install-python.toml` and `install-cargo.toml`, beside `agent-tools.toml` in
  the library's `examples`. Each takes two launches of `fcage`. The first
  fetches from that manager's registry alone and runs none of the dependencies'
  code. The second runs it, with no network and none of the registry's
  credentials. Each file's header gives its commands.
- The guide gains a chapter, "Installing dependencies", which runs those
  profiles from the fetch to the applied outputs. It covers a package published
  only as source, a script that downloads, and a registry proxy.
- The guide's "Running inside a container" covers `/dev/net/tun`, which the
  network stack needs and a container runtime leaves out.
- The guide's "Capability drops" states which files a command that keeps its
  capabilities reads past their mode.
- The guide gains a chapter, "Confining a virtual machine monitor", which runs a
  monitor with `/dev/kvm` bound into an empty root.

### Changed

- An overlay the kernel refuses is reported with a second cause beside a kernel
  before Linux 5.11: an upper layer that is on an overlay itself, as a
  container's own root is.

### Internal

- `fcage`'s tests install a hostile package under each install profile, from a
  stand-in registry with the host's own npm, pip and cargo, and skip a manager
  the host lacks. `FERRODAY_CAGE_INSTALL_NETWORK_TEST` opts into installs of
  published packages from the live registries, with uv too.
- `tests/kvm.rs` creates a virtual machine in a sandbox under the chapter's
  restrictions. `FERRODAY_CAGE_REQUIRE_KVM` turns its skip into a failure, and
  CI's checks job sets it.
- CI's container job holds the network stack to being refused without
  `/dev/net/tun` and attaching with it.
- `lzma-rust2` moves to 0.27, whose changes are to its multithreaded writers,
  which nothing here uses.
- Dependencies refreshed within their ranges, in the workspace's lockfile and
  the fuzzing harness's alike.

## [0.7.0] - 2026-12-22

`fcage` 0.8.0. Entries below marked **Breaking.** change the library's API and
behaviour and `fcage`'s flags, exit codes and output, so both take a new minor
version. `fcage` requires library 0.7.0. The library requires irongall 0.2.2,
its `alpine` feature ferrata 0.2.0, and its `tarball` feature ferrotape 0.1.1.

### Security

#### The sandbox and its launch

- **Breaking.** A command is kept in the mount namespace it was given where
  the sandbox's mounts rest on a name in a tree it can write: a path made
  read-only, a hidden path in a writable tree, the root included, and any
  other mount inside a writable bind, an overlay at a path, or a tree a raw
  mount brought. A command that left the namespace could rename such an entry
  through a descriptor it opened before, and put another in its place for the
  host's tools, or the next sandbox, to read. The launch installs a seccomp
  filter there, which refuses changing the sandbox's mounts and creating or
  entering another mount namespace, and answers `clone3` with `ENOSYS`. A
  command that mounts a filesystem, or builds a sandbox that needs a mount
  namespace, as `bwrap` does, fails under it.
  `CageBuilder::mount_filter(false)`, `mount-filter = false` in a profile, and
  `fcage --no-mount-filter` leave it out, and a `RestrictedProfile` refuses
  the key. `ResolvedInputs::mount_filter` reports it, through the new
  `ResolvedMountFilter`, `ResolvedMountRefusal` and `ResolvedPermittedFlags`,
  and a host that cannot install it fails the launch at
  `SetupStep::InstallMountFilter`.
- A path made read-only with `read_only`, or a profile's `kind = "read-only"`
  mount, keeps its name. The command could rename a directory above the path,
  which carried the read-only bind away with it, and put an entry of its own
  at the path, which the host then read. Each directory between the path and
  the nearest mount above it is now bound onto itself, so renaming or removing
  one fails with `EBUSY`, and writes inside it are allowed as before. That
  adds a mount for each directory held, and a copy of each mount beneath it. A
  failure there is the new `SetupStep::HoldReadOnlyName`.
- A path hidden or made read-only beneath a mount of the profile takes effect in
  what the command sees there where a later mount covers that one through a
  symbolic link, as `/work/l/b` made read-only covers a bind at `/work/a/b/x`
  where `l` is a link to `a`. It landed in the covered mount, and the command
  read the path's contents in the copy.
- A mount whose target lies beneath an earlier mount of the profile lands in
  that mount, whatever renames the directories above it during the launch.
  Each target was resolved from the sandbox's root, so a process writing a
  root two sandboxes share could rename a bind's mount point between two steps
  of a launch, and a `hide` or a `read_only` path beneath the bind then landed
  on nothing, or on an entry of that process's own. The launch resolves each
  such target from a descriptor of the mount it lies beneath, and follows a
  link that leads out of the mount as the command follows it. A raw mount,
  which `mount(2)` makes by path, is opened again by name once it is made, and
  is covered as long as nothing renames that path in the same moment.
- **Breaking.** A mount target whose path runs through a procfs's `self`, or
  through `thread-self`, `mounts` or `net`, which lead through it, is refused.
  The sandbox's init lays the mounts out, and a procfs resolves `self` for the
  process that reads it, so a hide of `/proc/self/mountinfo` hid the init's
  entry and left the command's in view, and so did a hide of the `/etc/mtab`
  many roots link to `../proc/mounts`. The build refuses one with the new
  `ConfigError::MountTargetOwnProcess` where the profile's path or a link the
  build reads leads there. A launch refuses one a link leads into a procfs
  otherwise, failing at the new `SetupStep::FollowMountTargetIntoProc`. An entry
  named by its process id, such as `/proc/1/cmdline`, is the init's to both,
  and is taken as before.
- **Breaking.** The host's own root is mounted `nodev` as well as read-only and
  `nosuid`, so a device node of the host's opens only where a bind names it.
  With `managed_mounts(false)`, or the host's `/dev` revealed, every device in
  the host's `/dev` the user could open worked in the sandbox,
  `/dev/vhost-vsock` and `/dev/kvm` among them; the host's `/dev` is still in
  view, and none of its devices opens. A command that needs one is given it by
  a bind. The managed `/dev`, and a device the caller binds, work as before.
- A launch no longer takes an `ENOSYS` from `mount_setattr` for a kernel
  before Linux 5.12 where the kernel's release says it has the call, as every
  kernel since does. There the answer is a seccomp policy's, as a container
  runtime's default gives for a call it does not list, and the fallback, a
  remount of the top mount alone, left every mount beneath a `bind_ro` source
  and beneath a `read_only` path writable, and the root's carried mounts
  without `nosuid`, with nothing reported. The launch fails at
  `SetupStep::RemountReadOnly` or `SetupStep::NosuidRootfs` instead, as a
  read-only host root already failed without the call.
- `CageBuilder::build` refuses a rootfs that is the host's root under another
  path, such as a bind mount of `/`, with `ConfigError::RootfsIsHostRoot`, by
  comparing the directory with `/`. It refused only a path that resolves to
  `/`.
- No signal a process of a sandbox sends makes a process of its launch dump
  the caller's memory. A command's process unblocked its signals as it was
  forked and stayed dumpable until its `execve`, a copy of the caller's
  address space all the while, so a process of the sandbox could send it
  `SIGQUIT` or `SIGSEGV` and have the kernel write that copy where the core
  pattern says, the sandbox's root or working directory among them. The
  command now unblocks its signals only once it is not dumpable, at the new
  `SetupStep::SetNotDumpable`, and a launch stage that supervises from outside
  ignores those signals. A process of the sandbox can still stop a command
  short of its exec.
- An identity map is written only through a procfs, into files opened beneath
  it. A process writing a root two sandboxes share could rename the mount
  point of the procfs a launch had made and leave a directory of its own at
  the path, whose map files then took the map's bytes and left a command under
  a range map without its nested map. Every writer of a map now refuses a
  directory that is not a procfs, with `EMEDIUMTYPE`, and opens each map file
  beneath it without crossing a mount or following a magic link.
- The directories the library creates on the host above a tree a sandbox
  writes are owner-only, mode 0700: `ensure`'s destination's missing parents,
  a layered build's upper's, and those of an overlay's upper and work
  directory at a launch. They took the umask's mode, usually 0755. What a
  sandbox writes is live on the host, so a file it made setuid was setuid to
  the calling user for any local user who could reach the tree, and its `/tmp`
  was writable by them. A directory that already exists keeps its mode. The
  guide's provisioning chapter gains "Who can reach a root".
- An overlay layer whose path runs through a missing component and a `..` back
  to a symbolic link is resolved through the link, and refused where it lies
  inside another layer. The link was taken for a directory's name, so an upper
  or a work directory spelled that way was created inside a lower the launch
  holds read-only.
- A sandbox's cgroup holds the cgroups beneath it to 512, and to 16 levels
  deep, through `cgroup.max.descendants` and `cgroup.max.depth`. A sandbox's
  root owns the leaf its cgroup namespace is rooted at, and could create
  cgroups beneath it without bound, each holding kernel memory for as long as
  it stands.
- **Breaking.** A sandbox with a cgroup that shows its command the host's
  cgroup v2 hierarchy, through the host's own root or a bind at, above or
  beneath a mount of it, is refused at build with the new
  `ConfigError::CgroupHierarchyInView` where the host does not mount the
  hierarchy `nsdelegate` and the seccomp policy lets `clone3` run. Through such
  a view, read-only included, `clone3` with `CLONE_INTO_CGROUP` started a
  process in a cgroup above the sandbox's, outside its limits and its kill,
  since the kernel judges the move by the cgroup's files, which are the
  caller's, and only `nsdelegate` holds it to the sandbox's cgroup namespace.
  The curated policy and the mount filter answer `clone3` with `ENOSYS`, under
  which such a sandbox builds.
- `SubidMapper` runs `newuidmap` and `newgidmap` at the paths `resolve` judged
  them at, rather than looking for them again at the launch, when a changed
  `PATH` or a new file earlier on it could name another. They, `id` and
  `getsubids` run with nothing of the caller's environment but `PATH`, in the
  `C` locale. An `apply` with no `resolve` before it refuses a host whose
  helpers cannot work, as `resolve` does.

#### Seccomp filters

- **Breaking.** Wherever the Landlock signal scope holds a command that shares
  the PID namespace of processes outside the sandbox, in a restriction, whose
  default it is from Landlock ABI 6, and in a sandbox under
  `pid_namespace(false)` that names it, the command runs under the process
  filter, whatever seccomp policy it has. The filter refuses `prlimit64`,
  `sched_setaffinity`, `sched_setscheduler`, `sched_setparam`,
  `sched_setattr`, `setpriority` and `ioprio_set` with `EPERM` wherever they
  name any process but the caller, which they name with an id of 0, or a
  process group or a user. No Landlock scope governs them, so a scoped command
  could still end another process of the calling user's by lowering its
  `RLIMIT_CPU`. `setrlimit`, `nice`, and `taskset` or `ionice` running a
  command work. A thread named by its own id is refused as well:
  `pthread_setaffinity_np`, `pthread_setschedparam` and `pthread_setschedprio`
  fail with `EPERM`, and a command that needs them turns the signal scope off,
  which turns the filter off. A host that cannot install the filter fails the
  launch at the new `SetupStep::InstallProcessFilter`.
  `ResolvedInputs::process_filter` reports it, through the new
  `ResolvedProcessFilter` and `ResolvedProcessRefusal`.
- **Breaking.** Wherever a Landlock network grant applies, in a sandbox under
  any network and in a restriction, the command runs under the network filter.
  Landlock's network rights govern TCP sockets alone, so the filter refuses
  the ways past them: creating a Multipath TCP socket (`IPPROTO_MPTCP`), with
  `EPROTONOSUPPORT`; creating an SMC socket, with `EAFNOSUPPORT` (`AF_SMC`) or
  `EPROTONOSUPPORT` (`IPPROTO_SMC`); and attaching an upper-layer protocol to
  a TCP socket (`TCP_ULP`), with `ENOPROTOOPT`, which a kernel that carries
  SMC's turns into an SMC one. Through x86's `socketcall`, every `setsockopt`
  is refused so. A command granted connect on one port reached every TCP
  service through each. Where the sandbox has no network namespace of its own,
  the filter also refuses `io_uring_setup` with `ENOSYS` and socket creation
  through x86's `socketcall` with `EAFNOSUPPORT`, as it does where one does. A
  consumer must act on four consequences: kernel TLS is unavailable under a
  network grant, and under a host network or in a restriction with one,
  io_uring is unavailable, a 32-bit x86 program built against glibc creates no
  socket, and a host that cannot install a seccomp filter fails the launch at
  `SetupStep::InstallNetworkFilter`. `socketpair` is held to the tests
  `socket` is. `ResolvedInputs::network_filter` reports the filter there too,
  and `ResolvedSyscallRefusal` gains `second_argument` and `third_argument`,
  the level a `setsockopt` refusal names and the protocol a `socket` one does.
- The network filter a sandbox with a network namespace of its own carries
  refuses `ioctl` with `VHOST_VSOCK_SET_GUEST_CID` or
  `VHOST_VSOCK_SET_RUNNING`, with `ENOTTY`. Where a bind brought the host's
  `/dev/vhost-vsock` into view, a command could drive the device as a virtual
  machine's driver does and reach the host's vsock services without creating
  an `AF_VSOCK` socket, past the network stack and its rules. The provenance
  record's `network-filter` lists the two refusals.
- The curated seccomp roster refuses `quotactl_fd`, `quotactl`'s twin naming a
  filesystem by a descriptor; `kcmp`, which compares two processes' open files
  and memory under the check `process_vm_readv` makes; and `syslog`, which
  reads the host kernel's log wherever `kernel.dmesg_restrict` is off. A
  restriction still sees the host's `/dev/kmsg`, and reads the same log
  through it unless a Landlock domain grants no read over it.
- The curated seccomp roster lets `unshare` run only with the flags that
  create no namespace, where it refused a list of namespace flags. A flag a
  kernel adds to create a namespace is refused with the rest:
  `UNSHARE_EMPTY_MNTNS`, which creates a mount namespace that begins empty and
  which a command under the roster alone could leave its mount namespace with,
  and any bit above the low 32.

#### Restrictions

- **Breaking.** A `Restriction` applies the unix-socket restriction by default
  where the kernel enforces it, from Landlock ABI 9, and drops the default
  below, as it drops its default scopes. A restricted command could connect to
  every pathname socket the calling user can name, the session bus's and the
  user's service manager's among them, and ask either to start any command
  outside the restriction, as `systemd-run --user` does.
  `landlock_resolve_unix(false)` and `fcage --restrict
  --no-landlock-resolve-unix` turn it off, and a grant of
  `FsAccess::RESOLVE_UNIX` admits the sockets beneath a path. A restriction
  with a cgroup also builds only where it keeps the command from every unix
  socket created outside it: `CgroupReach` gains
  `PathnameSocketsUnrestricted`, where the unix-socket restriction is off or
  the kernel below ABI 9 drops it, `UnixSocketsGranted`, for a grant of
  `FsAccess::RESOLVE_UNIX`, and `AbstractSocketsUnscoped`, without the
  abstract-socket scope. A restriction with a cgroup therefore needs Landlock
  ABI 9. Under it the kernel refuses the command any change to its mount tree,
  so a restricted command that builds a sandbox of its own, `fcage` among
  them, needs the restriction turned off.
- A restriction left at its defaults gives its command a Landlock domain on
  every kernel from ABI 2 (Linux 5.19), so the command can neither trace the
  calling user's other processes nor read their memory and environment through
  `/proc`. Below ABI 6, where the kernel enforces no scope, only a grant made
  a domain, and a restriction by seccomp alone left both open. The new domain
  refuses no file, rename or link. Under it, as under a filesystem grant, the
  kernel refuses the command any change to its mount tree, so a restriction
  whose command builds a sandbox of its own turns the unix-socket restriction
  or the scopes off, and gets no such domain.
- A `Restriction` resolves each Landlock grant's path once, at build, and
  every launch grants the canonical path it resolved to without following a
  link. A launch followed the path's links again, so one restriction launched
  twice let its first run put a link where it could write and carry its next
  run's write grant to whatever the link named: its own cgroup's files, which
  its cgroup check had judged unreachable, or the caller's home directory. A
  link met at launch now fails it at the grant, and a grant on a path that
  does not resolve is refused at build with the new
  `ConfigError::LandlockGrantUnresolved`. One that resolves into the building
  process's own entry of `/proc`, as `/proc/self` and `/proc/net` do, is refused
  with the new `ConfigError::LandlockGrantOwnProcess`, since the command's
  entry is another.
- A restriction with a cgroup judges each write grant by the device and inode
  its path opens, which is what Landlock binds a rule to, and refuses one that
  reaches the cgroup v2 hierarchy's files under another name: a bind of `/` or
  of `/sys` without its submounts, a second mount of the root filesystem, or the
  directory a mount of the hierarchy covers. It judged a grant by its path
  alone, so a write grant on such a name built, and its command could raise its
  cgroup's limits and leave its cgroup.
- The guide and `restrict`'s documentation name two reaches a restriction
  leaves open. It creates no IPC namespace, so its command reaches every SysV
  shared memory segment, message queue and semaphore set the calling user's
  permissions admit, and the user's POSIX message queues where no grant of
  reading, writing or executing governs files; the chapter gives a seccomp
  policy that refuses their calls. And a command that shares the calling
  user's PID space can write the files of another process's `/proc/<pid>` that
  the kernel lets its user write without a ptrace check, `oom_score_adj` among
  them, unless a Landlock domain that governs writing files grants none
  beneath `/proc`.
- The guide, the profile chapter, `landlock_fs`' and `landlock_net`'s
  documentation on both builders, and `fcage --help` say that each kind of
  Landlock grant restricts its own kind: a filesystem grant of reading, writing
  or executing denies every path not granted and leaves TCP binds and connects
  open, and a network grant denies every TCP bind and connect not granted and
  leaves the filesystem open. They said that configuring any grant denied every
  path, bind and connect not granted.
- The hardening chapter's and `CageBuilder::rlimit`'s examples set the CPU-time
  limit's soft and hard values alike, and both say that a command can raise its
  own soft limit as far as the hard one, so the hard limit is the one that holds
  a command that does not cooperate. The examples set ten CPU seconds as a soft
  limit under an unlimited hard one, which `ulimit -S -t unlimited` lifts.

#### Restricted profiles

- **Breaking.** `RestrictedProfile` refuses more settings that are the
  consumer's to decide.

  - `rootfs`: a rootfs is bound read-write and the launch makes its mount
    points in it, so a profile naming a host directory reached and wrote that
    subtree. The consumer gives the root after loading, and `empty-rootfs` is
    admitted. `fcage --restricted-profile` takes the root from `--rootfs`,
    `--empty-rootfs`, `--host-rootfs` or `--overlay-lower`, and refuses a
    launch that gives none where the profile asks for no empty root.
  - `stop-with-caller`, either way: set to `false`, it let the command outlive
    `fcage`, so a `timeout 60 fcage --restricted-profile ...` or a `^C`
    bounded nothing.
  - A managed mount turned off, `managed-mounts`, `mount-proc`, `mount-dev` or
    `mount-tmp` set to `false`: on the host's own root, that showed the host's
    `/tmp`, `/dev` or `/home`. The host's own root also hides the host's
    `/proc`, `/dev` or `/tmp` wherever the managed profile mounts none of its
    own there, and `reveal` takes such a hide back.
  - `required = false` in `[cgroup]`, which waived the consumer's own cgroup
    limits as well as the profile's wherever no parent was named, and a
    `cpu-weight` above the kernel's default of 100.

#### The network stack

- The network stack refuses the instance services of four more clouds, under
  any rules and under NAT64's prefix, as it refuses AWS's: Google Cloud's IPv6
  metadata server, `fd20:ce::254`, and Oracle Cloud's, `fd00:c1::a9fe:a9fe`;
  Alibaba Cloud's metadata service, `100.100.100.200`; and Azure's WireServer,
  `168.63.129.16`. Each was carried to the host's own instance, whose
  credentials or certificates it serves.

#### Provisioning

- Removing a tree, through `provision::Remove` or `provision::remove_tree`, no
  longer climbs out of a directory it has emptied through `..`. A process
  renaming a directory the removal was inside to somewhere outside the tree
  led the climb into the directory's new parent, where it unlinked entries
  with the removal's privilege. The removal now acts only on the top of the
  tree and on directories it opens by name from there, renaming a non-empty
  directory deeper down up to the top under a `.removing-` name before it
  empties it. A removal that fails partway leaves such names behind. A removal
  given a mount point fails as busy with what the mount shows untouched, as it
  did for one inside the tree.
- A provisioning run that names no cache directory makes the directory it
  downloads into afresh, readable by the calling user alone, in place of
  whatever held its name. It created it with `create_dir_all`, which took a
  directory already at that predictable name beside the tree, whoever owned it
  and whatever its mode, and the link a directory there might be. Another user
  who made one where the tree's parent let them could replace a verified
  `.deb` before dpkg read it, and dpkg then installed theirs and ran its
  scripts into the root. Under a group-writable umask the run's own directory
  was group-writable too.
- The Alpine and Gentoo layers, and Debian's cache pass, read a cache entry
  only where no user but the calling one, or root, could write it, and
  download it again otherwise. Each reads an entry twice through one
  descriptor, to check it and then to lay it down, and the descriptor held the
  file against a rename over its name but not against a write into it: in a
  shared cache, the entry's owner, or a member of its group where its mode let
  one write, could change the bytes between the two passes. A download is now
  published at mode 0644, which the umask can only narrow.
- A provisioned root, a layered build's overlay upper, and an overlay layer a
  launch creates hold no access control list that a default list on a
  directory above them would give them. Each is the top of a tree that stays
  on the host, and was made by a plain `mkdir`, so where a directory above it
  carried a default list, the top inherited it, and so did every entry an
  extraction, a bootstrap or a sandbox made beneath it. A user or group of the
  host's that the default named could then read a root's files, `etc/shadow`
  among them, and an export of the tree refused it as built under another
  identity map or wrote the host's lists into every member.
- **Breaking.** A layered build's `stage_layer` takes an overlay upper that is
  already there only where it is a directory the calling user owns, as a
  launch takes an overlay layer. It refuses one another user owns with
  `ProvisionError::Io`, of the kind `PermissionDenied`, since that user could
  change what the increment holds, and refuses an upper that is a symbolic
  link, or that has no final component, such as `/` or `..`. An increment
  staged through a link went into the directory the link names. An upper that
  is not there is made at mode `0755` whatever the caller's umask.
- A layered build's host-side writes honour an overlay's opaque marker on a
  directory the caller cannot read, as the overlay does. Such a directory was
  taken for one that shows the base beneath it, so a write beneath it could
  follow a link of the base's that the merged root does not hold. Where the
  marker is there and another id's directory keeps its value from the caller,
  the write is refused.
- **Breaking.** The Debian layer refuses a superseded release, where the
  caller names a `cache_dir`, with `DebianError::Release`. A mirror, or
  whatever answered for one over plain HTTP, could serve any older release the
  archive key had signed for a suite that states no `Valid-Until`, as Debian's
  stable suite states none. The cache records the newest release each mirror
  served for a suite, in a hidden file, for a signed repository's release from
  a mirror that is not a snapshot, unless `allow_stale_release` is set. A
  release older than the record is refused, and so is one of another
  `Codename` than a record of any of the repository's mirrors names: when
  `stable` moves to a new series, removing the records the refusal names
  accepts the change. A record that another user could write, or that does not
  read, fails the run with `DebianError::Io` naming it. The Alpine and Gentoo
  layers record nothing.
- The Debian layer refuses a release whose `Codename` is the requested suite
  where its `Suite` is another suite of that series, the request followed by
  `-`, with `DebianError::Release`. Ubuntu states the series' Codename in every
  pocket of it, and one key signs them all, so a request for `noble` accepted
  the genuine release of `noble-proposed`, or of `noble-updates`, and its
  indexes.
- The Alpine layer holds a package to the control identity its plan records
  as soon as the control segment has arrived, before anything in the package is
  parsed. The members of its signature and control segments, its `.PKGINFO`
  among them, were parsed, and its file tree digested, before a package a
  mirror substituted was refused.
- `Pool::publish` refuses a `.deb` whose control archive holds its control file
  twice, under any spelling of the name, or as anything but a regular file. It
  indexed the first and read no further, where dpkg unpacks the whole archive
  and installs the last, so a `.deb` a build sandbox wrote could be indexed as
  one package and installed as another. A control archive cut by the ceiling on
  its decompressed length between two entries is refused too, where it read as
  ending there.
- A Debian release stating more than 256 MiB for a component's index,
  compressed or expanded, is refused with `DebianError::Release` before the
  index is asked for. The length it states bounds an index read into memory, and
  was honoured whatever it was, so a repository trusted unsigned, or a signer's
  mistake, could exhaust the host's.
- The library requires irongall 0.2.2, with which the Debian and Gentoo layers
  verify an archive's signed documents, and which holds a certificate to more
  of what the certificate says of itself. A statement marked not exportable
  grants nothing, a version 6 primary key signs only where its direct-key
  signature grants it the right to, and once a self-signature has expired the
  newest older one governs again. irongall 0.2.0 could accept a signature from
  a key that one of these kept from signing. A certificate built to be costly
  no longer takes hashing out of proportion to its size to judge.
  `gentoo::CertificateHorizon::user_id` is `None` for a certificate that
  grants nothing, such as a revoked one. The library reads certificates only
  from the keyrings it embeds and the files its caller names.
- `HttpFetch` refuses a response whose head another reader would frame
  differently: whitespace before a field's colon, a line without a colon or
  with a name that is not a token, a bare CR or a NUL, a `Transfer-Encoding`
  that names no coding, and a status code of other than three digits. A line of
  nothing but whitespace continues the field before it, where it ended the head
  and left the fields after it to be read as the body. The refusal is the
  mirror's, as every transport failure is, and its connection is not kept.
- `HttpFetch` holds a chunked response to the framing its body accounts for.
  The bytes of chunk extensions, and of a size's leading zeros, counted against
  no ceiling, so a hostile mirror could have a fetch read thousands of times
  the size it was held to. A size line or a chunk that does not end in CRLF is
  refused.
- `HttpFetch` reuses a kept connection only where nothing has arrived on it
  since its last response. A server's extra response was read as the answer to
  the next request, which was then delivered a resource it did not name, to
  fail the digest check above. A connection whose peer has closed it is
  likewise passed over, rather than failing a request first.
- A compressed archive is refused where more than 256 MiB of it, past what its
  output accounts for, decodes to nothing: gzip's zero padding and empty
  members, zstd's skippable frames, xz's index and stream padding. A stream of
  those held an extraction for as long as its source lasted, outside the bound
  on what may follow an archive's end.
- What an extraction holds of an archive's directories until their contents
  are written is bounded, at 32 MiB of access control lists, each different
  list held once, and 64 MiB beside them, and an archive past either is
  refused with `ProvisionError::EntryRefused`. An archive of a few hundred
  kilobytes could take hundreds of megabytes. A directory's lists are read as
  its entry is, and one the kernel would not store is refused there.

#### `fcage` and the examples

- **Breaking.** `fcage --forward-loopback` reaches a unix target through its
  directory, opened as the run starts and held until it ends, and connects to
  the entry at the target's name there without following a link: a symbolic
  link at the name, or anything but a socket, fails the connection. It looked
  the whole path up again for each connection, following every link, outside
  every restriction the sandbox has. A command that could write a directory on
  the path, through a bind of the tree the target lies in, could put a link to
  any socket of the user's at the name, the session bus or the service manager
  among them, and `fcage` connected to that socket on the command's behalf. A
  target named by a link to its socket is refused: name the socket itself. A
  target whose directory does not exist as the run starts fails the run, and
  one whose path ends in a slash is a usage error. (`ferroday-cage-cli`).
- `fcage` escapes every control character in what it says of its own, on
  standard error, and indents every line of a message after its first. A
  profile's key holding a line break, as a TOML or JSON escape spells one, was
  quoted as it was in the refusal of the profile, so a `--restricted-profile`
  could write lines that read as `fcage`'s. A certificate's user id is escaped
  in `--debian-keyring-horizon` and `--gentoo-keyring-horizon` as well
  (`ferroday-cage-cli`).
- **`fcage`.** `--debian-repository` refuses `trust-unsigned` and
  `allow-stale-release` written with `=` and an empty value, as it refuses
  them with any other value. `allow-stale-release=`, which a variable that is
  not set leaves, turned the release's freshness check off, and
  `trust-unsigned=` read as the field being present.
- The `agent-tools` example no longer lets the command it confines write a
  gitdir the user's git reads. It held `.git/hooks` and `.git/config`
  read-only inside a writable `.git`, so a command could replace `.git`, or
  write a `commondir` file or a submodule's `.git` file, and run code as the
  user at the next git command outside the sandbox. A posture copied from the
  example holds the whole gitdir rather than its hooks and configuration, as
  the example's profile and the guide's `fcage` command line now do.

  Git in the sandbox works against private gitdirs in a session directory,
  which borrow the repository's objects read-only. The command's commits come
  back through a checked `git fetch`, whose `upload-pack` runs in a sandbox,
  into `refs/agent/<session>/`, and the checked-out branch fast-forwards to
  the command's where that adds no submodule. `--git read-only` and `--git
  isolated` are the other modes, `--session` keeps a session across commands,
  and `--protected` lists the paths held read-only. Bare repositories, linked
  hooks, and the files of the tree that the configuration has git run are held
  as a `.git` is, and a repository the command creates is reported.

### Added

#### Further commands and long-lived sandboxes

- A sandbox can start with no command of its own: `Cage::start` sets the
  sandbox up and returns its handle, its init holding it for further commands,
  and `Cage::start_pending` holds it at the gate for a network stack to attach
  first. The init takes none of the caller's streams. Unless
  `stop_with_caller` states otherwise, dropping the last of the sandbox's
  handles, or the caller's exit, ends it. `terminate` sends `SIGTERM` to every
  process of such a sandbox, which ends once none is left, reporting an exit
  code of 0. A cage that shares the caller's PID namespace is refused with
  `ConfigError::StartWithoutPidNamespace`.
- A further command can run in a sandbox that is running: `Running::exec`,
  `Running::exec_with` and `Running::exec_terminal` run an `Exec`, which
  states the command, its arguments, variables over the launch's environment,
  a working directory, the standard streams, and `stop_with_caller`, and
  return a `Running` of its own, with the caller's end of a pseudoterminal for
  `exec_terminal`. The command joins the sandbox's namespaces at the new
  `SetupStep::JoinSandbox`, under the launch's identity, limits and hardening,
  in a nested user and mount namespace of its own and, where the sandbox has a
  cgroup, a cgroup beneath the sandbox's. Its handle ends that command alone.
  A command that has not reached its exec within ten seconds is killed, and
  the call fails with `ETIMEDOUT`. A sandbox that has ended answers
  `Error::SandboxEnded`, and a restriction's handle
  `ConfigError::ExecIntoRestriction`. Each command is a Landlock domain of its
  own, so under the scopes one cannot signal another. A handle dropped without
  waiting leaves the command's join stage a zombie once it exits.
- `Running::signal` and `KillHandle::signal` deliver a signal to the command by
  its number, as `terminate` delivers `SIGTERM`: through the sandbox's
  supervisor, to the command's process alone, and for a sandbox started with no
  command to every process of it, which then holds. A number that names none of
  the signals the kernel names, a real-time signal among them, is refused with
  `Error::Signal`.
- The `session-sandbox` example keeps one sandbox for a session, started with
  no command of its own, and runs each line of its standard input in it as a
  further command. The guide's process model chapter describes further
  commands and a sandbox with no command of its own, and the agent chapter
  points a runtime that needs processes to persist between commands at them.

#### Seccomp reports and relaxations

- A sandbox or a restriction can report each call its seccomp filter refuses
  the command: `seccomp_reports(true)` on `CageBuilder` and
  `RestrictionBuilder`, `seccomp-reports` in a profile's `[hardening]` table,
  and `fcage --seccomp-reports`, which writes each refusal on standard error
  and which `--no-seccomp-reports` overrides. `Running::take_seccomp_reports`
  hands over the reports, each a `SeccompReport` naming the syscall, its
  arguments, the thread and its program, and the errno. A call answered
  `ENOSYS` is not reported.

  The build refuses a policy whose refusals could not be reported: one that
  does not allow `sendmsg`, or decides it by an argument the launch does not
  state (`ConfigError::SeccompReportsUndelivered`), reports without a policy
  (`ConfigError::SeccompReportsUnfiltered`), a precompiled program returning a
  computed value (`ConfigError::SeccompReportsUnrewritable`), and a limit on
  open files with no room for the listener
  (`ConfigError::SeccompReportsDescriptorLimit`). The filter is installed at
  the new `SetupStep::InstallSeccompListener` and its listener handed over at
  `SetupStep::HandOverSeccompListener`. A caller already under a filter with a
  listener fails to launch with `Error::SeccompListenerHeld`, and
  `host::seccomp_listener_available` says beforehand whether a launch can hold
  one. `get_seccomp_reports` reads the setting back, and the resolved inputs
  record it.
- `SeccompRules::relax` leaves the curated roster's entries for a syscall
  out, its argument conditions and errno answers with them, so a command that
  needs what the roster refuses runs with the rest of it in force. A profile's
  `[hardening.seccomp]` table spells it `relax = [...]` beside `curated =
  true`, and `fcage --seccomp-relax` joins the curated policy the flags or a
  profile set. A relaxation of rules that do not start from the roster, or of
  a syscall it holds no entry for, is refused at build.
- `ResourceUsage::cgroup_refused_processes` counts the times the sandbox's
  cgroup refused the tree a process or thread at its `pids-max`, from
  `pids.events`.

#### Overlays and change sets

- An overlay can be mounted at a path inside a sandbox, in a root of any kind,
  the host's own included: `CageBuilder::overlay_at` takes a target and an
  `Overlay`, a `Mount::Overlay` holds an `OverlayMount`, and a profile spells
  it as a `[[mount]]` table with `kind = "overlay"`, its `target` beside the
  overlay's `lower`, `upper` and `work`. Its layers are checked and created as
  an overlay root's are, and no overlay a sandbox mounts, its root's included,
  writes into another's layers: `ConfigError::OverlayLayersOverlap` names the
  two. A file made as a bind's target beneath it lands in its upper and is
  removed once the sandbox is gone. The mount fails at the new
  `SetupStep::MountOverlay`, and `ResolvedMount::Overlay` reports it. A
  restricted profile refuses it. `fcage --overlay-tree DIR UPPER` overlays a
  directory at its own path.
- What a run wrote through an overlay can be read as a list of changes:
  `provision::ChangeSet::read` walks an `Overlay`'s upper against its lowers
  and lists each `Change` by path, added, modified, removed or replaced
  (`ChangeKind`), with the type of entry before and after (`EntryKind`), a
  file's size, and whether a modified entry's content, mode, owner or extended
  attributes differ. A directory the overlay copied up for what lies beneath
  it, a file rewritten with the bytes it had, and a change of times alone are
  not changes. A layer holding an overlay record the kernel would read
  otherwise, such as a redirect, is refused with
  `ProvisionError::EntryRefused`, an overlay naming no upper or no lower with
  `ProvisionError::OverlayLayerMissing`, and an entry the caller cannot read
  is listed as incomplete, as is a directory nested so deeply that a path
  beneath it could pass 8 KiB, which bounds what one entry costs the reader.
- A change set can be written into a tree. `ChangeSet::apply` returns an
  `Apply`, which takes a `filter`, the paths it refuses to change
  (`Protected`), and a reference time (`since`, the upper's birth time by
  default). `check` lists each `ApplyRefusal` without writing, and `run`
  refuses the whole apply with `ProvisionError::ApplyRefused` where any chosen
  change is refused, for an `ApplyRefusalReason`:

  - It touches a protected path. `Protected::defaults` covers `.git`,
    `.envrc`, `.ssh`, shell startup files, hook managers', editors' and CI
    configuration, agent runtimes' project settings, and a user's systemd
    units and autostart entries. `Protected::path` and `Protected::name` add
    others. A protected path is resolved through the target's own links, and
    where `.git` is protected, so is what git reads of a repository under
    other names, such as a `core.hooksPath` or a program the configuration has
    git run.
  - The target changed its path after the reference time, lacks its directory,
    or reaches it through a symbolic link.
  - It reaches another filesystem than the target's top, or crosses a mount
    (`OtherFilesystem`).
  - It removes a directory the caller could remove only in part (`Denied`).
  - It writes a symbolic link leading out of the target (`LinkLeadsOut`),
    which `links_leading_out` allows.

  An apply stages every file and link before giving any its name. It carries
  content with its holes, links, permission bits without the set-id bits and
  what the umask withholds, `user.` attributes and access control lists. It
  writes no named pipe, socket or device, and lists each as skipped in its
  `ApplyReport`. An upper changed since it was read is refused with
  `ProvisionError::SourceChanged`, and a failure while naming is
  `ProvisionError::ApplyIncomplete`, which says what was applied.
- An upper can be copied to a new one, so two sessions continue from one
  point: `ChangeSet::fork` copies the upper the changes were read from,
  whiteouts, opaque markers and escaped attributes included, keeping holes,
  shared inodes, modes, access control lists and times, and returns the
  `Overlay` of the same lowers over the copy. The copy records when the run it
  came from began, so an apply of it still refuses what the target changed
  since.
- `fcage --changes UPPER --overlay-lower DIR` prints what a run wrote through
  an overlay, one change a line (`A`, `M` with what differs, `D`, `T`), and
  `fcage --apply-changes UPPER --overlay-lower DIR --to DIR` writes it into a
  tree, with `--only`, `--protect`, `--protect-name`, `--no-protection`,
  `--since` and `--links-leading-out`. A refused apply names each refused path
  and writes nothing (`ferroday-cage-cli`).

#### The network stack

- The native network stack serves the guest's DNS. Its nameserver answers on
  port 53, over UDP and TCP, at host 3 of each network, `10.0.2.3` and
  `fd00::3` by default, and relays each query, under a transaction id it
  draws, to the first nameserver the host's `resolv.conf` names when the stack
  attaches, a loopback resolver such as systemd-resolved's stub included.
  `NetStack::nameservers` returns the addresses to name in the sandbox's
  `resolv.conf`. `NetStackBuilder::upstream` names another resolver, and
  `NetStackBuilder::nameserver(false)` turns the nameserver off; an upstream
  the build cannot use is refused with the new
  `NetStackError::UpstreamInvalid`. The stack's profile format gains the
  `nameserver` and `upstream` keys, and `fcage` `--netstack-upstream ADDRESS`
  and `--netstack-no-nameserver`.
- `CageBuilder::nameservers` names the sandbox's nameservers. Its
  `/etc/resolv.conf` is then a read-only file of the sandbox's own holding a
  `nameserver` line for each, in place of the root's own and of the host's
  bind, under every network. It yields to a mount of the caller's at the target
  as the host's bind does. Under the host's own root it is placed where the
  host's `/etc/resolv.conf` leads, so a link into the hidden `/run` reads it.
  The build refuses more than three, an unspecified address, and a list beside
  `resolv_conf(false)` or `managed_mounts(false)`, with the new
  `ConfigError::TooManyNameservers`, `ConfigError::NameserverInvalid`,
  `ConfigError::ResolvConfContradiction` and
  `ConfigError::ManagedMountsContradiction`. A failure placing the file is the
  new `SetupStep::PlaceFile`, and the resolved inputs report it as the new
  `ResolvedMount::File`. The profile format gains the `nameservers` key, and
  `fcage` the `--nameserver ADDRESS` flag.
- The native network stack takes destination rules. `NetStackBuilder::allow`
  and `NetStackBuilder::deny` each take a `DestinationRule`: an address, a
  network, a name, or `@local`, optionally with ports (`:443`, `:80,443`,
  `:8000-8999`) and a transport (`tcp:` or `udp:`), an IPv6 address with ports
  in brackets. A deny rule that matches refuses a destination; once any allow
  rule is given, a destination no allow rule admits is refused. The stack's
  fixed refusals stand under every rule, and the gateway's loopback mapping
  and the published ports are outside the rules. `@local` matches the private
  ranges and the host's own networks, so `--netstack-deny @local` carries
  everything but the local network; `NetStack::forwards`, which asks of no
  attachment, matches it to the private ranges alone. An IPv4 rule covers the
  address's spelling under NAT64's well-known prefix too, and no other
  translation prefix. A rule parses from text and writes back with `Display`,
  and a malformed one, or one in IPv6's mapped form or inside the NAT64
  prefix, is refused with the new `ParseDestinationRuleError`. The stack's
  profile format gains the `allow` and `deny` keys, and `fcage` the
  `--netstack-allow RULE` and `--netstack-deny RULE` flags.
- A name rule, `example.com` or `*.example.com` for the names below it, works
  through the stack's nameserver, which answers a question for a name the
  rules refuse with NXDOMAIN and relays nothing.

  - An allow name rule admits a TCP flow to an address the nameserver resolved
    its name to. It admits no UDP flow, and no address in a private range or
    on the host's own networks, which an address rule admits. The stack reads
    those networks from the kernel over rtnetlink as it attaches, and fails
    with the new `NetStackError::OwnNetworks` where it cannot. A service whose
    address families are restricted, as systemd's `RestrictAddressFamilies`
    restricts them, needs `AF_NETLINK` among them for an allow name rule or an
    `@local` one.
  - A deny name rule refuses a flow to an address of its name over either
    transport, and holds the aliases an answer passes through as it holds the
    name asked for.
  - Under any name rule, a question for a name's HTTPS or SVCB records, for
    `ANY`, or for a zone is answered with no records, since those carry the
    keys a client encrypts its server name with.

  `build` refuses, with the new `NetStackError::RuleInvalid`, an allow name
  rule where the nameserver is turned off, and one over every name or every
  name under one label. It judges the wildcard's shape and not its zone: one
  over a public suffix of more than one label, such as `*.co.uk` or
  `*.github.io`, builds and admits every registrant below it.
- Under name rules, the stack reads the server a TCP flow asks for, the server
  name of a TLS ClientHello or the host of each HTTP/1 request on the
  connection, and forwards nothing the guest sends until it has. On a flow an
  allow name rule admits, an allow name rule must admit that server too, and
  on any flow it reads, a deny name rule refuses the server it matches. A
  refusal is answered with a TLS alert, or an HTTP `403 Forbidden` or `400 Bad
  Request`, before the flow is closed, and a later request refused on a
  connection resets it. The refusals are the new
  `FlowRefusal::ServerNameNotAllowed`, `FlowRefusal::ServerNameDenied`,
  `FlowRefusal::ServerNameUnfinished`, `FlowRefusal::ServerNameUnreadable` and
  `FlowRefusal::ServerNameEnded`.

  First bytes that a server could read another server from than the stack
  would are refused: Encrypted Client Hello, a browser's GREASE stand-in for
  it included, two `Host` headers, a request whose end two servers could find
  in different places, a PROXY protocol header, and the others the guide
  lists. So is an HTTP upgrade to any protocol but WebSocket: a client that
  offers `h2c` by default, as Java's `HttpClient` does, needs to be set to
  HTTP/1.1. A ClientHello or a request head not whole within ten seconds or 16
  KiB is refused. Bytes that begin neither are carried as they stand.
- Under a deny name rule that covers UDP, the stack also reads the server each
  QUIC connection on a UDP flow asks for, of QUIC version 1 or 2, in the
  ClientHello its client's Initial packets carry. The flow's datagrams wait
  while a ClientHello is unfinished, 32 within 64 KiB at most, and are
  forwarded in order once the server is admitted. A connection the rules
  refuse, or whose ClientHello the stack does not read, is answered with a
  server Initial that closes it. A datagram holding no Initial of either
  version is carried as it stands. The `netstack` feature depends on
  RustCrypto's `aes`, `aes-gcm`, `hkdf` and `sha2` for it.
- The native network stack reports each flow of the guest's it carries or
  refuses, and each question its nameserver relays, refuses, or answers with
  no records. `NetStackHandle::take_reports` hands over the new `Reports`, the
  receiving end of a queue of 1024 reports that the stack never waits on: a
  report it has no room for is dropped and counted. A flow's `NetStackReport`
  names the transport, the guest's end, the destination and the name the
  nameserver resolved to it, and a question's names the guest's end, the name
  and the record type. Each holds a `FlowAdmission` or a `FlowRefusal` saying
  what decided it, naming the rule where one did, and writes as one line.
  `fcage` writes each refusal on standard error under `--netstack-allow` or
  `--netstack-deny`, and every report under the new `--netstack-log`.
- `NetStackBuilder` reads each of its settings back, through `get_ipv4`,
  `get_ipv6`, `get_ipv4_cidr`, `get_ipv6_cidr`, `get_mtu`, `get_interface`,
  `get_host_loopback`, `get_host_loopback_ports`, `get_publications`,
  `get_nameserver`, `get_upstream`, `get_allow` and `get_deny`.
- An `fcage` profile's `[netstack]` table configures the network stack
  `--netstack` attaches, in the stack's own profile format. The `--netstack-*`
  flags compose with it: `--netstack-allow`, `--netstack-deny`,
  `--netstack-host-port` and `--netstack-publish` extend its lists, and the
  rest replace its settings, with the new counterparts `--netstack-ipv4`,
  `--netstack-ipv6`, `--netstack-nameserver` and
  `--netstack-no-host-loopback`. Without `--netstack` the table is unused, and
  `fcage` says so. A run whose table holds destination rules is refused where
  its network is the host's, and `--restricted-profile` refuses the table
  (`ferroday-cage-cli`).

#### `fcage` for programs

- `fcage --events PATH` writes everything `fcage` says of its own to `PATH` as
  events, one JSON object per line, and nothing of its own on standard error,
  which then carries the command's output alone. The stream begins with
  `hello`, which carries the vocabulary's `protocol` version, and a launch's
  ends with `exited`, with the command's status, whether its timeout expired
  and what it used, or `failed`, naming the library's error, the setup step and
  the errno where they apply. Between them come `started`, each `published`
  port, the network stack's and the seccomp filter's reports as `network` and
  `seccomp` events with their parts as members, `dropped` counts, a
  provisioning run's `progress` and command `output`, and each `warning`. Every
  event standard error would have carried as a line has that line as `text`.
  Bytes that are not UTF-8 are written as `{"base64": ...}`. A program passes
  a pipe as `/dev/fd/N`, and a file is appended to (`ferroday-cage-cli`).
- `fcage --profile` and `--restricted-profile` read a profile written in JSON
  as well as TOML, in the same schema, and take one whose first character past
  whitespace is `{` as JSON. A program passes one through a descriptor as
  `/dev/fd/N`. A JSON profile holds only what a TOML one can: a key stated
  twice, a `null` and an integer beyond TOML's are refused
  (`ferroday-cage-cli`).
- `fcage --json` prints a listing as one JSON document on a line of its own.
  `--host-report` and `--print-resolved` print their TOML document as JSON,
  with the same keys. `--changes` prints each change with its kind, its path,
  the entry's type before and after, its size, what a modified entry differs
  in, and whether it was read whole. `--apply-changes` prints the paths it
  wrote and those it passed over, or, where it is refused, each refusing
  change with its reason, the protected path or name it touches or the target
  of a link leading out, and the line the text says it in, and still exits
  125. A path that is not UTF-8 is written as `{"base64": ...}`. A launch
  takes `--json` only beside `--print-resolved` (`ferroday-cage-cli`).
- `fcage --serve SOCKET` starts the sandbox with no command and serves further
  commands in it on a unix socket it creates at `SOCKET`, mode 0600, in a
  directory only the caller's user can write, and removes once done. A program
  that connects sends requests as lines of JSON, in JSON-RPC's shapes without
  the `jsonrpc` member: `hello`, answered with the protocol version; `exec`, a
  command with its arguments, environment, working directory, path lookup,
  timeout and standard streams, or with a `terminal` of its own, answered with
  how it ended, after a `started` event and the exec's seccomp reports;
  `signal`, which delivers a signal by its number to the connection's exec;
  and `stop`. Streams are passed as descriptors attached to the request's
  first byte, and a terminal's primary comes back the same way on the
  `started` event.

  A connection runs one exec at a time, and its close ends its exec. A peer
  outside the server's user namespace, as every sandbox's process is, is
  refused before its request is read, and so is a passed file, which the
  command could reopen with more access than the descriptor carries. The
  session serves at most 69 connections, and holds at most 256 messages and a
  mebibyte of them for a client that does not read. It ends on `stop`, on
  `SIGINT`, `SIGTERM`, `SIGHUP` or `SIGQUIT`, or with `--serve-until-closed
  PATH` at the end of that input, terminating the sandbox and killing it after
  `--kill-after`. Its event stream says `serving` once the socket listens and
  `ended` last (`ferroday-cage-cli`).
- `fcage --exec SOCKET -- COMMAND` runs a command in the sandbox a `fcage
  --serve` session holds on `SOCKET`, with the client's own standard streams
  passed to it, and exits as the command did: its exit status, 124 where
  `--timeout` expired, and 125 for a failure of the client's own. It takes
  `--chdir`, `--setenv`, `--path-lookup`, `--no-path-lookup`, `--stdin`,
  `--timeout`, `--kill-after` and `--events`, as a launch takes them.
  `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` are forwarded to the command,
  and the client's end ends it. With `--terminal`, the command runs on a
  pseudoterminal of its own and the client relays its terminal to it,
  restoring it whatever becomes of the session. The client passes the
  command's streams only to a server its own user runs, in its own user
  namespace, and refuses any other (`ferroday-cage-cli`).
- `Relay::run_remote` relays the terminal of a command another process holds.
  Raw mode and its restoration, the window size, and a stop and a continue are
  the relaying process's own, as under `Relay::run`, and the command's end and
  the signals that ask for it travel through the new `relay::Remote`, which
  the caller implements over its connection to that process. A `Pty` is made
  of a primary passed across a socket with `TryFrom<OwnedFd>`, which refuses a
  descriptor that is no pseudoterminal's primary with `Error::Terminal`.
- `relay::Signals` serves a poll loop of the caller's own as well as a
  relay's: it is the descriptor the blocked signals arrive on (`AsFd`),
  `Signals::read` takes each pending signal by its number, and
  `Signals::release`, on the thread that installed them, unblocks the signals
  and closes the descriptor. `fcage` releases them as soon as its terminal
  session ends, or fails to start, where it left them blocked with nothing
  reading them, so a `^C` or a `SIGTERM` while it wound down did nothing.
- `host::peer_uid` answers the effective uid of the process at the other end
  of a unix socket, and `host::peer_in_own_user_namespace` whether that
  process runs in the caller's own user namespace. No sandbox's process does,
  though its credentials are the caller's, so a program serving a socket on a
  sandbox's behalf refuses the sandbox's processes with it.

#### What the host offers

- `fcage --host-report` prints what the host offers a sandbox, as TOML: user
  namespaces, the Landlock ABI, seccomp and its listener, a procfs of the
  sandbox's own, range maps, this process's cgroup, and a security module's
  confinement, each a table with `available` and a `reason` where a launch
  could be refused. An `apparmor-profile` table says whether `fcage` runs
  under the AppArmor profile it ships, whether the installed one is the one it
  prints, which paths of the profile's a user other than root can write, and
  whether its commands are held and a user's other programs kept off the
  profile (`ferroday-cage-cli`).
- `fcage --print-resolved` builds the sandbox or the restriction its flags and
  profile describe, prints `resolved_inputs` as TOML, and exits without
  provisioning or starting anything. An `[fcage]` table after them holds what
  `fcage` adds around the sandbox: the terminal, the timeout and its grace,
  the relayed standard streams, each `--forward-loopback`, and the network
  stack's settings, its rules and publications among them
  (`ferroday-cage-cli`).
- `host::confinement` is public. `Error::MountRefused` reports a launch whose
  mount, remount, unmount or pivot the AppArmor profile confining the caller
  refused, naming the profile and its mode as `host::Confinement`, in place of
  a bare `EACCES` at the setup step. A container runtime's default profile
  refuses every mount, so inside a container started with its defaults a
  launch fails this way. The profile is read from
  `/proc/self/attr/apparmor/current`, from Linux 5.8.
- A launch from a caller the kernel does not dump fails with the new
  `Error::NotDumpable` before it forks, and an export, a copy in or a removal
  under the single-identity map with the new `ProvisionError::NotDumpable`,
  unless the caller is root of its user namespace. Each failed at its identity
  map's first write with `EACCES`, since such a caller's `/proc/<pid>` files,
  and its children's, belong to root. `fcage` names the error `not-dumpable`.

#### AppArmor

- `fcage` ships an AppArmor profile for a host that restricts unprivileged
  user namespaces to programs a profile exempts, as Ubuntu 23.10 and later do.
  It exempts `fcage` and holds every command it runs to a child profile, which
  keeps `chown`, `dac_override`, `dac_read_search`, `fsetid`, `setgid` and
  `setuid`, and refuses every other capability and a user namespace of the
  command's own. The shadow suite's `newuidmap` and `newgidmap` run under a
  child of their own. Under the profile, `fcage` runs a restriction only where
  it gives its command a Landlock domain. `fcage --apparmor-profile` prints
  the profile, and where the restriction stops a launch, `fcage` says how to
  install or load it. The guide gains a chapter, "An AppArmor profile for
  fcage", with the steps that install it and what it holds, and `SECURITY.md`
  states which reports about it are in scope (`ferroday-cage-cli`).
- The library's crate holds an AppArmor profile template for a program that
  links it, `apparmor/template`, with the rules of `fcage`'s profile. The
  guide's chapter on that profile gains "A program that links the library",
  which gives the template and what such a program has to settle for itself.
- `host::apparmor_unconfined_restriction` and `host::ptrace_scope` read
  `kernel.apparmor_restrict_unprivileged_unconfined` and Yama's
  `kernel.yama.ptrace_scope`, the two settings that keep a user's other
  programs from reaching a profile that exempts a program from the restriction
  of unprivileged user namespaces. Each returns a `host::SysctlReading`, which
  tells a sysctl the kernel lacks from one this process may not read: some
  kernels let only root read the first.

#### Provisioning

- `Repository::keyring_horizon` reports what each certificate of the keyring a
  Debian repository's releases are verified against can still be trusted to
  do, and until when, as `Gentoo::keyring_horizon` reports Gentoo's, and `None`
  for a repository trusted unsigned. `Debian::repositories` reads a
  provisioner's repositories back, the primary first. `CertificateHorizon` and
  `Expiry` are re-exported from `provision::debian` as well.
- `fcage --debian-keyring-horizon` prints what each certificate of the Debian
  archive keyring can still be trusted to do, and until when, as
  `--gentoo-keyring-horizon` prints Gentoo's: the embedded keyring, or the one
  `--debian-keyring` names. It reaches no network (`ferroday-cage-cli`).
- `GentooEvent::PhasesNotRun` names each package a Gentoo install merges that
  defines `pkg_setup`, `pkg_preinst` or `pkg_postinst`, which the layer does
  not run, from the package's own `DEFINED_PHASES`. `fcage` prints a line for
  each.
- `GentooEvent::Replaced` reports a Gentoo merge that replaced files, links or
  pipes the root already held, naming the paths. Portage refuses such a merge
  by default where another package owns the path; this layer replaces it, and
  now says so. `fcage` prints a line for it, quoting each path.

#### Smaller additions to the library

- `Capped`, an observer that keeps the beginning and the end of each stream a
  command writes, up to the bounds `Capped::new` is given, and counts what it
  leaves out between them, as an `Excerpt` per stream with `head`, `tail`,
  `omitted` and `total`. It is the bounded counterpart of `Cage::output` and
  `Restriction::output`, whose capture stays unbounded, for a command whose
  output volume the caller does not control.
- `Limit` and `Resource` implement `FromStr`. A limit reads an amount or
  `unlimited`; a resource reads its `spelling`, the name a profile's
  `[rlimit]` table uses. They refuse with the new `ParseLimitError` and
  `ParseResourceError`.
- `SeccompArgLen` implements `FromStr`, reading `dword` or `qword`, and
  `SeccompCompare::named` gives the comparison a name and a mask make: `eq`,
  `ne`, `ge`, `gt`, `le`, `lt`, or `masked-eq` with its mask, the names a
  profile's condition uses. They refuse with the new `ParseSeccompArgLenError`
  and `SeccompCompareError`, whose variants say whether the name was unknown,
  `masked-eq` lacked a mask, or another comparison was given one.

#### Examples and the guide

- The `agent-tools` example takes `--overlay DIR`, which overlays the working
  tree, so the command's writes land in `DIR` and the tree is left as it was.
  It prints what changed and what an apply would refuse; `--apply` writes the
  changes into the tree, `--skip` leaves a path out, and `--discard` throws
  them away.
- The `agent-tools` example takes `--registries`, which attaches the native
  network stack beside its loopback listener, admitting the package registries
  of crates.io, PyPI, npm and Go by name on port 443 and nothing else, and
  prints each refusal the stack reports. `--allow RULE` admits more. A server
  name a flow sends must be one of the registries, and a flow sending none is
  held to its address alone. The example needs the `netstack` feature as well
  as `hardening`, and `examples/agent-tools.toml` carries the registries as a
  `[netstack]` table.
- The `agent-tools` example prints each call the curated roster refuses its
  command, naming the `--relax SYSCALL` that reruns the command with that call
  allowed, and the processes its cgroup refused. Its profile turns the reports
  on for `fcage`.
- The guide gains a chapter, "Driving fcage from a program", which covers the
  event stream, JSON profiles and listings, and a session's socket, protocol,
  errors and bounds. Its client in Python is run by `fcage`'s tests as the
  chapter prints it. The provisioning chapter gains "Reviewing what a run
  wrote", the terminal chapter "A further command" and "A command another
  process holds", and the agent chapter "A session over a socket".

### Changed

#### The library's API

- **Breaking.** `CageBuilder::get_stop_with_caller` returns `Option<bool>`, the
  tie as stated, `None` where nothing stated it. A profile rendered from a
  builder no longer writes `stop-with-caller = false` for a tie nobody stated,
  which `fcage` then held to as the profile's own.
- **Breaking.** `NetStack::forwards` takes the new `Transport`, TCP or UDP,
  beside the destination, since a destination rule can carry one transport and
  not the other.
- **Breaking.** `ProvisionEvent` loses its `Debian`, `Alpine` and `Gentoo`
  variants. A userland layer reports its events only to an observer bound with
  its `observe`, whose result is the provisioner a run takes. A
  `Provision::observe` observer hears `Entry` and `Read`, and still stops a
  layer's run.
- **Breaking.** A Gentoo run reports its progress in the events the other
  layers report for the same facts. `GentooEvent::Unsatisfiable` and
  `GentooEvent::Occupied` carry `required_by` where they carried `wanted_by`.
  The stage3 a bootstrap chose is `GentooEvent::Stage3Chosen`, and
  `GentooEvent::Resolved` carries the install wave's plan, resolved or
  replayed, in place of `GentooEvent::Planned`, whose byte total is the new
  `Plan::size`. A wave reports `GentooEvent::Resolving` before it resolves, and
  `GentooEvent::Downloading` for each package its cache does not hold. `fcage`
  prints a Gentoo download's progress as it prints the other layers'.
- **Breaking.** A layered build's base is an argument of the call that stages
  or resolves it: `Debian::stage_layer(base, upper)`,
  `Debian::resolve_layer(base)`, `Alpine::stage_layer(base, upper)`,
  `Alpine::resolve_layer(base)` and `Gentoo::stage_layer(base, upper)`, and
  their `Observed` counterparts. `DebianBuilder::base_layer`,
  `AlpineBuilder::base_layer` and `GentooBuilder::base_layer` are gone, so a
  provisioner serves a whole root and the layers over it alike. A provisioner
  built with a base and given to `provision::ensure` made another root than
  the caller asked for: a Debian one installed an increment's plan alone into
  an empty root, and a Gentoo one ignored the base. `Debian::stage_layer`
  refuses a provisioner built `extract_only`, which `DebianBuilder::build`
  refused beside a base. Each `stage_layer` refuses an upper that is the base,
  lies inside it or holds it, with the layer's `Config` error and before
  anything is made, and `Gentoo::stage_layer` refuses a base that holds no
  installed package.
- **Breaking.** A Debian or Alpine plan records whether it installs a whole root
  or an increment over a base, in the new `Plan::kind`, a `provision::PlanKind`:
  `resolve` makes a whole root's and `resolve_layer` an increment's. A
  bootstrap and `resolve` refuse an increment given as the plan to install, and
  `stage_layer` and `resolve_layer` a whole root, with `DebianError::Config` or
  `AlpineError::Config`, before anything is read. An increment kept as a
  document and given back was installed as a whole root, without its base. A
  plan document states the kind in its header's `Kind`, in the new formats
  `ferroday-cage-plan 3` and `ferroday-cage-alpine-plan 2`, and a document in an
  earlier format is refused; resolve the plan again to write one in the new
  format.
- **Breaking.** `NetStackBuilder::ipv4_cidr` and `ipv6_cidr` take a
  `GuestSubnetV4` and a `GuestSubnetV6`, where each took an address and a
  prefix length. A subnet holds the address plan's bounds when it is made
  (`new`, refusing with `NetStackError::PrefixInvalid` as `build` did) or read
  (`FromStr`, refusing with the new `ParseGuestSubnetError`), and writes its
  `ADDRESS/LENGTH` text through `Display`. A profile's `ipv4-cidr` and
  `ipv6-cidr` are refused as they are read where `build` refused them, one
  stated for a protocol that is turned off included, and a prefix length with
  a leading `+` is refused. `fcage --netstack-cidr` and `--netstack-cidr6`
  refuse a subnet the stack cannot take as a usage error, exit 2, where a
  prefix the family's width allowed failed at build, exit 125.
- **Breaking.** `ConfigError::OverlayLowerMissing`, `OverlayUpperMissing` and
  `OverlayTooManyLowers` carry `target`, the sandbox path of an overlay mounted
  at one, and `None` for an overlay root, and their messages name it. Each spoke
  of "the overlay root", whichever overlay it was about. The first two were unit
  variants, so a pattern that names one takes `{ .. }`.
- **Breaking.** A sandbox takes at most 4,096 of the caller's mounts, hides,
  paths made read-only and links, and the build refuses more with the new
  `ConfigError::TooManyMounts`. The build and the launch place each against
  those before it, so their cost grew with the square of the count, and a
  profile nothing vouches for, such as a `RestrictedProfile` of 16 MiB through
  `fcage`, could make either take hours.
- **Breaking.** `ProvisionError::at`, `FetchError::at`, and the `at` of
  `DebianError`, `AlpineError` and `GentooError` take as the cause anything
  that converts into an `io::Error`, a rustix `Errno` among them, and convert
  the path or URL they name when the cause arrives. The closure each returns
  holds what it was given, so one given a borrowed path borrows it until it is
  called.
- **Breaking.** A leading `+` is refused in a number the library's grammars
  define: a `CgroupLimit`'s value, a seccomp errno given as a number
  (`SeccompRules::errno`, and a profile's `errno` entries), a
  `PresentedIdentity`'s `UID:GID`, and a `Limit`'s amount. Each read `+64` as
  `64`. A `-` is refused as before.
- `CageBuilder::build` accepts a cage with no command, which only starts:
  `run`, `spawn` and the other launches that run the cage's command refuse it
  with `ConfigError::CommandMissing`, where the build refused it before. A
  command given empty is still refused at build.
- `CageBuilder::get_resolv_conf` answers whether the managed `resolv.conf` is
  wanted under the host's own root as under any other, since `nameservers`
  places one there. The host's own file is still not bound there.
- A channel a launch holds with its own processes that fails while the launch
  starts, or carries what the launch never sends, is `Error::LaunchChannel`,
  "could not communicate with the sandbox's launch": the setup's report, the
  supervisor's or the pseudoterminal's descriptor, and the identity map's
  gate. It was `Error::Wait`, which names collecting a running sandbox's
  outcome, and still does. `fcage` names it `launch-channel`.
- The library: a request with more than one fault is refused for the same one
  whichever builder states it. A `RestrictionBuilder` reports a bad environment
  variable before a NUL in an argument or an invalid resource limit, as a
  `CageBuilder` does, where it reported those first. Both report a NUL in an
  argument before an invalid resource limit or cgroup limit, where a
  `CageBuilder` reported the limits first.
- The library: a sandbox whose Landlock request the kernel cannot enforce in
  two ways is refused for the unix-socket restriction it asked for, as a
  restriction is: `ConfigError::LandlockResolveUnixUnenforceable`, where it
  reported `HostNetworkLandlockUnenforceable` for a network grant under the
  host's network beside it, or `LandlockScopeUnenforceable` for a scope no
  namespace bounds.
- `Debug` on a `CageBuilder`, a `Cage`, a `RestrictionBuilder` and a
  `Restriction` names each environment variable and leaves its value out, so a
  token handed to a command does not reach a log with the rendering. The
  profile a builder serializes to and `ResolvedInputs` carry the values as
  before.
- A Landlock access set of the wrong type in a profile, such as `access = 7`,
  is refused naming the letters the set takes, as a presented identity of the
  wrong type names its grammar. It said only that a string was expected. A
  byte string, in a format that has one, is no longer read as an access set's
  letters.

#### The sandbox and the network stack

- The managed `/dev` tmpfs is mounted `nodev`, as the managed `/dev/shm` and
  `/tmp` are. Each device node bound into it is a mount of its own, which the
  kernel asks of when the node is opened, so the nodes work as before.
- The launch makes the managed `/proc`, `/dev`, `/dev/pts`, `/dev/shm` and
  `/tmp` through `fsopen` and `fsmount`, detached, and attaches each onto its
  target's descriptor with `move_mount`, as it attaches a bind, an overlay and a
  hidden path. It mounted them with `mount(2)` through the target's
  `/proc/self/fd` path, which reached through the host's `/proc`.
  `host::procfs_blocker` mounts its procfs the same way.
- A `hide` whose path lies inside a directory bound into the sandbox, where the
  bound directory holds an entry when the sandbox is built, fails the launch
  with `SetupStep::OpenMountTarget` where the launch finds nothing at the path,
  rather than hiding nothing. An entry moved since, as by a command of an
  earlier launch that renamed the directory it is in, is under a name the hide
  does not reach. A path with nothing at it when the sandbox is built still
  hides nothing.
- The network stack reads a UDP flow's host socket, and serves a question its
  nameserver has in flight, only where its poll reported the socket. It tried
  every one of them up to four times whenever anything woke it, so quiet UDP
  flows slowed the sandbox's other traffic: with 256 open, the most the stack
  carries, a bulk TCP transfer now runs about twice as fast, for half the
  processor time.

#### Archives and access control lists

- **Breaking.** Every tar archive the provisioners read is read by ferrotape,
  at its compatible level, which refuses an archive that GNU tar, bsdtar, Go's
  `archive/tar` and Python's `tarfile` read as different members or with
  different metadata, with `ProvisionError::Archive` naming the rule it
  breaks. Archives read before and refused now include:

  - one where two pax extended headers, two GNU long names, or two GNU long
    links describe one entry;
  - one whose pax `path`, `linkpath`, `uname` or `gname` record is empty,
    whose `path` or `linkpath` record holds a NUL byte, or whose entry's name
    is empty;
  - one whose pax global header sets any record but `comment`, follows another
    with no entry between them, or falls between an entry and its metadata;
  - one whose pax `size` record declares data for a link, a device, a
    directory or a named pipe, whose bytes were read as the next header;
  - one holding a Solaris `X` extended header, a GNU volume label, or, where
    it is compressed, anything but zeros after its end marker;
  - a hard link naming no target, which was `ProvisionError::EntryRefused`,
    and a continuation from another volume, which was
    `ProvisionError::EntryUnsupported`.

  The guide lists the others. A GNU long name or long link ends at its first
  NUL, and a GNU dumpdir (`D`) is extracted as a directory. An Alpine package
  whose `APK-TOOLS.checksum.SHA1` record is not a SHA-1 in lowercase hex fails
  with `ProvisionError::EntryRefused` naming the entry, where it was
  `ProvisionError::Archive`.
- **Breaking.** The packages and stage3s the Debian, Alpine and Gentoo layers
  verify are read at ferrotape's strict level, which counts the Rust tar
  crates among the readers an archive is held to, and refuses setuid, setgid
  or sticky beside a `SCHILY.acl.access` list. A `Tarball`'s archive is read
  at the compatible level, which reads such a member as GNU tar extracts it,
  the bits kept and the list applied, so an export of a shared setgid
  directory provisions again.
- **Breaking.** A sparse member, in GNU's old form or, in a `Tarball`, any of
  its pax formats, is extracted as the file it stands for, its holes left as
  holes, where it was `ProvisionError::EntryUnsupported`. A map the readers
  extract differently is `ProvisionError::Archive`. Where an archive is read
  for anything but an extraction, such as a `.deb`'s control archive or a
  Gentoo binary package's container, a sparse member is
  `ProvisionError::EntryRefused`. `ProvisionError::EntryUnsupported` is
  removed, since no entry is refused for its type any more.
- **Breaking.** The tar extractor gives an entry the access control list its
  `SCHILY.acl.access` or `SCHILY.acl.default` text states, the form GNU `tar
  --acls` and bsdtar write and apply, which it did not read. The text's users
  and groups are the root's own, from its `/etc/passwd` and `/etc/group`, and
  a list is applied without the entries naming one the root has no account
  for. An entry recording both the text and the attribute's value is refused
  unless they state the same list. A value alone is applied as before.

  An entry is refused with `ProvisionError::EntryRefused` where libacl refuses
  its text, or reads the text otherwise or more loosely than its own rules,
  such as a qualifier spelling a number as `010` or `0x10`, and where the
  kernel would not store its list, which failed as an I/O error. So is one
  whose list names one user or group twice.
- **Breaking.** `export_tar` encodes its headers with ferrotape. It refuses a
  file with an extended attribute whose name holds `=`, a NUL, `%3D` or `%25`,
  or whose value is empty, with `ProvisionError::EntryRefused` naming the file
  and the attribute, where it spelled `=` and `%` as GNU tar does. It writes
  each access control list also as a `SCHILY.acl.access` or
  `SCHILY.acl.default` record, its users and groups by id, the only form GNU
  `tar --acls` applies. It writes a mode's permission bits alone, names a pax
  header `PaxHeader/` and the entry's last component, in the entry's
  directory, and writes a size past 8 GiB in the header block as well as in
  its record. An export's bytes therefore differ from an earlier release's for
  the same tree, and so does any digest taken of them.
- **Breaking.** An archive member whose mode and access control list disagree,
  its permission bits differing from those the list stands for, is refused with
  `ProvisionError::EntryRefused`, where it was given the list and the mode the
  list stands for. No archive written from a Linux tree holds one.
  `Tarball::list_disagreement` takes the new `provision::ListDisagreement`:
  `LeaveListOut` lays the member down without its list, with no more than the
  mode and the list's narrowing both allow, and `ListWins` gives it the list as
  GNU tar `--acls` does. `fcage --tar-list-disagreement` sets it for
  `--provision-tar` (`ferroday-cage-cli`).
- A failure in the pass that gives an extraction's directories their mode,
  access control lists and modification time, once every entry is written,
  names the step that failed, as a failure on an entry does:
  `ProvisionError::Io`'s `op` is `opening`, `setting the mode of` or `setting
  the times of`, where it was `finalizing`.
- Extracting an archive, and laying a pre-configure overlay, copies every
  file's data through one buffer rather than one cleared for each entry. An
  uncompressed archive of some hundred and thirty thousand small files extracts
  in close to a tenth less processor time.

#### Provisioning

- A provisioning run refuses a symbolic link whose target is 4,096 bytes or
  more, longer than Linux's `symlink` stores, wherever it reads one, as a copy
  into a root already did. A pre-configure overlay refuses one in its host
  tree as `ProvisionError::EntryRefused`, and an extraction, or a layer's
  write over its base, that resolves a path through one fails with
  `ENAMETOOLONG`. Only a filesystem Linux did not write can hold such a link,
  and these reads took its target whole.
- `CopyIn::run` and `Export`'s writes, given a root path holding a NUL,
  report a `ProvisionError::Io` whose source says so, `data provided contains
  a nul byte`, where it said only `invalid input parameter`. Its kind is
  `InvalidInput` as before.
- `provision::ensure` and `Provision::run`, on a filesystem that refuses
  `RENAME_NOREPLACE`, such as NFS, look the destination up before the plain
  rename that publishes the tree, and fail with `ProvisionError::Io` where a
  directory was made there after the check, empty or not, as they do on any
  other filesystem. They replaced an empty one.
- A copy into a root under a range identity map whose copy process is lost
  before the delegate applies the map, or whose control socket fails while
  it does, reports `ProvisionError::Io` with `op` `forking the copy process`,
  as a removal names its spawn. It said `waiting for the identity map to be
  applied`, which is the copy process's own step, and which it still reports
  where its own wait fails.
- A mirror that answers with a body over the size the signed index states ends
  the run, naming the mirror, as one that answers with the right size and the
  wrong digest does. The run asked the next mirror, and where none served the
  resource it reported the last mirror's failure instead.
- **Breaking.** `Alpine::stage_layer` refuses an `upper` that already holds an
  increment's apk database, with `AlpineError::Config`. The second increment's
  database recorded the base and itself, so the first one's files stayed in the
  upper with nothing recording them. Stage each increment into an upper of its
  own, with every package it is to hold.
- A Debian or Gentoo signing subkey whose binding, or the counter-signature the
  binding embeds, was made over SHA-1 before 1 February 2023 signs, where it
  was refused. A primary key self-signed over SHA-1 before then already
  signed, and GnuPG accepts both. A binding or counter-signature made over
  SHA-1 since that date is refused, as before.
- A keyring a Debian build names, through `DebianBuilder::keyring` or
  `RepositoryBuilder::keyring`, is refused at `build` with
  `DebianError::Config` where the file holds more than 16 MiB. It was read
  whole, however long, before it was parsed.
- The Debian layer decodes a `.deb`'s `control.tar` and `data.tar` members as
  the compression their names state, as dpkg-deb does, and refuses one whose
  bytes are another compression, or none where the name states one, with
  `ProvisionError::Archive`. It decoded each as its bytes began, so a
  `data.tar.xz` holding a plain tar extracted under `extract_only`, which
  dpkg-deb refuses. A `.gz` member holding a plain tar, which dpkg-deb's zlib
  reader passes through, is refused too.
- Parsing a Debian archive's package indexes takes about a sixth less time: a
  name that a package's relations mention is copied only the first time it is
  met, rather than parsed out with its version and qualifier at every mention.
- The Alpine layer refuses a package whose data segment holds a regular file
  with no `APK-TOOLS.checksum.SHA1` record, with `ProvisionError::EntryRefused`,
  as apk 3 refuses one as an obsolete format. It laid the file down with no
  `Z:` line, so a root held a file that apk would not have installed and that
  an audit had nothing to check against. A symbolic link stating no checksum is
  laid down without one, as apk lays it down.
- An Alpine resolution follows apk-tools 3.0.13, which Alpine v3.23, v3.24,
  v3.25 and edge ship, in place of 3.0.9, through ferrata 0.2.0, which the
  `alpine` feature now requires. `AlpineEvent::Rules` names 3.0.13 as the
  release the rules were measured against, and reports repositories offering
  it as offering that release, so `fcage` prints no line for any of those
  releases. As ferrata measures it, each of the 28,639 packages of Alpine
  v3.25's `main` and `community`, resolved alone, resolves to apk.static
  3.0.13's packages in apk's order.
- The Alpine layer refuses an index that apk reads by passing a record over:
  one holding a record whose name apk does not load, which apk passes over
  with a warning, and one whose text ends without a line feed, whose last
  record apk drops. An index holding a record named with a leading `_` or `+`
  was read, and is refused. An installed database ending without a line feed
  is refused too, since an increment would leave its last package out of the
  database it writes. A line of 131,072 bytes or more refuses an index or a
  database, as apk refuses it, and a line of one byte separates records, as
  apk reads it, where it refused the index or database.
- `GentooBuilder::build` refuses an `install` list with no `binhost`, and a
  `prefer_use` with no `install` list, with `GentooError::Config`. A bootstrap
  refused the first only once the stage3 was downloaded and extracted, and
  ignored the second.
- `GentooBuilder`'s `Debug` output ends its field list without `..`, as it
  withholds no field.

#### `fcage`

- **Breaking.** `fcage --netstack` names the stack's nameserver in the
  sandbox's `resolv.conf`, through `CageBuilder::nameservers`, rather than
  binding the host's. It does so under `--host-rootfs` too, where it composed
  nothing, and on a host whose nameservers are all loopback or link-local,
  such as systemd-resolved's stub, where it composed nothing and warned. A
  sandbox on such a host now resolves. `--no-resolv-conf`,
  `--no-managed-mounts`, `--nameserver` and a mount of the run's own at the
  file still decline it. The `fetch-sandbox` example does the same.
- **Breaking.** `fcage` refuses an empty value for every flag that takes one,
  as a usage error, but for the value `--setenv` sets and the empty
  `--landlock-scope`, which is no scope. An empty value is what an unset
  variable expands to, and most flags took it: `--keep-caps ""` dropped every
  capability, and `--export-to ""` and `--debian-cache ""` failed later or
  named the working directory. A `--keep-caps` list of separators alone is
  refused as well, since `--drop-caps` is how every capability is dropped
  (`ferroday-cage-cli`).
- **Breaking.** A flag that takes a number refuses a leading `+`, which it
  read as though the sign were not there: `--timeout`, `--kill-after`, the
  ports, `--netstack-mtu`, `--run-as`, `--identity-map`'s extents, a seccomp
  condition's `arg=`, `value=` and `mask=`, the timestamps, and
  `--gentoo-max-pointer-age` (`ferroday-cage-cli`).
- `fcage --overlay-lower` refuses an empty value, what an unset variable
  expands to, as the usage error any other bad value is, where a launch
  reported an invalid configuration, `cannot use "" as the rootfs`.
- Where a launch both fails and loses a relayed stream, `fcage` says how the
  launch ended first and the relay's failure after it, so its last line is the
  one its exit status follows (`ferroday-cage-cli`).
- `fcage --rlimit` refuses an unknown resource as `unknown resource "NAME",
  expected one of address-space, ...`, the library's `ParseResourceError`,
  where it gave serde's `unknown variant` message (`ferroday-cage-cli`).
- `fcage --seccomp-allow-rule` and `--seccomp-deny-rule` refuse an unknown
  `len=` or `op=` in the library's words, `unknown argument width "NAME",
  expected one of dword, qword` and `unknown comparison "NAME", expected one
  of eq, ne, ge, gt, le, lt, masked-eq`, and refuse an unknown `op=` for its
  name where it comes with a `mask=`, where they refused the mask
  (`ferroday-cage-cli`).

#### Documentation

- `CageBuilder::drop_all_capabilities` and the guide's capability drop state
  that a command creating a user namespace of its own holds every capability
  inside it, over what that namespace owns, unless a seccomp policy refuses
  creating one, as the curated roster does.
- The Gentoo guide states that `env-update` is not run after a merge, so a
  library in a directory only an `/etc/env.d` `LDPATH` names is not found until
  it is, and that a path another package's entry claims is replaced rather
  than refused.

### Fixed

#### Launching and supervising a sandbox

- An overlay-rooted launch mounts on a kernel that answers a layer handed to
  the overlay as a descriptor with `EBADF`, as Ubuntu 24.04's 6.8 kernel does.
  The launch fell back to naming the layers by path only on `EINVAL`, so on
  such a kernel every overlay launch failed with
  `ConfigError::OverlayUnavailable`, whose message blames a kernel older than
  Linux 5.11.
- A launch that AppArmor's restriction of unprivileged user namespaces stops,
  on Ubuntu 23.10 and later with `kernel.apparmor_restrict_unprivileged_userns`
  at `1`, fails with `Error::UsernsUnavailable` naming the restriction. The
  restriction lets the namespace be created and refuses the capabilities its
  creator would hold there, so the launch failed past the `unshare`, at its
  first step that uses one, with a bare `EPERM` or `EACCES`.
  `host::userns_blocker` reports the restriction only where it applies to the
  calling program, which a forked child that creates a user namespace and
  uses a capability in it measures. A program whose AppArmor profile allows
  `userns`, and a privileged one, are not blocked, and were reported as
  blocked wherever the sysctl was `1`. The remedy the blocker states names
  that profile first and the sysctl, which lifts the restriction for every
  program, last.
- A launch whose launch stage exits before publishing the supervisor fails
  with `Error::SupervisorLost` and asks the init the stage forked to end the
  sandbox. It waited for the publication for as long as the sandbox ran, with
  the command running and no handle to it: the init holds the socket the
  publication travels on, to read the caller's requests, so the socket did not
  close with the stage. The launch watches the stage's exit beside it.
- A wait on a handle that captures output returns once the command's outcome
  is known and its supervisor has exited, whatever the command left running.
  It delivers what each stream still holds, up to the pipe's capacity, and
  closes it. A command launched without a PID namespace leaves its descendants
  holding the streams, and the wait lasted as long as the last of them, after
  a `kill` too, which ends the command alone there. What a process left
  running writes after the outcome is not delivered.
- A wait no longer blocks on a launch stage stopped after it reported the
  command's outcome. Without a PID namespace, the stage supervises the command
  from outside as the caller's own user, and a process the command left behind
  could stop it between its report and its exit, which held the reap that
  collects it, in `try_wait` and `wait_deadline` as much as in `wait`. The
  stage is killed before it is reaped. The bounded-stop recipe states its
  condition: without a PID namespace a kill ends a command's descendants only
  through a cgroup, and any of them can stop the stage again unless Landlock's
  signal scope keeps them from it.
- A cage or a restriction whose command would run as the host's root user
  refuses a finite `Processes` limit with the new
  `ConfigError::RlimitRootExempt`, since the kernel lets such a process fork
  past `RLIMIT_NPROC` in any user namespace and the limit held nothing. A root
  caller's command runs as that user under the single-identity map and under a
  restriction. The documentation of `Resource::Processes` also said a
  restriction's count was the sandbox's processes, where it is every process of
  the calling user's on the host.
- `Running::kill` and `terminate`, and a `KillHandle`'s, continue the launch
  stage of a sandbox without a PID namespace. The command runs as the stage's
  own user and could stop it, as `kill -STOP $PPID` does, and the stopped
  stage then never collected the command's outcome, so a wait after a kill
  never ended.
- A caller that is a child subreaper no longer accumulates a zombie for every
  sandbox with a PID namespace it waits for. The kernel reparents the
  sandbox's init to such a caller once the launch stage exits, and nothing
  collected it; the wait now does, once it has exited.
- A file bind onto a regular file the root ships, which the sandbox's root
  cannot read, such as a host's `/etc/shadow` under a bound `/etc`, binds. The
  launch reopened the target for reading to take its shared lock, and failed
  at `CreateMountTarget` with `EACCES`; a file it cannot read is none a launch
  created, and it now binds without the lock, as it does where the lock is
  refused.
- A listener or connection a pending launch opens in the sandbox's network
  namespace, and the namespace descriptors it opens to do so, are held above
  the standard streams' numbers. With one of them closed in the caller, the
  listener took it, as every other descriptor a launch holds does not.
- `relay::Signals`, and the embedding, terminal and streaming chapters, name
  every thread the library starts: an `Interrupt`'s was missing, and the
  embedding chapter said a launch starts none.
- A process the library forks, which by the post-fork discipline never
  panics, ends with exit code 127 should a panic unwind in it, rather than
  unwind out of the fork and run the caller's code in the copy.
- A kill through a `Running` or a `KillHandle` that finds the supervisor
  already exited records nothing, so a supervisor that ended some other way,
  as by the kernel's out-of-memory killer, reads as `Error::SupervisorLost`.
  It read as termination by `SIGKILL`.
- `CageBuilder::read_only`, `ReadOnly` and the guide say that before Linux 5.12,
  which lacks `mount_setattr`, a path made read-only has only the top mount of
  its tree made read-only, as a read-only bind has, and that a mount beneath it
  keeps its own flags.
- A launch that finds a file bind's target locked by another sandbox's teardown
  waits up to a second for the teardown to remove it, looking again every
  millisecond, and then creates it anew. It looked again 64 times with nothing
  between the looks but a yield of the processor, which a teardown descheduled
  on a loaded host outlasted, and then bound onto a name about to be removed.
  The guide says that on overlays sharing an upper the target's lock is not seen
  by the teardown, and that the other sandbox keeps its bind regardless.
- The provenance record's `no_new_privileges` is `true` where the thread that
  makes the record is already under the flag, as a caller started by `setpriv
  --no-new-privs` is, since the command inherits it. A sandbox that set the
  flag in no other way was recorded without it.
- `Running::terminate` and `KillHandle::terminate` retry a request a signal
  interrupts, rather than failing with `EINTR` where the supervisor had left
  earlier requests unread and the program handles a signal without
  `SA_RESTART`.
- `Running`'s readiness descriptor reports the handle's work from the moment
  there is a handle, however the launch made it. Until the first `try_wait` it
  watched nothing, so an event loop that waited on it before asking the handle
  anything waited for good. A launch whose descriptor cannot watch the sandbox
  fails with `Error::Spawn` and ends the sandbox.
- `Pending::proceed` on a sandbox that died while it was held returns
  `Error::SupervisorLost`. The release was written to a pipe, so it raised
  `SIGPIPE`, which ended a caller that takes the signal at its default action,
  and a caller that ignores it was handed a `Running` for a command that never
  ran.
- A launch that fails with `Error::SupervisorUnreceived` leaves no cgroup
  beneath the cgroup parent. The sandbox was ended, and the cgroup stayed where
  its last process had yet to exit.
- A wait that its deadline ends delivers all that the captured streams held then,
  as its documentation says. It delivered one chunk of each, 8 KiB, and left the
  rest for the next wait.
- A kill ends the wait on a command whose exit a `ptrace` tracer holds, where a
  launch stage supervises the command from outside it: without a PID namespace,
  and under a restriction. The stage waited for the tracer to let go, and
  `Running::kill` and `KillHandle::kill` found the command gone and did nothing,
  so the wait that followed a kill never ended. The outcome is reported as
  `SIGKILL`.
- On the host's own root, a path hidden beneath another the sandbox hides or
  mounts over no longer stops a later mount beneath it where it finds nothing.
  `/home` and `/run` are hidden there by default, so hiding `/home/me/.ssh` and
  binding a file at `/home/me/.ssh/config` failed the launch while creating the
  mount target. The directories on the way are made, as they are with no hide.
- A sandbox whose `/etc` or `/etc/resolv.conf` is made read-only keeps the
  managed `resolv.conf`, the host's under host networking. `read_only("/etc")`
  was taken for a tree of the caller's, which the managed file yields to, and
  the sandbox was left without it. The file is placed before the path is made
  read-only, and is read-only with it. `CageBuilder::get_resolv_conf` answers
  `true` for such a sandbox.
- A small limit on open files no longer fails the launch. The command's limits
  were set before the launch opened its nested namespace's map files and a
  Landlock grant's paths, so `--rlimit open-files=3:3` failed while denying
  `setgroups`, with `EMFILE`. The limit on open files is set last, once the
  launch opens nothing more.
- The guide and `CageBuilder::bind`'s documentation say that the managed
  `resolv.conf` comes after the caller's mounts, ahead only of a path made
  read-only at it or above it, which takes the file in. They said it was
  applied last of all.
- A sandbox on the host's own root places a mount target that a link leads
  into a filesystem of the sandbox's own, a hidden directory or the managed
  `/tmp`, where the link leads, and creates what it needs there, whether or
  not anything stands at the link's end. The launch followed the link to
  nothing and failed with `ENOENT` at `SetupStep::OpenMountTarget`.
- An observer whose `progress` panics during a launch ends it: the sandbox's
  processes are killed and waited for, the launch stage is reaped, and the
  targets the launch created in the root and its cgroup are removed, before
  the panic reaches the caller. The panic left the command running out of the
  caller's reach, the stage a zombie, the targets in the root and the cgroup
  occupied.
- A launch returns, and a capture of the command's output completes, whatever
  the caller forks on another thread meanwhile. The caller made the pipes whose
  end says that the command runs, that its supervisor is gone, and that its
  output is complete, so a process forked while it did, and that ran no other
  program, held one open and kept the call waiting for as long as it lived. The
  launch stage makes them now, and hands the caller the ends it reads.
- The embedding chapter's tokio recipe for cancelling a sandbox kills it when
  the async side is dropped, before the kill handle reaches it or after. As
  written, a future dropped before the handle arrived left the sandbox running
  with nothing able to kill it, and its blocking task waiting on it. The
  chapter no longer says a handle cannot cross an await point.

#### Terminals

- `fcage --terminal` ends the lines it writes while it holds the caller's
  terminal in raw mode, a forward's reports among them, with a carriage return
  and a line feed where standard error is a terminal. Raw mode turns off the
  processing that adds the return, so each line began where the last one
  ended.
- `fcage --terminal`'s help, and the terminal chapter, say that under
  `--restrict` the command sees the host's `/dev/pts`, so only Landlock grants
  that leave it out keep it from opening the caller's terminal by its path. The
  help said the command reached nothing of that terminal.
- Standard output and standard error that are one file opened apart are each
  written through their own descriptor, unless nothing tells the two apart. In
  `1<> log 2>> log`, standard error overwrote the head of the log rather than
  being appended, and beside a standard output that cannot be written it was
  lost. `> log 2>&1` and `>> log 2>> log` keep the order the command wrote in,
  as before.
- `fcage --terminal`, and a `Relay` in raw mode, take the terminal and its input
  when a session started in the background is brought to the foreground. They
  waited for a `SIGCONT`, which bash's `fg` sends only to a stopped job, so the
  terminal stayed cooked and what was typed was not relayed.
- A relay without raw mode re-reads the window size when it is continued, as one
  with raw mode does.
- A `SIGTSTP` stops a relaying process only where the signal's default action
  would. A session leader, which has no shell to continue it, relays on rather
  than staying stopped.
- Dropping the handle of a sandbox that holds the caller's terminal gives the
  terminal back from a job a shell with job control inside the sandbox gave it
  to, a group of the sandbox's PID namespace other than the sandbox's own. It
  gave it back only from the sandbox's own group or one with no process left,
  so a drop while such a job ran left the caller in the background of its own
  terminal for good.
- A relay session whose terminal `relay::restore_terminal` restored for a panic
  that was then caught, on the main thread or on the session's own, puts the
  terminal back into raw mode at its next wakeup. The session's guard took raw
  mode for still in force, so it never entered it again, a stop and a `fg`
  included, and a typed `^C` went on reaching the relay as a signal, which ends
  the sandbox. The guard's own restore no longer replays its settings over the
  ones the shell set after the hook's.

#### Restrictions and seccomp

- The unix-socket restriction with no file grant beside it leaves a `rename`
  or a `link` from one directory into another allowed. Its Landlock domain
  governed `RESOLVE_UNIX` alone, and the kernel refuses both calls under a
  domain that governs any filesystem right unless a rule grants them, so each
  failed with `EXDEV`: under `landlock_resolve_unix(true)`, under the host's
  own root, and under a `Restriction`'s default. The domain grants them on the
  root. The kernel still refuses to move or link an entry beneath a grant of
  `FsAccess::RESOLVE_UNIX` from outside it, so a socket outside a grant is not
  carried under one.
- `tools/seccomp-profile.py` reads a rule in moby's older form, which names one
  syscall under `name`, and refuses a profile with a rule that names none. It
  left a refusal in that form out of the profile it wrote.

#### Host probes, cgroups and identity maps

- `host::own_cgroup` finds this process's cgroup, and a `Restriction` with a
  cgroup builds, where something in the mount namespace is mounted at a path
  that is not UTF-8, or the cgroup's own name is not. The mount table and
  `/proc/self/cgroup` were read as text, so either made `own_cgroup` answer
  `None`. An unreadable mount table also had every restriction with a cgroup
  refused with `CgroupReach::MountTableUnread`, and a refused procfs mount
  reported without the mounts covering it.
- An `/etc/subuid` or `/etc/subgid` allocation that reaches the top of the id
  space composes to a map that stops at 4294967294, the last id the kernel
  maps, rather than failing the build as the delegate's defect. One whose count
  is wider than an id is read as shadow reads it, up to the same id, rather
  than passed over.
- `host::range_map_blocker` and `SubidMapper` report a shadow helper whose file
  capability counts only in another user namespace as unprivileged, as it runs,
  rather than as a working helper whose map the kernel then refuses.
- `host::range_map_blocker` and `SubidMapper` pass over a file on `PATH` the
  caller has no execute permission on, as executing a bare name does, rather
  than take it for the helper wherever anyone has the permission.
- Host probes answer, and range identity maps are established, in a caller that
  ignores `SIGCHLD` or keeps a thread that reaps its children.
  `host::seccomp_available` and the probes beside it answered `false` there, so a
  Debian or Alpine bootstrap was refused on a host that could run it, and
  `SubidMapper` failed with "No child processes" though the shadow helpers had
  run.
- An identity map whose text is a page or longer is refused at build, as the
  kernel refuses to take it. A host with 4 KiB pages reaches that before the 340
  extents a map may hold, so such a map passed `build` and failed the launch. The
  map a subordinate allocation composes to is cut to what a map file takes by the
  same rule.
- A range map that names only the caller's own uid or gid in one id space builds
  without a subordinate allocation for that space, as `newuidmap` and
  `newgidmap` write it without one. `SubidMapper` asked for both allocations
  whatever the map named, so a host with `/etc/subuid` entries and no
  `/etc/subgid` ones refused it.
- `host::range_map_blocker` and `SubidMapper` no longer report
  `NoSubordinateAllocation` where `nsswitch.conf` sources subordinate ids from a
  directory service and `getsubids` answered none. `getsubids` answers the same
  where it cannot reach that service, so the reason is now
  `SubordinateAllocationUnknown`, naming the source and what `getsubids` said.
- `Error::UsernsUnavailable` no longer names the `user.max_user_namespaces`
  sysctl as the blocker. That limit answers `ENOSPC`, which is
  `Error::NamespaceLimitReached`, and never the refusal this error reports.
- `host::range_map_blocker` and `SubidMapper` report a shadow helper on a
  filesystem mounted `nosuid` as the new
  `RangeMapBlocker::HelperOnNosuidMount`, since the kernel honours neither its
  setuid bit nor its file capability there. Such a helper counted as working,
  so a build and a provisioner's preflight passed and the map failed at the
  launch.

#### The network stack

- The network stack reads ICMP in an IPv4 packet and ICMPv6 in an IPv6 one
  alone. An ICMPv6 echo request or neighbor solicitation carried in IPv4, or an
  ICMP echo request carried in IPv6, was taken for a request of the interface
  and withheld unless it named an address the stack holds. The interface now
  receives it and answers it with an error from the destination, as it answers
  any protocol it does not read.
- The network stack reads a packet's IP version before it acts on the packet.
  A frame whose version was not its ethertype's, which the interface discards,
  was read as what the rest of its header said: a TCP connection attempt in
  one opened a flow and connected to the host. Only a frame built by hand
  carries such a version, which a sandboxed command, holding no capability
  over its network namespace, cannot send.
- `fcage` refuses `--netstack` with `--deny-net`, and `--netstack` or
  `--forward-loopback` with a profile that sets `network = "none"`. The stack
  attached to a sandbox denied the network gave it one.
- The network stack creates its tap with the `TUNSETIFF` request number each
  architecture's kernel headers give it. It used the one most architectures
  share, which powerpc, mips and sparc encode otherwise, so attaching failed
  there. The request also sets `IFF_TUN_EXCL`, so it creates the interface or
  fails, and never attaches to one of the name that already exists.
- The network stack serves each TCP connection attempt on the flow it opened
  for that attempt. A flow listened for its SYN on the destination and took
  one from any port of the guest's, and a flow whose attempt the guest reset,
  as its kernel does for a socket closed while connecting, listened again, so
  the next attempt to that destination could land on another's. A flow whose
  attempt is reset or dropped now ends at once, its host connection with it,
  where it held its slot, its buffers and the connect until the thirty-second
  establish deadline. A connection made again from the same port right after
  such a reset is carried rather than reset.
- The network stack neither connects for a TCP segment of port 0 at either
  end, which its interface discards, nor carries a datagram to or from port 0,
  which nothing can answer. A datagram from port 0 to a port another flow held
  open opened a flow of its own, whose replies were dropped.
- `NetStack::attach` refuses a sandbox that shares the host's network namespace
  before it listens on a published port, which it opened and closed again, and
  as `NetStackError::SharedNamespace` even where the port is already taken.
- A connection `fcage --forward-loopback` carries ends once a side that had
  shut its sending half has gone: a reset, or a unix target's close, at once,
  and a TCP peer that closed or died without a word by keep-alive probes every
  25 seconds. It was held, with its place among the forward's 128, until the
  other side sent something or the run ended. What a side that has finished
  sending sent is held for a side that does not read it for 100 seconds, and
  the connection is then reset. An idle connection whose two sides live is held,
  half-closed or not.
- `fcage --forward-loopback` reaches a unix socket whose path is longer than a
  socket address's 108 bytes. The path was taken, and every connection the
  command made was then reset (`ferroday-cage-cli`).
- The netstack gives the guest what a host peer sent ahead of a reset, and then
  the reset. A host socket that reported an error was dropped with whatever the
  peer had sent still queued on it, so a guest whose upload a server refused
  early, with an HTTP 413 say, read a bare reset where a client on the host
  reads the answer. An end of stream ahead of the reset is passed on as well. A
  guest that takes none of it for 100 seconds is reset.
- `NetStackBuilder::build` refuses an MTU above 65,521, the most a tap interface
  takes, with `NetStackError::MtuInvalid`, whose new `maximum` field states it.
  Such an MTU built, and the attach then failed with a bare `EINVAL`.
- The netstack forwards small TCP writes at once, in both directions. Each side
  of a flow ran Nagle's algorithm over again, so the second of two small writes
  waited for the first to be acknowledged, whatever the guest's program or the
  host peer had set `TCP_NODELAY` to. A request and an answer of two small
  writes each took milliseconds over the loopback, and take some tens of
  microseconds.
- A UDP flow the network stack carries keeps its host socket when the host
  reports an error on it, the refusal an ICMP message brings back among them.
  The error ended the flow, so the guest's next datagram opened another, from
  another source port.
- The networking chapter says that the stack's interface answers a packet of a
  protocol the stack does not carry, such as SCTP, with ICMP
  protocol-unreachable, or in IPv6 a parameter problem, in the name of
  whatever destination the packet named. It said that the stack answers for
  its own addresses and nothing else. Nothing leaves the host for such a
  packet.
- The userspace-networking chapter says a Landlock network rule bounds the
  network stack's TCP egress alone. It said the rule bounded egress, while
  Landlock's network rights cover TCP alone and the stack carries UDP to every
  port.

#### Extraction, export and copying

- An `Export` refuses an entry whose POSIX access control list names a user or
  group the identity map does not hold, with `ProvisionError::EntryRefused`. The
  kernel reports such an entry with the id that stands for no one, not the
  overflow id, so the export recorded a list no extraction could apply.
- An access control list naming an id the identity map has no id for is
  applied by the tar extractor and by `CopyIn` without the entries naming one,
  the rest as recorded. The whole list was narrowed to its owner, owning group
  and everyone else, which gave each user and group it named, a denied one
  included, their class's access. `CopyIn` still reports such a list as
  `AttributeSkip::UnmappedId`.
- Extraction gives a directory reached by more than one spelling, through a
  link such as a merged-`/usr` root's `lib`, the metadata of the last entry
  that describes it, as GNU `tar` does, and the same metadata on every run. It
  kept one record per spelling, so a directory a file implied through one
  spelling could take `0755` after an entry stated it `0700` through the other,
  and two entries under two spellings ended in whichever order a hash map
  chose.
- An export reads no data the archive leaves out. The walk streamed every
  file in full, under a subtree the filter excluded and under every later name
  of a file with several links, and the archive's encoder discarded it, so a
  ceiling on the sink never saw it: a sparse file of terabytes, which costs its
  writer nothing, linked a few thousand times, kept an export streaming zeros
  for a day. The encoder now tells the walk to skip such an entry, and the
  sink's ceiling bounds the export as the documentation says.
- Creating a chain of missing directories, for an archive entry whose parents
  the archive does not name, costs a step per directory. Each directory was
  made after resolving every prefix of the chain from the root again, so a
  chain as deep as a path allows cost the square of its depth.
- Extraction consults the run's cancellation check before every entry it reads,
  skipped ones included, and every four mebibytes of an entry's data. It asked
  only before each entry it extracted, so one large entry, or a run of entries
  it skips, could not be cancelled until it was read through.
- An archive entry whose path runs through a loop of symbolic links is refused
  with `ProvisionError::EntryRefused`. It was reported as
  `ProvisionError::EntryUnsafe`, an escape attempt, though a loop the archive
  laid down inside the tree reaches nothing outside it.
- A failure the export or copy-in process meets on an entry names that entry's
  path in `ProvisionError::Io`, or the directory it was reading where it failed
  on the directory itself. Both named only the tree's root.
- `Export::write_to_path`'s documentation, and the guide's, give the archive's
  mode as `0o644`, which the umask can only narrow. Both said `0o666` less the
  umask, as a shell redirection makes a file.
- `Tarball` consults the run's cancellation check before each read of its
  source, so a run stops in what follows an archive's last entry and in a
  stretch of a compressed stream that decodes to nothing, where it read on to
  the end.
- An archive that names a directory through a symbolic link extracts whatever
  modes it gives the directories on the way. A directory's mode was applied in
  the order of the names' lengths, so one denying its owner search could come
  before a directory still to be opened through it, failing the extraction. A
  directory named through a link that a later entry points elsewhere keeps the
  mode and time its entry states.
- `Export::write_to_path`, and every other file the library publishes by
  rename, accepts a destination whose name is as long as a directory holds. The
  staging file's own name was longer, and failed with `ENAMETOOLONG`.
- `CopyIn` copies a source as deep as it descends, 128 levels, on a thread with
  little stack. It needed several kibibytes of stack a level, and a thread of
  musl's default 128 KiB overflowed.
- `CopyIn`, and the Debian and Alpine layers' pre-configure overlay, refuse a
  destination that is the source tree, or lies inside it, with the new
  `ProvisionError::CopyDestInside`, before anything is copied. A copy descended
  into what it had just written: `CopyIn` until the depth it walks to stopped
  it, naming that depth, and the overlay until the copy failed or the disk
  filled. A copy of a tree onto itself succeeded, replacing every file with
  itself. The check compares the two by device and inode, and so do an
  export's refusal of an archive inside its tree and a layered build's of an
  upper that is not apart from its base, which now recognise a directory a bind
  mount presents at another path.
- `CopyIn`, an export that filters or meets a hard link, and the owners a
  Debian or Alpine layer gives what it laid down, raise no `SIGPIPE` where the
  child process they write to has exited part-way: on an entry it refused, a
  full disk or a refused owner. A caller that takes the signal at its default
  action, as a C program does, was killed, where one that ignores it, as a Rust
  program does, got the child's own report. What the caller writes to the
  child goes over a stream socket, sent with `MSG_NOSIGNAL`, and the child's
  report is what a caller of either kind gets.
- An export leaves out an extended attribute that is removed while it reads the
  entry. It wrote such an attribute as an empty one, which no archive records,
  so the entry was refused with a message about an empty value.
- Extraction gives an entry the fraction of a second a pax `mtime` record
  states, as GNU `tar` keeps it. It cut every time to the second.
- An export, a copy into a root, and a layered build's carry of a base's
  directory leave out the properties Btrfs stores a file by, such as
  `btrfs.compression`, as attributes the host assigns. Btrfs lists them among
  a file's extended attributes and gives a new file the one its directory
  holds, so an export of one tree from a Btrfs host carried them and differed
  from the same tree's from another host.
- An export that fails to read an entry's extended attribute, or its data,
  once the entry's frame has begun fails naming the entry, with what it was
  doing and the error. It failed reading its own stream, as `failed to fill
  whole buffer`, naming only the root, since the failure arrived where the
  entry's bytes were due. A file capability rooted at an id the export's
  identity map does not hold is one such failure.
- A copy into a root that fails to open a directory the root already holds, or
  to remove an entry in the way of a directory, says so. It said it was opening
  a directory just created, or creating one.
- A removal, an export, a copy into a root and a re-owning of a tree's entries
  end where their helper process dies or gives up while a process the caller
  forked holds a copy of its descriptors. So do the call that opens a listener
  in a sandbox's network or attaches the network stack to it, and one that runs
  a shadow helper to write an identity map. The library read the end of the
  helper's channel as its death, and a process another thread forks as the
  helper starts, and that runs no other program, keeps that channel open for as
  long as it lives, so the call never returned.

#### Publishing and removing a root

- A removal that holds the publication lock, as `provision::remove` and
  `Remove` do by default, renames the tree to `.<name>.removing` beside it
  before deleting any of it, so the destination holds the whole tree or
  nothing. `provision::ensure` takes any directory at its destination for a
  published root without waiting on the lock, so a publication that started
  while a removal walked the tree returned `Provisioned::Existing` for part of
  it, and so did one after a removal that failed part-way. What a failed
  removal leaves under that name, the next removal or publication of the
  destination deletes.
- A publication, and a removal of a published root filesystem, clear everything
  a killed or failed run left beside the destination. `ensure` and `Provision`
  delete the package cache such a run kept beside its staging directory, and
  `remove` and `fcage --remove-rootfs` delete the staging directory and that
  cache along with the tree, or without one. `Remove::overlay_upper` and `fcage
  --remove-overlay-upper` delete the cache a killed layered build kept beside
  its upper. On a host where the bundled delegates cannot establish the
  subordinate map, every removal that names no delegate of its own goes on under
  the single-identity map. There, a staging tree holding a directory its mode
  denied its owner, such as a `/usr/bin` at `0555`, failed every later
  publication of the destination with `ProvisionError::RemoveUnprivileged`.
- A publication waiting for another run to release the destination's lock stops
  when its observer cancels, as `ProvisionError::Cancelled`. It waited for the
  other run to finish first, so a `^C` did nothing to an `fcage --provision-*`
  that was waiting its turn.
- A published root filesystem's top directory is at mode `0755` where its
  provisioner sets none, whatever the caller's umask. A tarball with no `./`
  entry published its root at `0700` under a umask of `077`.
- An archive whose `./` entry denies its owner read can be published, and so can
  one into a directory its owner can write but not list. The sync before and
  after the rename opened both.
- `provision::ensure` refuses a destination whose name is longer than 232
  bytes with `ProvisionError::DestUnusable` before it makes anything. A
  staging tree's package cache is the name and 23 bytes more, and no name is
  longer than 255 bytes, so such a destination failed part-way, at the first
  name it kept beside the destination that could not be. A removal takes such
  a name, which nothing can be at, for one that is absent: `provision::remove`
  of a tree whose name was 233 to 245 bytes long deleted the tree, then failed
  and left its lock, and every later removal failed the same way.
- A removal that falls back to the single-identity map, where the bundled
  delegates cannot establish a range map, reports a failure there that is no
  refusal, such as `EBUSY` from a mount in the tree, as `ProvisionError::Io`.
  It was reported as `ProvisionError::RemoveUnprivileged`, naming the delegate
  the host lacks as the cause.
- A bootstrap's host-side steps empty a file its owner can neither read nor
  write, where they failed with `EACCES`.

#### Layered builds

- A layered build carries a base directory up into the upper without its file
  capability. A sandbox can give a directory it owns one, and the calling user
  could not set it on the copy, so an increment beneath such a directory failed
  to extract with `EPERM`. A capability on a directory grants nothing.
- A symbolic link a layered build carries up from its base keeps the owner and
  group the base holds it at, as a directory it carries does. It was left owned
  by the calling user, which is root inside.
- A layered build extracts a hard link that names its target through a symbolic
  link of the base's, `lib64/x` for a file the increment lays at
  `usr/lib64/x`.
- A directory a layered build carries up from its base keeps the base's
  modification time whole, its nanoseconds included, and is never given the mode
  and time of an earlier directory whose inode it was given.
- A layered build that fails or is cancelled while it extracts gives the
  directories it had carried up from the base the base's mode, time and owner.
  An upper the caller had made is kept through such a failure, and its carried
  directories were left at `0700`, hiding the base's, where a later run found
  them and carried nothing.
- A layered build writes a tree as deep as a whole root can hold. Its walk
  through the base held two descriptors for each directory above an entry, so an
  increment about five hundred directories deep failed at the usual descriptor
  limit.
- A layered build that writes beneath a base directory the caller may search
  and not read carries that directory's access control lists up with it, as
  the overlay's own copy-up does, and its copy inherits none from the upper.
  The copy carried no list and kept one inherited from a default list above
  it, so the merged root showed the directory with the base's mode, whose
  group bits are the list's mask, and without the list's named entries: the
  owning group got the mask's permissions, and the users and groups a default
  above it named got entries the base never had.
- Each layer writes its package database, and the rest of what it writes into a
  root it is building, beneath a directory a package shipped without its owner's
  write or search, as `var/db/pkg`, `var/lib/dpkg` or `lib/apk/db` can be. The
  build failed with `EACCES`. The directory is opened to the calling user for
  each step and then has its own mode and modification time back. A layered
  build's base is never changed.

#### Fetching

- A mirror at the filesystem's root, `file:///`, is joined to a path as
  `file:///debian/...`. Every trailing slash was taken from a mirror, which
  left `file:` and the path read as an authority.
- A package body the batched download refuses ends the run. Every provisioner
  that fetches packages several at a time left a refused body to the mirror
  walk, which fetched it from the same mirror and refused it again.
- `HttpFetch` reads a URL and resolves a redirect's target as RFC 3986 does. A
  fragment is left out of the request, `http://host?x=1` names the host `host`,
  a port of zero is refused and an empty one is the default, and a `Location`
  has its dot segments resolved, its path merged with the base's path alone,
  and a query without a path applied to the base's. A `Location` naming another
  scheme is refused where the scheme has no `//`, rather than requested from
  the mirror as a path. A connection is reused for its host in any case.
- `HttpFetch` refuses a URL that carries a user or a password, and one whose
  IPv6 host is not in brackets, as `FetchError::Url`. Each reached the resolver
  as a host name and failed there, which sent the run to its next mirror and
  hid the misspelled one.
- `HttpFetch` reads a file a server labels with the coding the file is stored
  in, such as a `Packages.gz` sent with `Content-Encoding: x-gzip`, as Apache
  sends one where `AddEncoding` names the extension. It took the label for a
  coding applied to the transfer and refused the mirror.
- `HttpFetch` holds the connections of one batch of downloads open for the
  next. Each batch of sixteen packages opened as many new connections as
  `HttpFetch::concurrency` allows, where a whole bootstrap now opens that many.
- A batched download that a caller's `Fetch` answers as arrived, where the
  sink refused the body as running past the size its entry may hold, is left
  to the walk over the mirrors, which reports it as the body past its size it
  is. It was checked as a body that arrived, and reported as one whose digest
  did not match.

#### The Debian layer

- A layered Debian build whose increment upgrades dpkg keeps the increment's
  `start-stop-daemon`. The stand-in the configure wave runs with was written
  over it, and removing the stand-in revealed the base's older launcher, so the
  layer's database named one dpkg and its launcher was another's.
- Under the single-identity map, a layered Debian build whose increment
  upgrades coreutils configures with `chown` and `chgrp` stubbed, as a full
  bootstrap does. The unpack wave laid the real tools back over the stubs, so a
  maintainer script changing ownership to an id the map cannot hold failed. A
  bootstrap now keeps a program that a pre-configure overlay lays over a
  stand-in, where it put back the copy it had set aside.
- The Debian resolver no longer panics where a package resolved while the
  selection settles unselects one that comes after it in the selection, which
  a conflict on a chosen alternative does.
- The Debian layer's documentation of `snapshot_fallback`, and of a snapshot
  mirror as a repository's primary, no longer says such a mirror can serve only
  the release current when the snapshot was taken. The moment in its URL bounds
  the release from below only where the release states a `Valid-Until`, which
  Debian's stable suite does not, so any earlier release the key signed passes,
  as it does from a live mirror.
- The field-and-stanza reader takes space and tab alone as whitespace, as apt
  does. It took every Unicode space, so a continuation line holding a no-break
  space ended the stanza, splitting it into two halves apt reads as one, and a
  value lost a no-break space at its end.
- The Debian resolver walks the versions a `name/release` entry switches to on a
  stack of its own. It made a call per switch, so a chain of versioned
  dependencies only the named release carries, as long as an index made it,
  overflowed the thread's stack.
- A Debian `Release` that lists one index twice in a digest section, with two
  digests at one size, leaves the index out, as it does one listed at two
  sizes. The later line silently replaced the earlier.
- A `.deb`'s `ar` member size, a `.PKGINFO` count, a mirror URL's port, and an
  HTTP status code are read as runs of digits, as the tools that write them
  spell them. Each took a leading `+`, which Rust's integer parser accepts and
  none of those formats does. A Gentoo container's `BUILD_TIME` is read as the
  binhost index's reader reads it, so a value the two read differently is no
  longer a mismatch between them.
- `Available::providers` names a Debian package once for a virtual name it
  provides twice, as `Provides: awk, awk (= 1.3)` does. It named it once for
  each.
- A member of a `.deb` whose name ends in two slashes, or is padded with
  anything but spaces, is refused as dpkg-deb refuses it, and so is a member
  size padded with anything but spaces. Each was read as the member it is not.
- A `Filename` in a Debian index or a plan may hold no `?`, `#` or `\`, as
  written or percent-decoded, and must name a file rather than end in `/` or
  `.`. Each asked a mirror, or a transport of the caller's, for something other
  than the path. A `.` component and a doubled slash, which flat repositories'
  generators write, are accepted as before.
- A numeric zone offset in a Debian release's date is a sign and four digits. A
  second sign inside it, as in `+-905`, was read as part of the offset.
- A layered Debian resolution that unselects a package keeps the refusal of a
  base package whose status stanza states no version, and the increment's
  replacement for one. The first was dropped, leaving the dependency unmet, and
  the second went from under the packages needing it.
- A base's `triggers` file naming one package by two spellings of its identity
  runs the package's trigger once over an Alpine increment, where it ran twice.
- A layered Debian build whose base already carries every package asked for
  leaves its root directory at the mode any increment does, and empties a
  machine id the pre-configure overlay laid, as after a dpkg wave.
- A foreign bootstrap, and `debian::foreign_interpreter`, find the target's
  `binfmt_misc` handler by the executables it is registered for, as the kernel
  does, and not under the name `qemu-<target>` alone. A host that registers
  `qemu-aarch64-static`, or a name of its own, was refused before any
  download. The bootstrap is refused where several enabled handlers run the
  target's binaries and only some carry the fix-binary flag, naming the one
  without it, since the kernel runs the one registered last, which
  `binfmt_misc` does not show. `debian::foreign_interpreter` answers `None`
  where several enabled handlers differ. A registration that cannot be read,
  and may be the target's, lets the bootstrap proceed, where it failed with an
  I/O error.
- An ASCII-armored keyring is refused as one, naming `gpg --dearmor`. It was
  refused as a keyring whose packet framing is damaged.
- A Debian bootstrap whose pre-configure overlay replaces a conffile a package
  ships no longer fails its configure wave. dpkg found the overlay's file where
  it had the package's to install, asked which to keep, and read the end of its
  empty input as no answer. The wave keeps the overlay's file, and the package's
  version is left beside it under dpkg's own `.dpkg-dist` suffix.
- A Debian bootstrap leaves the root's own `/usr/sbin/policy-rc.d` as it found
  it. The bootstrap writes one that forbids every service start while packages
  configure, and afterwards removed whatever held the name, a policy a package
  ships or the caller's pre-configure overlay laid among them. A package's is now
  set aside and put back, as the other programs the bootstrap stands in for are,
  and the overlay's is in force for the configure wave and stays.
- A Debian bootstrap or layer under a range map gives each directory, and each
  unchanged conffile, a package ships the owner the package states. The
  extraction lays every file as root of the map before dpkg runs, and dpkg gives
  a file its package's owner when it lays it again but keeps a directory or a
  conffile it finds, so `at`'s spool directory was root's, where `atd` runs as
  `daemon`. `DebianError::Ownership` reports an owner the map does not hold.
- The Debian layer reads a package's owners by name before id, as dpkg does,
  when it records the entries the single-identity map flattens to root. An entry
  naming another user or group beside the id 0 was not recorded, and dpkg failed
  to give it that owner.
- A suite that is a path, such as `buster/updates`, binds to a release that names
  the series alone, where the release lists its components under the path's last
  segment, as Debian's security archive published them. Every such suite was
  refused as another suite's release.
- A Debian index holding a byte that is not UTF-8, as a maintainer's name in
  another encoding, is read, as apt reads it. The whole index was refused with
  `DebianError::Index`.
- The Debian layer reads a repository's `binary-all` index beside the
  architecture's own, where the release offers `all` and does not state
  `No-Support-for-Architecture-all: Packages`, as apt does. A package of
  `Architecture: all` a repository publishes there alone was not found, and a
  repository of such packages alone was refused as not offering the architecture.
- A Debian index that the release's own mirror does not serve, and that another
  mirror serves from a different state of the archive, is asked of the next
  mirror. The digest mismatch ended the run, and a mirror that held the right
  index was never asked. Where none has it, the run fails naming the first
  mirror whose index differed, by its digest or by running past the length the
  release states.
- A Debian version whose epoch is written with a sign, `+2:1.0`, is ranked at
  that epoch, as dpkg ranks it. It was read as having none.
- A `Pool::publish` that refuses a package leaves the pool's `InRelease` and
  `Release.gpg` in place. It removed them before it read any package, so a
  refused publish left a pool that had been signed unsigned.
- A pool that publishes a suite beneath another, `buster/updates` and then
  `buster`, no longer lists the inner suite's components in the outer one's
  release. `Pool::publish` refuses a suite or a component with a segment
  beginning `binary-`, which it published with no index listed.
- A layered Debian build that upgrades a package of its base keeps a conffile of
  the package's that was changed in the base, as dpkg does. The increment's own
  copy was laid over it before dpkg looked.
- A Debian resolution is no longer refused over a conflict of a package it does
  not install. A package taken for a dependency and dropped again for a clash
  also drops what it alone needed, and a clash one of those had stated stayed
  among the refusals. apt installs the same request.
- A `Pool` publish given two builds of one version, or two versions an epoch
  apart, whose later one the pool already held at their one path, leaves the
  index naming the file the path holds. The earlier build's staged copy was
  still renamed over the path, under an index entry naming the later one's
  digest, so every bootstrap that selected the package from the pool failed
  its digest check.
- The Debian resolution reads a dependency's version stated with no operator,
  `bb (2.0)`, as `bb (= 2.0)`, and a `Provides` entry stating an operator other
  than `=` as providing nothing, as dpkg and apt read them. It read the first as
  a dependency on any version and the second as providing the name at none, so
  it selected what apt refuses, and dpkg, configuring with `--force-depends`,
  left the dependency unmet without a word.

#### The Alpine layer

- **Breaking.** A layered Alpine build settles a path an increment ships and a
  package of its base holds as two packages of one bootstrap settle it, by what
  the base's database records of that package. The increment's file shadowed the
  base's whatever either package said. Two packages that disagree now fail the
  staging with `AlpineError::Collision`, a path the base's package keeps by its
  `replaces` is left to the base, and a path the increment's package takes leaves
  the base's record, so the merged `installed` claims each path once. A base
  whose database `apk` itself refuses, for a file line before any directory or an
  `r:` or `q:` that does not read, is refused as the base is read.
- The Alpine provisioner refuses a package whose path holds a newline. It
  recorded the path in `lib/apk/db/installed` as it stood, so the archive's text
  after the newline read back as fields of the record, or as a record of its
  own for a package the root does not hold.
- The Alpine provisioner records a package's size in `lib/apk/db/installed` as
  the index stated it, rather than as the length of the file a mirror served.
  The signature segment is covered by no digest, so a package served with
  another signature recorded another size, and two bootstraps of one plan
  could differ.
- The Alpine provisioner archives a package script whose name is longer than a
  tar header's name field under a pax `path` record, which `apk` reads. It
  refused the bootstrap instead, so a package whose name and version ran past
  about 44 bytes could not be installed with its scripts.
- `Alpine::resolve` and `Alpine::resolve_layer` answer with the plan where
  `AlpineBuilder::plan` set one, as the Debian layer's do, rather than failing
  for want of an include. `resolve_layer` refuses a plan naming a package the
  base carries, as `stage_layer` does.
- A layered Alpine build whose base already carries every package asked for is
  laid the pre-configure overlay, its root directory's mode, and the rest of
  what an increment of something gets. Only its database was written.
- A directory several Alpine packages ship has the owner and the mode that the
  package with the highest `replaces_priority` states, and among packages with
  one priority the one whose name sorts first, as `apk` gives it, rather than
  those of whichever was laid down last. Each package's record states the owner
  its package does. Under a layered build's increment, a directory the base holds
  keeps the base's owner and mode. A package holding one file in another's private
  directory no longer opens it.
- A layered Alpine build runs the trigger of a package its increment installs for
  every directory the package watches, as `apk add` does, where it ran it only
  for those the increment's packages ship. `mandoc-apropos` installed over a base
  that holds manual pages so indexes them. A pattern with a leading `+` is still
  given only the directories the increment ships, and its trigger runs with no
  argument where the pattern matches others alone.
- An Alpine trigger's pattern is matched as `apk` matches it in full: a `\` takes
  the next character as itself, and a set may name a class, as `[[:digit:]]`. The
  first was matched as a backslash, and the second as the characters it is
  spelled with. A set also takes a range that runs on from another, as `[a-c-z]`,
  the two ends of one that is reversed, and a collating symbol, as `[.a.]`, which
  matches nothing.
- A layered Alpine build keeps a file or a link beneath the base's `/etc` that no
  package of the base owns, as `apk add` does, where the increment's package
  ships that path. The package's is written beside it as `<path>.apk-new`, or
  left out where the two hold the same. It replaced the base's in the merged
  root, so a setting written by hand was lost from view. A file a package of the
  base gives up to the increment's is kept the same way where it has changed
  since that package laid it down. The base's
  `/etc/apk/protected_paths.d/*.list` names other directories to protect, or
  exempts some, read as `apk add` reads them, and a list that cannot be read
  fails the staging.
- An Alpine root's database records a hard link whose archive entry states no
  digest with its target's, as `apk` records it. It recorded none.
- A layered Alpine build accepts a base that records a package of a name no
  repository could publish, such as the `.build-deps` that
  `apk add --virtual .build-deps` installs. It was refused with
  `AlpineError::Config`.
- An Alpine `pin` withholds a package of another name that provides a pinned
  name, unless the pin holds that package as well, and a requirement only such
  a package meets fails with `AlpineError::Pin`. It was offered, so a package
  published since the pin was taken, providing the pinned name at a later
  version, answered a dependency on it in place of the pinned package, and the
  pinned build no longer matched its plan.
- An Alpine root's installed database writes `T:`, `U:` and `L:` for a
  package that states no description, URL or license, each empty, as apk
  writes them. It left the three lines out.
- An Alpine index's record whose origin holds a carriage return, or begins or
  ends with a space or a tab, refuses the index as it is read, as an origin that
  is not UTF-8 does, and an origin with nothing in it is none. A release's `Date`
  or `Valid-Until` folded over several lines, or holding a carriage return, is
  recorded in a Debian plan on one line, and one with nothing in it is a date the
  release does not state, as apt reads both. `alpine::KeySet` refuses a key name
  that holds a line break or begins or ends with a space or a tab. Each resolved,
  and the plan recording the resolution was then refused by `to_document`.

#### The Gentoo layer

- A Gentoo resolution finds a build that answers every atom asked of a slot,
  where one is published. It kept the build the first atom to ask for a package
  had settled on, so `dev-vcs/git[keyring]` was refused over a current stage3:
  an earlier dependency took `x11-libs/cairo` without `X`, which GTK then
  required. A build whose own requirement is refused also gives way to another
  build of its version that does not meet the refusal. A resolution chooses
  between builds carrying as many USE flags as each other by the flags the
  root's packages carry, before their build time, so a package built once for
  each Python is installed for the one the root has, and a request can resolve
  to other builds than it did.
- The Gentoo layer matches a blocker in an any-of group where what it names is
  not installed, as the package manager specification does. A resolution read
  `|| ( !a b )` over a root holding `a` as matched and installed neither, and
  replaying a plan admitted it; it now takes `b`, or refuses the group. A group
  holding a blocker is settled after the rest of the install list and its
  closure. Each such group a resolution settles, and each one a package in the
  root states and the root alone matches, is matched again against the
  finished set, and one the install leaves unmatched is a conflict.
- The Gentoo layer does not count a weak blocker, `!`, against the package
  version that states it, as the package manager specification exempts one. A
  package blocking the other versions of itself was refused as blocking
  itself. A strong blocker, `!!`, still counts against its own version.
- A replayed Gentoo plan skips a package only where the root holds the build
  it names: the version, the slot and sub-slot, the USE flags, and the
  container where the root's entry records one. It skipped any package the
  root held at the version, so a replay over a root holding the same version
  built with other flags installed nothing for it and reported the plan
  installed. Another build of the version is now refused as occupying its slot.
- A Gentoo resolution's refusals name at most 4 MiB of text between them, and
  an atom's USE flag is held to 128 bytes and its slot to 256, the longest a
  build states. A hostile index of about a megabyte, whose blockers each
  matched a thousand builds through an atom tens of kilobytes long, made a
  resolution's refusals name about a gigabyte. A conflict shares its blocker's
  text with the others the blocker makes.
- The Gentoo layer refuses, as unreadable, a root's package database entry
  whose `SLOT` is not a slot and sub-slot the package manager specification
  allows, or whose `USE` holds a word that is no flag. Both reached a caller
  unchecked, through `InstalledPackage::slot` and `use_flags`, and a `SLOT`
  holding a newline forged a line of `fcage`'s package listing.
- The Gentoo provisioner downloads each binary package into, and reads it back
  from, the cache directory it resolved when it made the binhost's chain there.
  It went by path at each later step, so a directory of the chain that another
  user of a shared cache replaced with a link carried the download, and the
  read, wherever the link led. What was read was still verified.
- The Gentoo provisioner leaves a cache entry in place when it does not verify
  for the package asked for, and replaces it only with a download that does. It
  removed the entry on any refusal, including one that names a valid build of
  another record at the same path.
- The Gentoo resolver orders a package after the builds that answer its any-of
  runtime dependencies, as after those answering its plain ones. A group's
  chosen alternative carried no ordering, so it could merge after the package
  that needs it, which the order of merge ordinals, and what a wave that fails
  part way leaves behind, then showed.
- A Gentoo pointer is refused with `GentooError::Stale` where the system clock
  is before the Unix epoch and so cannot judge its age. The bound was skipped.
- A Gentoo binary package whose image ships one path twice is recorded with one
  `CONTENTS` line for it, describing what is there. It was recorded with a line
  per entry, or failed to merge where a link followed a file.
- A Gentoo install of more packages than the process may hold files open no
  longer fails. The directory of every package's cache entry was held open from
  the cache pass to the last merge.
- A Gentoo binary package whose image names an entry with more than one slash
  after `image` is merged, rather than refused as naming an absolute path.
- Reading the merged package database of a layered Gentoo build takes time in
  proportion to its entries. It went through every package once for each entry
  the upper holds, so an upper a sandbox had filled with small entries took
  minutes of processor time before anything was fetched.
- The Gentoo layer takes two spellings of one version, `1.0` and `1.0-r0`, for
  one version wherever it compares two builds. The builds under each are ranked
  together, and `Catalogue::versions` lists the version once.
- A Gentoo binhost index's record holding a carriage return in a value a plan
  carries, its slot, flags, dependencies or path, is left out as the index is
  read, as one folded over several lines is. It was resolved to, and the plan
  recording the resolution was then refused.
- A Gentoo merge writes a package's database entry under portage's
  `-MERGING-` name and renames it into place once whole, removing one an
  earlier merge stopped part way through, as portage does. It wrote the entry
  in place, file by file, so a merge stopped part way into a layered build's
  kept upper left an entry without its `SLOT`, which failed every later read of
  the root, or without its `CONTENTS`, which the next resolution took for an
  installed package.
- Reading a Gentoo root's package database charges each name a directory
  lists to the 64 MiB the read may cost as the name is read, a category's as
  well as an entry's, and stops the listing at the bound. A directory was
  listed and sorted whole before its entries were charged, and the categories
  were never charged, so a database of many names cost what it held before the
  bound was asked.
- A Gentoo package merges beneath a directory that an earlier package, the stage3
  or an earlier increment left without its owner's write or search, as portage
  merges it as root. The merge failed with `EACCES`. The directory is opened to
  the calling user, its owner, for as long as the merge writes, and then has its
  own mode, access control lists and modification time back, or what the later
  package states, whether the merge finishes, fails or is cancelled. A directory
  of another id's is left as it is. The Debian and Alpine layers' pre-configure
  overlay, and an increment staged into an upper that already holds one, write
  beneath such a directory the same way. A package that ships an entry in a
  directory its owner cannot search installs in every layer, where reading the
  entry back, for its digest or its owner, failed.
- A Gentoo package that ships a file whose mode denies its owner read, such as
  `0111`, merges, as portage merges it as root. Digesting the merged file failed
  with `EACCES`. The file has its own mode back once it is open.

#### `fcage` and the examples

- `fcage` prints a line for each Gentoo package a resolution refuses because
  its slot is already taken, as it does for an unsatisfiable atom and a
  blocker. The refusal went unprinted until the run failed.
- `fcage --help` says a command run as an identity other than the sandbox's
  root, through `--run-as` or `--present-as`, starts with no `HOME`. It said
  every launch's base environment held `PATH` and `HOME`.
- A profile, a plan, a pin and a trusted key past 16 MiB are refused, naming the
  file and the bound, rather than read whole into memory: a path such as
  `/dev/zero` had no bound. A pipe, `/dev/stdin` among them, is read to its end
  as before.
- A line `fcage` writes of its own on standard error is one write with its
  newline, so what the command writes to the same standard error no longer
  lands between the two (`ferroday-cage-cli`).
- `fcage --alpine-plan` and `--alpine-pin` take a document resolved for
  another architecture without `--alpine-arch` repeating it, as the
  `--debian-*` pair do. `fcage` named the host's architecture to the builder,
  which refused the document (`ferroday-cage-cli`).
- A `fcage --debian-repository` whose `keyring=` cannot be read, or is no
  keyring, is a failure, exit 125, as one `--debian-keyring` names is. It was a
  usage error, exit 2, since the keyring was read as the command line was
  parsed (`ferroday-cage-cli`).
- `fcage` refuses a launch before it provisions the root where a build would
  refuse it whatever the root holds: a resource limit whose soft value is above
  its hard one, `--no-managed-mounts` beside a managed mount asked for, a bind
  whose source does not exist. It refused the same once the bootstrap was done
  (`ferroday-cage-cli`).
- The `agent-tools` example's stand-in service answers at most 16 of the
  command's connections at once and gives each 10 seconds in all for its
  request. It started a thread for every connection and held each to a timeout
  per read, so a command could make it hold any number of threads, each for as
  long as it kept trickling bytes. `Pending::listen` says what serving a
  listener costs the caller.
- The build examples leave less behind and check more. `deb-build`,
  `musl-build` and `cross-arch-test` write into an overlay over `--rootfs`,
  discarded when the run ends, rather than into the root itself, and
  `deb-layer-pipeline` clears a killed run's layer and an earlier run's packages
  before it builds a component. `cross-arch-test`'s probe fails where it was
  built for another architecture or byte order than the one asked for, where it
  only printed both. It knows `armel` and `loong64`, and says that an amd64 host
  runs i386 itself. `musl-build` opens only regular files of the output, and an
  artifact with a damaged header no longer ends it in a panic.

### Internal

- `host::apparmor_restricts_userns` answers whether AppArmor's restriction of
  unprivileged user namespaces applies to the calling process, over the probe
  `mechanism::probe_userns`; `host::userns_blocker` and a launch's diagnosis
  of a refused step ask it.
- `tests/apparmor.rs` runs launches with AppArmor's restriction of
  unprivileged user namespaces in force, under
  `FERRODAY_CAGE_REQUIRE_USERNS_RESTRICTION`, and CI's checks job puts the
  restriction back for them once the suites that need it lifted have run.
- CI's jobs share composite actions: `.github/actions/sandbox-facilities`
  provisions what the security-property suites need,
  `.github/actions/skipped-tests` lists the tests a run skipped, and
  `.github/actions/rust` sets up the pinned toolchain or the MSRV, a target's
  standard library, the dependency cache, and the pinned nightly and
  cargo-fuzz where a job asks. The guards run in a `guards` job of their own,
  which builds nothing, an `arm64` job runs the test suite natively on aarch64
  with the user-namespace, seccomp and Landlock suites required, and the
  documentation build covers private items.
- The advisory policy ignores no advisory. The tests sign with rPGP 0.23,
  whose `rsa` and `crypto-bigint` lines carry the fixes for the two it
  ignored, RUSTSEC-2023-0071 and RUSTSEC-2026-0387, which reached only the
  tests.
- `fcage` requires `serde_json` 1.0.157, the first release past
  RUSTSEC-2026-0649 and RUSTSEC-2026-0650: a crafted input could take the
  parser of a `Value` past its depth limit and overflow the stack.
- The child that lays a host tree into a root refuses a frame that states
  `u32::MAX` as an entry's owner, with `EINVAL`. That value is no id: `chown`
  reads it as leaving the owner as it is, and a debug build asserted against
  it after the fork. No identity map holds it, so no caller's tree states it.
- `tools/check-vocabulary.py` holds every name an answer of the contributing
  guide's shared vocabulary writes as code to the crates' source, and runs in
  CI. `tools/vocabulary.toml` records the names that are not the workspace's.
  Four rows named an item at a path it had moved from, and name it where it is.
  The seam check's reading of a crate's modules is `tools/rust_modules.py`,
  which both checks resolve paths through.
- The contributing guide's shared vocabulary is in sixteen sections by subject,
  `fcage`'s rows and the tests' in sections of their own. No row changed.
- The idiom census records two more shapes: a run of digits tested by hand,
  whose answer is `number`, and an identity map's extent written out, whose
  answer is `idmap`.
- The vendored Gentoo service keyring is refreshed to the bytes
  `qa-reports.gentoo.org` publishes. Gentoo extended two of its infrastructure
  keys, whose expiry had passed on 2026-11-26, to 2028-11-25; no key was added
  or removed, and neither is a release certificate the layer trusts, so nothing
  it vouches for changed.
- A release build from a checkout is made with one codegen unit, link-time
  optimization across crates, and no symbols, which takes a third off `fcage`. A
  panic's backtrace then names no function, unless the build sets
  `CARGO_PROFILE_RELEASE_STRIP=none`. A published crate is built with the profile
  of whoever builds it, as before.
- The repository gains `fuzz/`, 22 cargo-fuzz targets over the library's
  readers of untrusted input, reached through a `fuzzing` module that exists
  only under `--cfg fuzzing`. They read what the network stack takes from a
  guest, archives and their members, the Debian, Alpine and Gentoo layers'
  indexes and package metadata, an HTTP mirror's responses, and a restricted
  profile, each holding its reader to an invariant beyond not panicking. CI
  builds every target on a pinned nightly, and a `Fuzzing` workflow runs each
  for fifteen minutes, weekly and by hand, and prints a failing input in its
  log.
- `tools/check-seam.py` measures the userland side of `provision`: the three
  layers and the archive machinery only they use. `tools/seam.toml` records
  each item that side reaches in the rest of the crate that is not public API,
  the code elsewhere that names the userland side, and every `cfg` predicate
  elsewhere that names a userland feature. Paths are resolved through `use`
  bindings, re-exports, glob imports and test modules. It recorded crate-level
  names outside `provision` before, and read no test code.
  `tools/shared-api.py` renders the operations both sides share as one
  interface, whose committed result is `crates/ferroday-cage/shared-api.txt`,
  and holds its shape.
- The network stack's prefix arithmetic, a prefix length's mask and whether a
  network holds an address, is `netstack::prefix`'s, which the address plan,
  the tap's netmask and the destination rules share. Each computed its own mask
  before. `netstack::prefix::nat64_embedded` moved there from the pump.
  `tools/idioms.toml` records the shape.
- The testkit's `require::routable_v4` names the host's own IPv4 address on its
  route outward, which the destination rules' tests reach, since the stack
  refuses loopback whatever the rules say. `FERRODAY_CAGE_REQUIRE_TUN` governs
  its skip.
- Giving a copied entry its recorded owner holds the name to the recorded
  identity through an `O_PATH` descriptor before anything else, so a socket or
  a device at the name is owned, or left alone, rather than failing an open for
  reading. No current caller reaches such an entry.
- The launch resolves a mount target refusing a magic link by name, as every
  other scoped lookup in the crate does. `RESOLVE_IN_ROOT` refuses one too on
  every kernel so far.
- The merged-view lookup that layered builds and the launch's placeholder
  checks share walks the directories above a path spelled from the tree's top,
  such as `/etc/passwd`, as it walks them for `etc/passwd`. It asked the upper
  about `/` itself, and failed with `EINVAL`. No current caller spells a path
  that way.
- A launch's loopback and the network stack's tap are raised through one
  helper, `mechanism::netns::raise_interface`, over one flags view of
  `struct ifreq`, which the tap's `TUNSETIFF` request uses too. Each kept its
  own copy of the view and the two ioctls before. `tools/idioms.toml` records
  the shape.
- Access control lists are read, judged, restated across an identity map and
  written by the `file-acl` crate, which the library depends on in every
  build, and tar archives are read and written by the `ferrotape` crate: an
  extraction, an export, and the Alpine database's `scripts.tar`. The
  library's own header and pax parsing and encoding are gone, and
  `tools/idioms.toml` records a tar header's layout, so one read or written by
  hand outside the test fixtures' writer fails `tools/check-idioms.py`.
- `provision::Staged` refuses a destination that names no file, such as `/`,
  with `InvalidInput`. It staged one under a name holding the whole path. No
  caller passes such a destination.
- The guide states that the kernel refuses a Bluetooth and an NFC socket in any
  network namespace but the host's, which a test measures, and that no caller's
  profile raises a hard resource limit, the command's being set inside the
  sandbox's user namespace.
- A `binfmt_misc` registration's fields are read from its second line on, the
  first saying whether the handler is enabled.
- The reader of an apk container's segments asks its source for nothing where
  the decoder consumed nothing, where it could read on past the segment.
- `cache::acquire` reads a cached package in the directory its entry holds,
  where it holds one, as the download that fills it is staged and published
  there.
- A decompressor's stream ends at its first failure. A read after a refusal
  answered the end of the stream for a gzip member whose checksum did not match,
  and an xz stream's compressed bytes as though they had been decoded.
- The walk that creates a chain of directories answers with the descriptor of
  the last one it made, rather than resolving the chain again.
- One decoder of a `security.capability` value, `file_capability::FileCapability`,
  serves the host probe's privilege check and the provisioners' restating of a
  capability's root, each of which decoded the value itself.
- A Debian provisioner parses each repository's keyring once, when it is
  built, the archive keyring the library ships included, and verifies every
  release against what that parse made, where it parsed the keyring again for
  each release and the shipped one only at the first.
- A keyring reports each certificate's horizon as a `CertificateHorizon`,
  which now stands beside `Expiry` in the OpenPGP module, where a
  crate-private copy of its fields was translated into it.
- The build test of a range map no delegate can establish reports its skip
  through the testkit's `require` where the run holds `CAP_SETUID`, so the
  skip reaches the skip log, where it returned without a word.
- The test pinning the profile format's keys is held to a fixture that renders
  every key a profile table declares, read from each table's type, and every
  resource an `[rlimit]` table names. A field that serializes only when set
  rendered nothing where the fixture left it unset, so the pin passed over a
  new one.
- Two tests that drive the host's `unshare` to be refused, in the library's
  hardening suite and `fcage`'s launch suite, report its absence through the
  testkit's `require`, which `FERRODAY_CAGE_REQUIRE_SECCOMP` governs, where they
  printed a skip of their own.
- The published library crate leaves out the integration tests, which cannot
  build from it: they use the workspace's test fixtures crate, which is never
  published. Its examples stay, and build from it.
- The network stack retries a call a signal interrupted through
  `mechanism::frame::retry_on_intr!` in its UDP and TCP relays, its
  nameserver's upstream reads and writes, its reads of the tap and its accepts
  on a published port. The relays took an interrupted call for one that would
  block, and waited for the next poll to report the socket again.
- The network stack's two tests that run their probe under a `Restriction`
  pass it the fixture cache's location, which its environment, built from
  scratch, lacked. The probe provisioned a second root filesystem fixture
  under `target` and launched into that one, wherever
  `FERRODAY_CAGE_FIXTURE_DIR` had moved the cache. The testkit names the
  variable `scratch::FIXTURE_DIR`.
- `lzma-rust2` moves to 0.26, which refuses an LZMA2 chunk that may not follow
  the one before it as soon as its control byte arrives. A stream cut short
  inside such a chunk's header was reported truncated rather than corrupt.
- Dependencies refreshed within their ranges, in the workspace's lockfile and
  the fuzzing harness's alike.
- gzip is decoded and encoded through the library's own framing around
  `miniz_oxide`, which it depends on directly, in place of `flate2`. `flate2`
  takes its backend from the features every crate in a build asks of it, and
  the tests' rPGP asks for zlib-rs, so every test build decoded gzip with a
  decoder no build of the library ships. A build with `tarball` depends on
  three crates fewer: `flate2`, `crc32fast` and `simd-adler32`. A pool's
  `Packages.gz` is byte for byte what it was. The tests' gzip fixtures are
  written by `flate2` over zlib-rs, a deflate other than the one that reads
  them.

## [0.6.0] - 2026-11-13

`fcage` 0.7.0. Entries below marked **Breaking.** change the library's API and
behaviour and `fcage`'s flags, exit codes and output, so both take a new minor
version. `fcage` requires library 0.6.0. The library requires irongall 0.2.0,
and its `alpine` feature ferrata 0.1.0.

### Security

- **Breaking.** A sandbox with a network namespace of its own, under
  `Network::Isolated` (the default) or `Network::None`, installs a seccomp
  filter that refuses the routes out such a namespace does not cover. An
  `AF_VSOCK` socket is refused with `EAFNOSUPPORT`, `io_uring_setup` with
  `ENOSYS`, and on x86, socket creation through `socketcall` with
  `EAFNOSUPPORT`, whatever the family. A sandboxed command could previously
  open a vsock socket, which reaches a virtual machine guest's hypervisor host,
  and the host's own services where the host runs vsock loopback. A consumer
  must act on three consequences. io_uring is unavailable in such a sandbox. A
  32-bit x86 program built against glibc creates no socket there, and reads
  each address family as one the kernel does not offer. A host that cannot
  install a seccomp filter fails the launch at the new
  `SetupStep::InstallNetworkFilter`, and a Debian or Alpine bootstrap that runs
  its packages' scripts refuses such a host before it downloads anything.
  `Network::Host` is unchanged.
- A Debian release dated more than 10 seconds after the system clock is
  refused with `DebianError::Release`, from every mirror and whatever its
  freshness posture, as apt's `Check-Date` refuses it with its default
  `Acquire::Max-FutureTime`. Such a release was read as though current, where
  the root's own apt would refuse it. Installing a plan reads no release and is
  unchanged.
- A Debian release served by a mirror whose URL ends in the moment a snapshot
  was taken, `YYYYMMDDTHHMMSSZ` as `snapshot.debian.org` and
  `snapshot.ubuntu.com` spell it, must be dated no later than that moment and,
  where it states a `Valid-Until`, be valid at it, or is refused with
  `DebianError::Release`. Such a mirror, added with `snapshot_fallback` or
  read under `allow_stale_release`, has its release accepted past its expiry,
  so on the plain transport whatever answered for its URL could serve any
  older release the archive key signed. A release from it that states no
  `Date` is refused too. A mirror URL ending in anything else is unchanged.
- A sandbox with a PID namespace that inherits the caller's standard input runs
  in a process group of its own, in the caller's session, which its init
  creates before the command exists. A sandboxed command could previously
  signal the caller's whole process group with `kill(0, sig)`, whatever
  hardening applied: `kill -KILL 0` ended the caller and every process beside
  it, and any other signal ran the caller's handler for it. Where the command's
  standard input and output are both the caller's controlling terminal, and the
  caller's group holds its foreground at the launch, the sandbox's group takes
  the foreground for the launch, so a typed `^C` still reaches the command; the
  wait that collects the outcome, or dropping the handle, gives it back. A
  launch that cannot move into its group, take the foreground, or wait for its
  launch stage fails at the new `SetupStep::NewProcessGroup`,
  `SetupStep::TakeForeground`, or `SetupStep::AwaitLaunchStage`. Without a PID
  namespace the command still shares the caller's process group and PID space,
  and `LandlockScope::Signal` is the bound there.
- **Breaking.** A `RestrictedProfile` refuses the `[hardening]` keys
  `landlock-fs`, `landlock-net`, and `keep-caps` with
  `ConfigError::ProfileOperationForbidden`, naming the key, and so does `fcage
  --restricted-profile`. A restricted profile's Landlock grants were added to
  the grants the consumer configured after loading, and its kept capability set
  survived the consumer's switch to a non-root `run_as` identity, so an
  untrusted profile could widen the consumer's own confinement. A seccomp
  policy, `drop-caps`, and the Landlock scopes are still accepted. A consumer
  that loads such a profile restricted moves those keys into its own calls.
- `NetStack::attach`, and `fcage --netstack` with it, refuses a sandbox
  carrying a Landlock network grant the kernel cannot enforce, below Landlock
  ABI 4 or without the LSM, with the new
  `NetStackError::LandlockNetUnenforceable`. The build accepts such a grant in
  an isolated sandbox, whose network namespace bounds the command, and an
  attached stack then gave the namespace outbound TCP with the grant silently
  narrowed away.
- An Alpine index that a key of Alpine's verifies must describe, in its signed
  `DESCRIPTION`, the release it was fetched as: a release of `X.Y` for `vX.Y`,
  a snapshot, pre-release, or `.0` release for `edge`, and some release for
  `latest-stable`. Alpine signs every release of an architecture with one key,
  so a mirror could previously answer a request for one release with a genuine
  index of an older one, or of `edge`. Such an index now fails with
  `AlpineError::Index`, as does an Alpine-signed index fetched under a release
  name Alpine does not publish. The description names no component, and
  postmarketOS writes a timestamp there, so neither is bound; the guide
  recommends an `https://` transport for postmarketOS.
- The Gentoo layer holds each field of a binary-package index record to a
  length (512 bytes for a CPV, 256 for a slot, 16 KiB for each of USE and
  IUSE, 1 KiB for a path) and leaves a record past one out, as it does a
  dependency class past 64 KiB, and holds a plan to the same. A resolution
  records at most 16,384 refusals, charges each comparison of an atom with a
  candidate build what it reads before making it, and stops before reading past
  128 MiB, as it stops past 4,194,304 comparisons. An atom names a package and
  version no longer than a CPV and states at most 64 USE dependencies. Nothing
  signs the index, and a mirror could previously exhaust memory before any
  signature was consulted, or make a resolution take hours.
- The Gentoo layer refuses a binary package whose paths or link targets hold a
  newline or a carriage return, as portage does. Each became a line of the
  database entry's `CONTENTS`, so such a package could register itself as the
  owner of a file it never shipped, which an unmerge inside the root then
  removed.
- The Gentoo layer accepts a signature on a stage3 pointer, a digest document,
  or a binary package's Manifest only from Gentoo's release certificates, the
  four `sec-keys/openpgp-keys-gentoo-release` installs and Gentoo's own tooling
  verifies these documents against. It accepted one from any signing
  certificate in the vendored service-key bundle, which also holds keys Gentoo
  uses for security advisories and infrastructure. `Gentoo::keyring_horizon`
  and `fcage --gentoo-keyring-horizon` report the four.
- A redirect `HttpFetch` refuses is reported against the URL that was fetched,
  with the target's control characters escaped. A mirror, or anyone on a
  plain-HTTP path, could otherwise write terminal escape sequences into an
  operator's error output through a `Location` header.
- The provisioners' errors quote the text an index, a package, or a sandbox
  supplied with its control characters escaped: the member names of a Gentoo
  binary package and of an Alpine signature segment, a Gentoo index's slot, the
  dependencies and provided names Alpine and Debian refusals name, the versions
  a Debian refusal offers as evidence, a `.deb`'s architecture, and the package
  names dpkg's failure list holds. Each reached an error message as written, so
  a mirror, a package's metadata, or a maintainer script writing its own failure
  list could put terminal escape sequences on an operator's terminal. A refusal
  now quotes such text, as `"lib>=2.0"` rather than `lib>=2.0`, and a Debian
  refusal quotes its requirement in double quotes rather than backticks.
- The Debian layer holds the name of a package an index or a plan states to the
  alphabet Debian policy gives a package name: lowercase letters, digits, `+`,
  `-`, and `.`, at least two characters, starting with a letter or a digit. An
  index stanza naming a package any other way is left out and counted in
  `DebianEvent::Index`, as a stanza whose pool path leaves the mirror is. A plan
  naming one is refused with `DebianError::PlanDocument`, or with
  `DebianError::Config` where `DebianBuilder::plan` or `DebianBuilder::pin` is
  handed one. The name reached `fcage`'s progress lines and the layer's errors
  as written, so a mirror could put terminal escape sequences on an operator's
  terminal through it. dpkg also installs a name in upper case, one holding
  `_`, and one of a single character, none of which a Debian or Ubuntu archive
  publishes; a resolution no longer selects such a package.
- A Debian release's refusals quote the architectures and the components it
  lists, and its `Valid-Until`, with their control characters escaped, as they
  already quoted its suite and codename. A trusted-unsigned release is a
  mirror's text, and a deadline the release parser accepts may carry any text
  before its weekday's comma and after its zone.
- A Debian plan or pin stating a suite or an architecture other than the
  bootstrap's is refused quoting what it states, with its control characters
  escaped. A plan document is a file the caller may have taken from elsewhere,
  and nothing holds its header to an alphabet.
- The Alpine layer's plan and pin refusals quote what the plan states, with its
  control characters escaped, as the Debian layer's do: the architecture of a
  plan or a pin the bootstrap is not configured for, the release and component
  of a plan's index, and a plan document's architecture where a package's
  differs. The document reader quotes a package's name until it has held the
  name to apk's alphabet, and `build` holds a plan's package names to that
  alphabet before any refusal names one.
- The Debian layer holds the version of a package an index, a plan, or a base
  layer's status database states to the alphabet Debian policy gives a version:
  alphanumerics and `.`, `+`, `-`, `:`, `~`, which dpkg also holds a package to.
  An index stanza stating one any other way is left out and counted in
  `DebianEvent::Index`, a plan stating one is refused as one naming a package
  outside policy's alphabet is, and a base's status entry stating one is read as
  stating no version. A version reached a pin's refusals, and `fcage`'s report
  of them, as written.
- **Breaking.** A launch whose session keyring join is refused with `EPERM`
  or `ENOSYS`, as a seccomp policy the launch runs under can refuse it,
  installs a seccomp filter of its own before it forks anything, which answers
  `add_key`, `request_key`, and `keyctl` with `ENOSYS` for every process of the
  sandbox or restriction. The launch previously proceeded wherever
  `KEYCTL_GET_KEYRING_ID` was refused the same way, so a policy that refused
  those two operations and allowed `KEYCTL_READ` left the command possessing
  the caller's session keyring and able to read its keys. A policy that refuses
  the join alone no longer fails the launch. A consumer must act on two
  consequences. Under a policy that refuses the join, a command reaches no
  kernel keyring at all, its own included. A launch that cannot install the
  filter fails at `SetupStep::ReplaceSessionKeyring`, where it proceeded.
- A launch with a cgroup writes its limits to `fcage-<unique>` beneath the
  parent and runs the sandbox in a leaf beneath that, `fcage-<unique>/sandbox`,
  which enables no controller of its own. The sandbox's cgroup namespace is
  rooted at the leaf, so a command that mounts the cgroup filesystem in a
  namespace of its own finds neither the limits nor the parent's
  `cgroup.procs` there, whatever the host's mount options. The usage the handle
  reports, its kill, and its wait for a killed tree to empty read and write
  `fcage-<unique>`, and its removal takes the leaf and then the cgroup.
- A restriction with a cgroup parent or a cgroup limit builds only where its
  command can neither write the cgroup's files nor start a process in another
  cgroup. Its Landlock domain must govern file writes and grant none at, above,
  or beneath a mount of the cgroup v2 hierarchy, and its seccomp policy must
  let no call of `clone3` run, answering it with an errno, as the curated
  policy does with `ENOSYS`, or killing the thread or the process that makes
  it. Otherwise the build fails with the new
  `ConfigError::RestrictionCgroupReachable`, and the new `CgroupReach` names
  the reach left open. `cgroup_required(false)` does not waive the rule, and
  `fcage --restrict` with the cgroup flags is refused the same way.
- The library requires irongall 0.2.0, with which the Debian and Gentoo layers
  verify an archive's signed documents. A signature that names intended
  recipients in its hashed area is refused over a document, as RFC 9580 makes
  such a signature valid only within an encrypted message sent to one of them.
  irongall 0.1 verified it, so a signature lifted from a signed and encrypted
  message verified as a detached signature over its content. Judging a
  certificate hashes its primary key with each user ID or subkey once for each
  hash algorithm, rather than once for each statement, which let a certificate
  built to be costly hash several hundred octets for each octet of its
  signatures. The library reads certificates only from the
  keyrings it embeds and the files its caller names.
- **Breaking.** An overlay-rooted launch opens each of the overlay's layers
  without following a link, as it opens the base, and hands the kernel the
  descriptor rather than the path: through `fsconfig` from Linux 6.13, and as
  the descriptor's `/proc/self/fd` path in the mount options before it. The
  kernel previously resolved the stacked lowers, the upper and the work
  directory again at mount, following any link. Whatever could write a
  directory one of them ran through, such as a sandbox an earlier launch of the
  same plan bound that directory into writable, could point a lower at any host
  directory the caller can read, or the sandbox's writes at any the caller can
  write. A link there now fails the launch at `SetupStep::MountOverlayRoot`
  with `ELOOP`. A layer path may hold a `,`, and
  `ConfigError::OverlayPathInvalid` is removed.
  `ConfigError::OverlayOptionsTooLong` is replaced by
  `ConfigError::OverlayTooManyLowers`, which refuses a stack of more than 160
  lowers, the base included, whatever their paths.

### Added

- `GentooEvent::Database` reports, before a Gentoo resolution or a replayed
  plan is held to a root, how many packages the root's package database
  describes and how many of its entries it left out as naming none. `fcage`
  prints both, and `fcage --gentoo-installed` prints the second on stderr
  where it is not zero (`ferroday-cage-cli`).
- The Debian layer reads a `.deb` whose `data.tar` member is compressed with
  LZMA, `data.tar.lzma`, as dpkg-deb does, with the dictionary its header
  declares held to the 128 MiB an xz block's is. A `control.tar.lzma`, which
  dpkg-deb refuses, and a `data.tar.bz2` are refused as before.
- `Pending::listen` makes a TCP listener on the sandbox's loopback and hands it
  to the caller, which accepts the connections the command makes there. A
  helper process makes it inside the sandbox's user and network namespaces, so
  a privileged port is available, and nothing of the caller's runs inside the
  sandbox. The address is in `127.0.0.0/8` or `::1`, under `Network::Isolated`;
  anything else is refused with the new `Error::ListenRefused`, whose
  `ListenRefusal` says why, and a failure to make the listener is the new
  `Error::Listen`.
- `fcage --forward-loopback PORT TARGET` listens on the sandbox's loopback at
  `PORT` and carries each connection the command makes there to `TARGET` on the
  host, a unix socket's absolute path or an `ADDRESS:PORT`. A forward is one
  thread however many connections the command makes, and holds at most 128 at
  once; a connection past that is reset at once, and the first such is
  reported. A connection the target refuses, or does not take within 30
  seconds, is reset, and the first of a run of such failures is reported, until
  a connection to the target is made again. A connection that ends any other
  way than with both directions ended in order, a failure of either side or the
  run's end among them, is reset on each side the forward holds, so neither
  peer takes a cut-off stream for a complete one. A forward's reports never
  wait on standard error: a reader that stops reading stalls no connection,
  and a report past the 64 still waiting is dropped and counted in a line of
  its own (`ferroday-cage-cli`).
- `CageBuilder::host_rootfs` roots a sandbox on the host's own filesystem,
  read-only: the launch clones the host's mount tree inside the sandbox's mount
  namespace and makes every mount of it read-only and `nosuid`. It hides
  `/home`, `/root`, `/run`, `/var/run`, and `/var/tmp` by default, listed in
  `resolved_inputs`; `CageBuilder::reveal` takes one back. Nothing is created on
  the host: a mount target outside a filesystem the sandbox mounts must exist,
  and the new `ConfigError::MountTargetMissing` refuses one that does not. The
  new `ResolvedRoot::HostReadOnly` reports the root, and a launch whose clone
  fails reports the new `SetupStep::MountHostRoot`. `fcage --host-rootfs` and
  `--reveal`, and the profile keys `host-rootfs` and `reveal`, reach them; a
  `RestrictedProfile` refuses both.
- `CageBuilder::hide` leaves a path inside the sandbox empty, on any root: an
  empty tmpfs over a directory, made read-only once the mount profile is in
  place, or an empty read-only regular file over anything else. A path with
  nothing at it hides nothing. `CageBuilder::read_only` makes a path read-only
  where it stands, mounts beneath it included, such as `.git/hooks` inside a
  writable working tree. They arrive as `Mount::Hide` and `Mount::ReadOnly`,
  the profile kinds `hide` and `read-only`, `ResolvedMount::Hide` and
  `ResolvedMount::ReadOnly`, and `fcage --hide` and `--read-only`, and fail a
  launch at the new `SetupStep::HidePath` or `SetupStep::ReadOnlyPath`.
- `CageBuilder::landlock_resolve_unix` and `RestrictionBuilder::landlock_resolve_unix`
  refuse the command a connection to a pathname unix socket created outside its
  Landlock domain, except beneath a path granted the new `FsAccess::RESOLVE_UNIX`
  (access letter `u`). It is Landlock ABI 9's `RESOLVE_UNIX` right. Off by
  default, and on by default under the host's own root; asked for on a kernel
  below ABI 9 it is refused with the new
  `ConfigError::LandlockResolveUnixUnenforceable`, while the host root's default
  is dropped there. A grant of `RESOLVE_UNIX` alone where the restriction is off
  is refused with the new `ConfigError::ResolveUnixUnhandled`.
  `ResolvedHardening::Applied` reports it as `landlock_resolve_unix`, the
  profile key is `resolve-unix` in `[hardening]`, a `RestrictedProfile` refuses
  `resolve-unix = false`, and `fcage` gains `--landlock-resolve-unix`,
  `--no-landlock-resolve-unix`, and `--landlock-unix`. `FsAccess::all()` now
  includes the new right.
- `host::landlock_enforces_fs`, `host::landlock_enforces_net` and
  `host::landlock_enforces_scope` answer whether the running kernel's Landlock
  enforces a right or a scope, from the same table of which Landlock ABI brought
  each one that a build refuses an unenforceable request by.
- `CageBuilder::present_as` presents the caller to the command as another
  identity under the single-identity map. The command sees the caller as the
  given uid and gid rather than as root, or, with `PresentedIdentity::Own`, as
  the ids the host knows the caller by. Only the nested user namespace's map
  changes, so the command runs as that identity without a switch, holds no
  capability across its `execve` beyond a kept set, and has no-new-privileges
  set. It is a presentation, not a boundary: on the host the command is still
  the caller. `fcage --present-as UID:GID|own` and the profile key `present-as`
  reach it, and `ResolvedInputs::present_as` reports it. A range map refuses
  it, and so does a presented uid of 0, with `ConfigError::PresentAsRoot`,
  including `own` for a caller that is the host's root.
- `Running::usage` reports what the command and its descendants used once a
  wait has returned the outcome, as a `ResourceUsage`: user and system processor
  time, and the largest peak resident set size one process reached. `Output`
  carries it as `usage`. A kill under a PID namespace leaves these three fields
  `None`, and the peak is never below the resident set the calling process had
  at the launch.
- `CageBuilder::empty_rootfs` roots a sandbox on an empty tmpfs of its own, for
  a sandbox composed from binds that needs no root directory on the host. The
  launch writes nothing on the host, and the root itself becomes read-only once
  the mount profile is in place, while each mount in it keeps its own flags.
  `fcage --empty-rootfs` and the profile key `empty-rootfs` reach it,
  `ResolvedRoot::Empty` reports it, and a launch that fails to mount or seal it
  reports `SetupStep::MountEmptyRoot` or `SetupStep::ReadOnlyEmptyRoot`. A
  profile naming it beside another root is refused with
  `ConfigError::RootContradiction`.
- `CageBuilder::symlink` and `Mount::Symlink` make a symbolic link in its place
  in the mount sequence, such as `/bin` pointing at `usr/bin` beside a bind of
  the host's `/usr`. A link already standing with the same target is kept, so a
  launch over a plain rootfs repeats. `fcage --symlink TARGET PATH` and a
  `[[mount]]` entry with `kind = "symlink"` reach it, and a target that is empty
  or too long for a path is refused with `ConfigError::SymlinkTargetInvalid`. A
  `RestrictedProfile` refuses a link, as it refuses a bind.
- `ResolvedInputs::network_filter` reports what the network filter refuses, as
  a `ResolvedNetworkFilter` holding one `ResolvedSyscallRefusal` per refused
  call: the syscall's name, the value of its first argument where that decides
  the refusal, and the errno it answers. It is `None` under `Network::Host` and
  for a restriction, which install no filter, so their records render as
  before; a record of an isolated or a denied network carries a
  `network-filter` table.
- `CopyReport::attributes` names every extended attribute a `CopyIn` run did not
  give an entry it copied, as a `SkippedAttribute` with an `AttributeSkip`
  reason: one the sandbox's root cannot set (a `trusted.` attribute, a
  `security.` one other than a capability, a `system.` one other than an access
  control list, anything a symbolic link holds), or one naming an id the
  identity map has no id for.
- `UnheldReason::Release`, for a pinned Debian package an `include` entry asks
  of a release that offers it only at another version, and
  `UnheldReason::Requirement`, in the Debian and the Alpine layers alike, for a
  pinned package at a version a selected package's dependency rules out.
- `Error::ProcfsRefused`, reported in place of `Error::Setup` when the kernel
  refuses the fresh procfs a sandbox with a PID namespace of its own mounts, as
  it does inside a container started with its runtime's defaults. Its
  `host::ProcfsBlocker` names the mounts lying on the procfs and the remedies:
  unmasking the runtime's procfs, or `pid_namespace(false)`.
  `host::procfs_blocker` answers the same question before a launch, by mounting
  a procfs in a short-lived child's namespaces.
- `ConfigError::NestedUsernsProcfsReadOnly`, reported in place of
  `ConfigError::NestedUsernsNeedsProcfs` where the only procfs that could serve
  the nested user namespace's identity map is read-only, naming where it is
  mounted.
- The guide's "Running inside a container" chapter: what a container runtime's
  default seccomp profile, AppArmor profile, masked procfs and host sysctls
  each refuse a sandbox, and the remedies for Docker and for Kubernetes.
  `tools/seccomp-additions.toml` lists the syscalls a launch makes that a
  runtime's default seccomp profile refuses, and `tools/seccomp-profile.py`
  adds them to the runtime's own default profile.
- `ExitStatus::core_dumped`, whether the kernel dumped the command's core when a
  signal terminated it, as the supervisor read it from the wait status, and
  `ExitStatus::signaled_with_core_dump` for a caller reporting an outcome of
  its own. A status that dumped core displays as `terminated by signal 11 (core
  dumped)`. `shell_code` is unchanged.
- `Running` implements `AsFd`: a readiness descriptor, readable whenever the
  handle has output to deliver, an outcome to read, or a teardown to observe.
  `Running::try_wait` does that work without blocking and returns the outcome
  once it is known, so an event loop drives a sandbox's wait without parking a
  thread on it. The embedding chapter gives the recipe for tokio.
- Cgroup limits and whole-tree accounting. `CageBuilder::cgroup_parent` and
  `RestrictionBuilder::cgroup_parent` place each launch in a cgroup of its own
  beneath a delegated cgroup v2 directory, and `cgroup_limit` holds the whole
  tree to a `CgroupLimit`: `memory.max`, `memory.swap.max`, `pids.max`,
  `cpu.max`, or `cpu.weight`. `ResourceUsage` gains the tree's processor time,
  peak memory, peak process count and OOM kills. `Running::kill` and
  `KillHandle::kill` also write `cgroup.kill`, and the cgroup is removed once its
  tree has emptied. A launch the parent cannot serve fails with
  `Error::CgroupRefused` and a `CgroupRefusal`, a host failure preparing the
  cgroup with `Error::Cgroup`, and a value the kernel would refuse with
  `ConfigError::CgroupLimitInvalid`; `SetupStep::JoinCgroup` is the step that
  joins it. A limit with no parent is refused at build unless
  `cgroup_required(false)` says the limits are not required.
  `ResolvedInputs::cgroup` reports the cgroup as `ResolvedCgroup::Applied` or
  `ResolvedCgroup::NotApplied`, `host::cgroup_blocker` answers whether a launch
  beneath a parent would be refused, and `host::own_cgroup` names the caller's
  own. Profiles take a `[cgroup]` table, which `RestrictedProfile` refuses where
  it names a parent, and `fcage` takes `--cgroup-parent DIR`,
  `--cgroup LIMIT=VALUE`, `--cgroup-required` and `--no-cgroup-required`.
- An `agent-tools` example and a guide chapter for it: a sandbox for a coding
  agent's tool commands, over the host's own root or an empty one, with the
  working tree writable and its hooks read-only, the caller's own identity, one
  loopback port the example serves, the curated seccomp roster and the
  unix-socket restriction, and cgroup or per-process limits.
  `examples/agent-tools.toml` gives `fcage` the same sandbox.
- `DebianEvent::Index` reports, once a resolution has read every configured
  repository's index, how many packages the merged index offers and how many
  stanzas it left out as ones the layer cannot act on, which it left out
  without a word before. `fcage` prints both, as it prints a Gentoo binhost
  index's (`ferroday-cage-cli`).
- `provision::Interrupt` holds `SIGINT` back from ending the process while a
  provisioning run works, and reads it as a request to stop the run, which an
  observer answers `ProvisionObserver::cancelled` from. The first `SIGINT` is
  all it takes, and the next acts as `SIGINT` does. Nothing is held where the
  process ignores `SIGINT`.
- `CgroupLimit` implements `FromStr`, reading `NAME=VALUE` with a limit named
  as a profile's `[cgroup]` table names it, and refusing other text with
  `ParseCgroupLimitError`. `fcage --cgroup` reads its value through it.
- `DebianBuilder::snapshot_fallback` and `RepositoryBuilder::snapshot_fallback`
  add a backstop mirror that serves a past state of the archive, such as a
  `snapshot.debian.org` timestamp, and accept the release it serves past its
  `Valid-Until`, the signature still verified. Freshness is per mirror: the
  live mirror's release is still held to it, where `allow_stale_release`, which
  a live-plus-snapshot repository had to set, waives it for every mirror, so
  that on the plain transport anything answering for the live mirror could
  replay an expired release. `fcage` gains `--debian-snapshot-fallback` and a
  `snapshot-fallback=` field of `--debian-repository`, each tried after every
  plain backstop (`ferroday-cage-cli`).
- `ProvisionError` converts from `DebianError` and `AlpineError`, as it does
  from `GentooError`: a cancellation becomes `ProvisionError::Cancelled`, and
  any other failure the layer's own error boxed as `ProvisionError::Other`.
- `AlpineEvent::Rules`, reported once per resolution: the version of the
  `apk-tools` the configured repositories offer, the `apk-tools` release whose
  rules the resolution follows as they were measured (3.0.9), and whether the
  two are one release. A release before v3.23 offers apk-tools 2.14, and is
  resolved by 3.0's rules all the same. `fcage` prints a line where they differ
  (`ferroday-cage-cli`).

### Changed

- **Breaking.** The Debian resolver reads `Conflicts` and `Breaks`, and holds
  a resolution to them as apt 2.8 does. A dependency's alternative, or a
  provider of a virtual name, that clashes with a package the resolution
  already holds, whichever of the two states it, is passed over for the next
  one. What the resolution holds when it meets a group is what apt holds
  there: it walks the install list in order, each entry's dependencies depth
  first, `Pre-Depends` before `Depends`, where it took them level by level. A
  root holding two packages that clash is refused, each pair reported as the
  new `DebianEvent::Conflict` and named in `DebianError::Resolve`. A package a
  dependency selected that a package selected later clashes with is
  unselected, with what only it needed, and the groups it answered are
  answered again, as apt unmarks it. A layered build passes over an
  alternative that clashes with a package its base keeps, upgrades the base
  package where an upgrade apt would take ends the clash, and otherwise
  refuses, as it refuses a base whose own packages clash. A resolution that
  succeeded can therefore choose another alternative, or be refused. `fcage`
  prints each conflict (`ferroday-cage-cli`).
- The network stack resets a connection past a published port's budget of 128
  on the host side, as it resets one the guest refuses. It closed the
  connection, so the peer read an empty reply where it had been refused.
- **Breaking.** A Debian dependency's architecture qualifier is read as apt 2.8
  reads it, as a `Conflicts` or `Breaks` entry's already was: `:any` is
  answered only by a package `Multi-Arch: allowed`, by its own name or a name it
  provides, and an architecture other than the bootstrap's by nothing. The
  qualifier was dropped, so `perl:any` was answered by any `perl`, and
  `libc6:i386` by an amd64 `libc6`. A refusal names the qualifier the
  dependency states.
- **Breaking.** A Debian dependency on a virtual name several packages provide,
  where none is selected yet, takes the provider apt 2.8 takes: an essential
  one, then one `Important` or `Protected`, then the more essential `Priority`,
  then the one the indexes first mention last. It took the first in name
  order, so a resolution can now draw in another provider: trixie's
  `devscripts` takes `sopv-gpgv` and `gpgv` where it took `gosop`.
- Verifying a signed document holds less memory, with irongall 0.2.0: a
  document at most 9 times its size and a keyring at most 44 times, where
  irongall 0.1.2 held them in up to 16 and 56 times.
- `NetStackHandle::stop` reports a pump that panicked as the new
  `NetStackError::PumpPanicked`, which says the pump panicked and the stack
  caught the panic. It reported `NetStackError::Pump`, rendered as a failure
  "while recovering from a panic", though the recovery had worked.
- **Breaking.** The Debian layer reads a package's or an index's SHA-512 beside
  its SHA-256, in a release and in an index stanza, and holds an index and a
  download to every one the archive records, refusing the bytes where any
  differs, as apt does. Either alone suffices, and a stanza stating neither is
  left out and counted in `DebianEvent::Index`. Ubuntu's development series
  records SHA-512 alone, and its release was refused as listing no index.
  `PlannedPackage::sha256` is replaced by `PlannedPackage::digest`, a `Digest`:
  the SHA-256 where the index records one, and otherwise the SHA-512, which is
  what installing the plan checks the package against and names its cache entry
  by. A plan document states one of `SHA256` and `SHA512`, refusing a package
  stating both or neither; Debian's and Ubuntu's archives record a SHA-256, so
  their plans are written as before. The format stays `ferroday-cage-plan 2`,
  and 0.5 refuses a package stating `SHA512` as missing its `SHA256`. A pin is
  compared with the archive's digest under the pinned one's algorithm, and is
  refused with the new `UnheldReason::DigestNotOffered` where the archive no
  longer records one. `Pool::publish` refuses a control file naming `SHA512`, as
  it refuses one naming `SHA256`.
- **Breaking.** `provision::digest` is public, with `Algorithm`, `Sha256` or
  `Sha512` and `#[non_exhaustive]`, and `Digest`, an algorithm and a value that
  `Digest::new` holds to the algorithm's lowercase hex, so a digest a plan
  records can never be malformed. Every such digest is one:
  `debian::PlannedPackage::digest`, `debian::ResolvedArchive::release_sha256`,
  and `alpine::ResolvedIndex::sha256`, the last two a `String` before. A plan
  document stating a release's or an index's SHA-256 in another shape is now
  refused rather than carried. Neither layer's plan document changes.
- **Breaking.** The digests the Debian and Gentoo layers' refusals name are a
  `provision::digest::Digest`, each a `String` of lowercase hex before, and the
  messages name the algorithm: `debian::UnheldReason::Digest`'s `pin` and
  `archive`, and the `expected` and `actual` of `debian::DebianError::Digest`
  and `gentoo::GentooError::Digest`. `gentoo::Stage3::sha512` returns a
  `&Digest` rather than a `&str`. The Alpine layer's refusals are unchanged.
- **Breaking.** The base environment carries `HOME=/root` only for a command
  that runs as uid 0 of its namespace. A command under `CageBuilder::present_as`,
  or a `run_as` identity naming another uid, gets `PATH` alone, and a program
  that needs a home falls back to its passwd entry. A `run_as` caller that
  relied on `/root` sets `HOME` with `CageBuilder::env`; `base_env(false)` is
  unchanged.
- **Breaking.** `SeccompPolicy::Curated` is removed. The curated roster is
  `SeccompRules::curated()`, a deny-list a caller extends with `rule` and
  `errno_for`, so `SeccompPolicy::Rules(SeccompRules::curated())` replaces it.
  An errno given for a syscall the roster lists answers that syscall in place
  of the roster's entry. A profile writes the plain roster as `seccomp =
  "curated"`, as before, and an extended one as a `[hardening.seccomp]` table
  with `curated = true`, which names the roster rather than listing it. `fcage
  --seccomp curated` now combines with `--seccomp-deny`, `--seccomp-deny-rule`,
  and `--seccomp-errno`, which extend it, and is still refused beside an allow
  side. `--seccomp-errno` beside a profile's curated policy joins it rather than
  being refused.
- **Breaking.** A sandbox with a PID namespace that inherits the caller's
  standard input is no longer one of the caller's shell's jobs. A `^Z` typed at
  the caller's terminal no longer suspends it. In an interactive run, where the
  sandbox holds the terminal, the kernel discards the stop, or, where the
  caller's reaper is a subreaper in the caller's session, the init continues the
  command. A run whose standard output is piped, redirected, or captured leaves
  the terminal with the caller's job, so the far end of a pipeline reads it as
  before. The sandbox then runs as a background group: its reads of the terminal
  fail, and a typed `^C` or `^Z` reaches the caller's job rather than the
  command. `fcage` ends such a sandbox with itself, and a library caller decides
  for itself. An interactive command whose output goes elsewhere runs as a
  terminal launch instead. Without a PID namespace the sandbox is the shell's
  job as before.
- `host::seccomp_available` is available without the `hardening` feature, and
  answers whether this process can install a seccomp filter, by installing one
  in a short-lived child. It answered `true` on a kernel built without
  `CONFIG_SECCOMP_FILTER` and under a seccomp policy refusing the `seccomp`
  syscall, where a launch with a network namespace of its own fails.
- A run-as identity naming another id than the single-identity map's one is
  refused with the new `ConfigError::RunAsOutsideSingleMap`, which names
  presenting the caller as that id as the remedy, rather than with
  `ConfigError::RunAsUnmapped`. A run-as identity naming a presented identity
  is accepted, and switches nothing.
- The init collects an orphaned process as soon as it exits, rather than on a
  once-a-second tick. `SetupStep::WatchCommand` names the descriptors the
  supervisor watches the command through, a pidfd and the descriptor its
  children's `SIGCHLD` arrives on.
- `HttpFetch` asks for a resource's own bytes with `Accept-Encoding: identity`,
  and refuses a response that applies a content coding regardless as a
  transport failure, so a mirror walk asks the next mirror. A server compressing
  on the fly previously produced a digest failure, which no other mirror is
  asked about.
- **Breaking.** An Alpine resolution is the one `apk add` makes, by apk-tools
  3.0's rules as the `ferrata` crate measures them, which the `alpine` feature
  now depends on. Every version a repository offers is a candidate, not only
  the latest; a provider, an `install_if` package and a conflict are settled as
  apk settles them; and the packages are laid down and their scripts run in the
  order apk installs them. Of the 28,661 packages of Alpine v3.24's `main` and
  `community`, each resolved alone, 28,660 resolve to apk.static 3.0.9's
  packages in apk's order and one to them in another order; of v3.23's 27,577,
  27,574 do, one in another order and two to other packages. The 22 and 17 the
  previous resolver answered with other packages are among the exact ones. A
  tie between two repositories, such as two builds of one version, goes to the
  repository configured first, as apk gives it: a repository whose packages
  are meant to win one, as postmarketOS's are, is configured as the primary,
  with Alpine's added after it. A later repository won the tie before.
- **Breaking.** A layered Alpine build resolves its increment over the base as
  `apk add` would over that root, its world included, and refuses with
  `AlpineError::Resolve` an increment that would upgrade, replace or remove a
  package the base holds, naming the package, the change and why. A base whose
  world does not reach every package it holds is refused for the removal.
- **Breaking.** An Alpine pin offers each name it holds at its pinned version
  and with its pinned bytes alone, and installs nothing the resolution does not
  select. A dependency the pinned version does not meet, where a version the
  pin withholds would, fails the resolution with `AlpineError::Pin` and
  `UnheldReason::Requirement`, naming the requirement, as the Debian layer
  reports it. It failed with `AlpineError::Resolve`. `UnheldReason::Version`
  names the latest version the repositories offer.
- An Alpine index, a base layer's installed database and its world are read as
  apk reads them, as bytes: a repeated field, a field letter apk does not know,
  a dependency entry apk cannot read, and bytes that are not UTF-8 no longer
  refuse them, and a record apk cannot install is never selected. The
  increment's world carries each of the base's entries as apk writes it. Text apk
  cannot read on from, and a record whose name, version or identity this layer
  cannot fetch by, still refuse them, as does an index record whose origin is
  not text a plan can record. A plan's control identity is held to the
  spelling apk writes.
- A bootstrap from an Alpine plan installs its packages in the order `apk add`
  installs them for the plan's names.
- `AlpineBuilder::include` and `exclude` refuse a name that is not a package
  name as apk reads one, such as `!busybox`, at `build`.
- **Breaking.** A failure to read an archive's source, a file's read error or a
  streamed body's reset connection, is `ProvisionError::Io` naming the archive,
  wherever in the stream it comes. Past the stream's first bytes it was
  `ProvisionError::Archive`, the OS error flattened into its reason. A
  compressed stream its decoder refuses is still `ProvisionError::Archive`, and
  carries the decoder's own failure as its `source`, in the variant's new
  `source` field.
- A Gentoo binary-package index the decoder refuses is reported as
  `GentooError::Index` with the decoder's own failure as its `source`, in the
  variant's new `source` field, as the Debian layer reports an index. The
  failure was flattened into the reason, and an index that decompresses past
  the bound read the same way as one that does not decompress.
- **Breaking.** A `.deb` whose `ar` container the Debian layer refuses is
  reported as `ProvisionError::Archive`, at the offset in the `.deb` of what it
  refuses, and a read of a `.deb` that fails as `ProvisionError::Io` naming the
  file. Both were `ProvisionError::Other` around a message, and a failed read
  named a member or a package as though it were the path. `Pool::publish`
  reports a `.deb` it cannot read as `DebianError::Io`, the OS error its cause,
  where it was `DebianError::Deb` with the error flattened into the reason.
- `ProvisionError::Archive` names the archive it refuses, in the variant's new
  `path` field: a tarball's file or the stand-in a stream is given, a `.deb`, a
  gpkg container. Its message names it quoted, and leaves it out for an
  archive held in memory. A `.deb` the Debian bootstrap refused was named by
  nothing but an offset.
- **Breaking.** A Gentoo binary package whose container cannot be read is
  reported as `GentooError::Io`, the OS error its cause, as the layer documents.
  It was `GentooError::Container` with the error flattened into the reason.
- An `APK-TOOLS.checksum.SHA1` record in an archive is read as apk writes it,
  forty lowercase hex digits. One with an uppercase digit or a leading `+` was
  read as the digest it resembled. A build without the `alpine` feature, which
  is the record's one reader, passes it over as it does any vendor keyword.
- A Debian or Alpine bootstrap for a foreign architecture whose binfmt handler
  is registered and cannot be read, under a restrictive mount or a security
  module, fails with the layer's `Io` error naming the registration file, the
  read's own failure its cause. It failed with the layer's `Config` error,
  saying only that the registration could not be read.
- An Alpine base layer whose `etc/apk/arch` or `repositories` file is not UTF-8
  is refused with `AlpineError::Io` naming the file, an `InvalidData` failure
  beneath it, as a file the layer cannot read is. It was refused with
  `AlpineError::Config`.
- `alpine::Observed` renders its sink in its `Debug` output as
  `<dyn AlpineObserver>`, as the Debian and Gentoo layers' `Observed` render
  theirs.
- A number an archive states, a size, a build id or a timestamp in a Debian or
  Alpine index, a Debian release, or a Gentoo index, pointer or binary
  package, is read only as a run of ASCII digits. One with a leading sign, which
  read as the number it signed, now reads as malformed, as the field's own
  rules for a malformed value say.
- The Debian and Alpine builders refuse a negative `source_date_epoch` with one
  reason, naming both the tools that date from the clock and `/etc/shadow`'s
  count of days.
- A Gentoo binary package, and a `.deb` offered to `Pool::publish`, that is a
  malformed archive is named once in the rendered error. The archive refusal
  beneath the layer's own error named the file a second time.

### Fixed

- A wait on a sandbox that a `KillHandle` killed from another thread reports
  termination by `SIGKILL`. Where the wait saw the supervisor's death before
  the kill was recorded, which the handle did only after sending it, it
  reported `Error::SupervisorLost` instead. The kill and its record are now one
  step that the wait reads past.
- `fcage --profile` and `--restricted-profile` write a profile's parse error
  with every control character in the line it quotes escaped. A raw escape
  sequence in a profile reached the terminal as written
  (`ferroday-cage-cli`).
- **Breaking.** A Debian `pin` holds the version of every name it names by
  every route a resolution takes to a version. An `include` entry written
  `name/release`, a versioned dependency such an entry takes from its release,
  and an upgrade of a package a `base_layer` holds each selected a pinned name
  at another version without reporting it. Each now takes the pinned version
  alone, an upgrade doing so whatever the rank of its release. Where the pinned
  version cannot answer what is asked, the resolution fails with
  `DebianError::Pin` rather than resolving around the pin, as it now also does
  for a versioned dependency the pinned version does not meet, which failed
  with `DebianError::Resolve`. Every refusal is still reported as a
  `DebianEvent::Unsatisfiable`.
- `Pool::publish` no longer replaces the `.deb` a pool's index names with a
  lower version that differs from it only by its epoch, such as `1.0-1`
  published after `1:1.0-1`, which share a file name. The index kept the
  higher version's digest, so every bootstrap selecting the package failed its
  digest check. A `.deb` below the version the index keeps for its name is now
  neither indexed nor copied into the pool.
- Publishing a pool syncs each index and `Release` it writes, and the directory
  holding it, before the publish returns. A crash could leave a pool's
  `Packages` short, and the next publish, which merges into it, then dropped
  every package published before.
- **Breaking.** `Pool::publish` refuses, with `DebianError::Deb`, to replace a
  pool file with other bytes, by a same-version republish or an epoch-only
  upgrade, where another index names the bytes the file holds. A pool path is
  shared by every suite publishing a package into one component, and by every
  architecture's index for an `Architecture: all` package. The replacement
  updated only the index the publish wrote, and the others went on naming a
  digest the file no longer had, so a bootstrap from them failed its digest
  check. A refused publish changes nothing: every `.deb` is staged and checked
  before any lands.
- A layered Debian resolution, through `resolve_layer` or `stage_layer`, no
  longer reports a plan whose upgrades break a dependency of another selected
  package or of a package the base keeps. Upgrading a base package replaces the
  base's version, together with every name that version supplied, its own and
  those it provides. A base package whose dependency an upgrade breaks is
  upgraded too, where apt would upgrade it. A dependency still unmet fails the
  resolution with `DebianError::Resolve`, whichever order `include` names
  packages in, and its `DebianEvent::Unsatisfiable` names the package, the
  dependency, and the upgrade that replaced what met it. Such a plan was
  installed under dpkg's `--force-depends`, leaving the root with a package
  whose dependency nothing satisfied.
- An Alpine bootstrap refuses two packages that ship one path as a directory
  and as an entry that is not one, whichever is unpacked first and whatever
  their `replaces` say, as `apk` does. The later one previously replaced the
  earlier silently, so the tree depended on the unpack order. A link that
  resolves to a directory still satisfies a later directory entry.
  `AlpineError::Collision` gains `directory`, naming the package that ships the
  path as a directory.
- An Alpine resolution no longer depends on the order `include` names packages
  in, and `/etc/apk/world` lists them sorted.
- A Gentoo plan replayed over a root refuses, before merging anything, a build
  with a runtime or post-merge dependency that neither the root nor the plan
  answers, as a resolution would have. Such a plan was installed without the
  dependency.
- `GentooBuilder::build` refuses a `Stage3` resolved for another architecture
  than the builder's, or whose variant or build id differs from one the builder
  names, as it refuses a plan resolved for other coordinates. Such a `Stage3`
  fetched its tarball from under the builder's architecture, or, from a cache
  shared with the other architecture, provisioned a root for it.
- An overlay root whose upper or work directory lies inside a lower is refused
  at build with the new `ConfigError::OverlayLayersOverlap`, before anything is
  created on the host. The kernel mounted such an overlay, and every write the
  sandbox made landed in that lower. The overlaps the kernel refuses at mount
  are refused at build the same way: a lower inside the upper or the work
  directory, the upper and the work directory nested, and two lowers nested or
  the same.
- A command whose exit a tracer holds no longer keeps the supervisor polling in
  a loop. Under a PID namespace the init ends the namespace's other processes
  once the command has exited, so a tracer no longer holds the outcome from
  `run` and `wait`; without one the launch stage waits until the tracer lets
  go.
- A launch takes its launch stage's pidfd from the fork that creates the stage,
  and so does every helper process the library forks: an export's, a copy-in's,
  and a removal's, the overlay and seccomp probes, and the network stack's tap
  helper. Each is signalled and reaped through that pidfd, so a caller that
  reaps its children elsewhere, with `waitpid(-1)`, can no longer have the
  library signal or wait for an unrelated process that took one's pid.
- A capability drop removes every capability the running kernel defines from
  the bounding set. A capability past the last one rustix names, as a later
  kernel adds, stayed in it.
- A TCP flow the network stack aborts at its establish deadline or its hangup
  deadline resets the guest. The reset was discarded with the flow's socket, so
  a guest whose connection to an unanswering destination had already
  established on its side waited indefinitely.
- A reset from the guest, and every other way a TCP flow ends short of both
  sides closing in order (a timeout, a deadline, a host-side failure, the stack
  stopping), reaches the host peer as a reset. The guest's reset reached it as
  an orderly end of stream, so a server reading an upload to its end accepted a
  truncated one as complete. A published connection the guest refuses is
  likewise reset on the host side rather than closed. A guest that finishes
  while a slow host is still taking its last bytes no longer loses them.
- A TCP flow whose host side closes first forwards the guest's last bytes
  however long the host takes to read them. Where the guest sent them with the
  FIN that answers the host's, and the host had not taken them within ten
  seconds, the network stack discarded them as the guest's socket left
  TIME_WAIT, and then reset the host.
- `NetStackError::TapCreate` names the interface with its control characters
  escaped, as `NetStackError::InterfaceNameInvalid` does. The kernel admits a
  control character in an interface name, and one reached the terminal raw.
- `relay::restore_terminal`, and the hook `relay::install_panic_restore`
  installs, restore the caller's terminal during a panic only where the panic
  ends the session or the process: on the thread the session runs on, on the
  main thread, or in a build that aborts on panic. A panic on any other thread,
  the network stack pump's among them, which the library catches, restored the
  terminal under a session that went on, so `fcage --terminal --netstack`
  carried on in cooked mode with the caller's `^C` ending the command.
- The network stack reclaims a TCP flow, with a reset to each peer, once one
  peer has finished sending and the other has taken nothing of what it sent
  for 100 seconds, whichever peer finished. A guest that never read the tail of
  a host's stream once all of it, the host's end included, fit in the stack's
  buffer, and a host that never read what a guest sent before its FIN or reset,
  each held a flow slot, its buffers, and a host descriptor until the sandbox
  ended.
- `NetStackBuilder::build` refuses an interface name holding `%`. The kernel
  took such a name as a template and named the interface itself, so the stack's
  configuration of it failed at attach with "No such device".
- `NetStackHandle::stop`, and dropping a handle, reach the stack's pump at
  once. The stop was the close of a pipe, which a process forked while the stack
  ran kept open with its copy: another launch's stage until it closes the
  descriptors it inherited, or a child of the caller's own until it executes.
  The stop waited on the pump for that long.
- A terminal session in the background no longer reads the caller's terminal.
  A line typed at the shell stopped it with `SIGTTIN`, and the `fg` that
  continued it left it inside a read of a cooked terminal, relaying nothing and
  answering neither a deadline nor an interrupt until another line was typed.
- `CopyIn` copies extended attributes the rootfs's root can set: `user.`
  attributes, POSIX access control lists, and file capabilities. A list's named
  users and groups and a capability's root are read through the identity map
  as an owner is. Every attribute was dropped before, while the report said the
  copy was complete, and a dropped list with a mask left the owning group with
  the mask's access. A list that cannot be copied is now reported and the entry
  given the list's narrowing, so the owning group keeps only what the list gave
  it.
- The tar extractor applies the POSIX access control lists an `Export` records
  (`SCHILY.xattr.system.posix_acl_access` and `..._default`), their named ids
  read through the identity map, a directory's once its contents are written. A
  list it cannot apply is given as its narrowing. The pre-configure overlay,
  which lays no attributes, gives an entry whose source carries a list the same
  narrowing.
- `Export` spells an extended attribute whose name holds `=` or `%` as GNU tar
  spells it in a `SCHILY.xattr.` keyword, `%3D` and `%25`, so the name reads
  back whole.
- A hard link onto a name that already holds its target is taken as done, as
  GNU tar takes it, by the extractor and by `CopyIn`. A link naming itself, as
  GNU tar writes for a path listed twice, or reaching its target through a
  merged-usr alias, removed the file and then failed; `CopyIn` failed part-way
  through a tree.
- The Debian and Alpine pre-configure overlay lays a source directory its owner
  cannot write, `0555` or `0500`, together with its contents, and gives it its
  mode once they are written. It failed with a permission error for a caller
  other than root. A directory a layered build carries up from its base meets
  the same rule.
- The tar reader retries a read a signal interrupted. An archive streamed
  through `Tarball::from_reader` over a pipe or a socket failed on the first
  signal whose handler does not restart the calls it interrupts.
- A `file://` fetch through `HttpFetch` no longer waits on a named pipe at the
  path: anything that is not a regular file is refused at once, as a transport
  failure a mirror walk advances past. The fetch is held to `request_timeout`
  as an `http://` one is.
- A bootstrap given a `source_date_epoch` reads an account `/etc/shadow` names
  twice by its first line, as `getspnam` does.
- The `hardening` feature builds for x86, where the curated roster named
  `kexec_file_load`, which i386 lacks. The build refuses a `Rules` policy there
  with `ConfigError::SeccompUnsupportedArch`, as on every 32-bit target, and the
  layer's Landlock rules and capability drops apply.
- A launch keeps its own descriptors off the standard streams' numbers. A
  caller that had closed one of descriptors 0, 1 and 2 had a launch channel
  take the number, and wiring the command's streams replaced the channel in
  the command process: a command that failed to execute was reported as
  running, with the setup's failure record in its captured output. A launch
  with a cgroup was refused with `Error::StreamIsDirectory` where the cgroup's
  directory took a closed stream's number. A standard stream the caller has
  closed now reaches the command closed unless the launch wires it, and stays
  closed in the caller through the launch.
- `fcage --help` names `--no-stop-with-caller` among the counterpart toggles,
  where it named `--stop-with-caller`.
- `fcage --seccomp-allow` and `--seccomp-deny` refuse a value that names no
  syscall, such as the empty value an unset variable expands to, as a usage
  error. Such a value launched with no seccomp filter from the flag, or under a
  profile's policy beside a profile.
- A launch whose supervisor's pidfd does not reach the caller ends with the
  new `Error::SupervisorUnreceived`. The kernel delivers the launch stage's
  message without the descriptor where the caller has no descriptor number
  free, or a security module refuses it. Such a launch was handled as one
  whose supervisor was never published: `Cage::spawn_pending` without a PID
  namespace never returned, `Cage::spawn` without one returned only once the
  command had run to completion, and with a PID namespace the sandbox ran on
  with no handle. The launch now asks the supervisor to end the sandbox over
  the control socket, and returns once the launch stage has exited.
- A file bind beneath a hidden path with nothing at it no longer leaves its
  target in the root. The hide mounts nothing there, so the launch created the
  target in the root itself, and the build had counted it as created inside
  the hide's own tmpfs and kept it from the targets removed once the sandbox is
  gone. A hidden path now covers a later target only where the root holds an
  entry at it when the sandbox is built. On the host's own root, such a target
  is refused at build with `ConfigError::MountTargetMissing` where the host
  lacks it, rather than failing the launch.
- `DebianError::MalformedEntry` names the package that shipped the path, in its
  new `package` field, and quotes the path with `{:?}`. The path is the
  package's own spelling, and its message wrote it to the terminal raw,
  control characters included.
- `gentoo::installed`, and the Gentoo layer reading a root before it installs
  into one, leave out a package database entry whose directory names spell no
  package, as portage does, and count it in the new `Installed::skipped`: a
  category or package name the package manager specification does not permit,
  a name with no version, or one that is not UTF-8. An entry with no version or
  a name that is not UTF-8 was refused with `GentooError::Database`, and a
  resolution names a root's packages bare, so a directory name holding a
  control character reached the terminal raw. A container's `CATEGORY`, `PF`
  and `CHOST`, the `CHOST`s a root's database states, and a link path a
  container ships are quoted with `{:?}` where a refusal names them.
- A Debian resolution asks for a repository's indexes first at the mirror that
  served its release, then at the rest in the order they are configured. The
  index walk started again at the first mirror, so where a backstop served the
  release, the live mirror's index of the same name was read against it and
  failed its digest check, which ends the walk: a live mirror with a snapshot
  backstop failed the bootstrap with `DebianError::Digest` after a transient
  failure of the live release.
- A Gentoo root's package database is read within the bounds the binhost index
  is read within. An entry's dependency classes, slot and flag lists are held
  to the lengths an index record may state them in, and the whole read to 64
  MiB, counting each blocker an entry keeps at what a parsed atom costs. A
  database past either is refused with `GentooError::Database`. A file of an
  entry was read to 16 MiB and parsed whole, so ten entries of blockers, which
  a sandbox rooted on an overlay can write into the upper, made the next
  `stage_layer` into it hold gigabytes. Holding a replayed plan to the root it
  lands in is bounded as a resolution is, and refused where it reaches the
  bound.
- `fcage --gentoo-packages` without `--gentoo-binhost`, and `fcage
  --export-rootfs` given an empty value, are usage errors and exit 2, as the
  other modes' missing and empty values are. Each ran and failed with 125.
- `fcage --help` lists every flag `--restrict` takes, generated from the rule
  the parser applies. It left out the cgroup flags and those of the unix-socket
  restriction, which a restriction takes. A flag a restriction refuses is named
  in the refusal, where a family of flags was.
- `fcage` stops a provisioning run at its next clean point on `SIGINT`, removing
  what the run staged, its staging tree and a part-written download, and then
  ends by the signal. A second `SIGINT` ends it at once. An interrupted run
  ended at once and left both behind. A launch after the run keeps `SIGINT` as
  it was.
- `fcage` refuses a launch whose command no sandbox would run, a relative path
  or a name with no `PATH` to look it up in, before a `--provision-*` flag
  provisions its root, rather than after.
- The network stack finds a UDP flow's port socket by its port, and expires a
  port socket by a count of the flows using it. Each lookup searched the other
  table, so every datagram a guest sent cost the product of the two tables'
  sizes.
- A launch opens the rootfs, an overlay's base and every bind source without
  following a symbolic link, and mounts from the descriptor. The build freezes
  each as its canonical path, and each launch resolved that path again,
  following links: a sandbox that could write a directory a later launch's
  bind source runs through could replace a component with a link, and the next
  launch of the same plan bound whatever the link named. Such a launch now fails
  at that mount with `ELOOP`.
- A restriction whose only filesystem grant is `FsAccess::RESOLVE_UNIX` is
  refused below Landlock ABI 9 with `ConfigError::LandlockResolveUnixUnenforceable`.
  It was refused with `ConfigError::RestrictionLandlockUnenforceable`, whose
  message names a network grant.
- `Pool::publish` indexes a package whose control file ends in lines holding no
  field. Those lines were carried into the index with the control stanza, and
  the `Filename`, `Size` and `SHA256` the pool appends landed after them, in a
  paragraph naming no package, so the package was published and missing from
  the index. The pool now carries the control file's one stanza, and reads the
  index it extends a stanza at a time as every other reader of it does.
- A signed Debian repository's `ResolvedArchive::release_sha256`, a plan's
  `Release-SHA256`, is the SHA-256 of the `InRelease` file as the mirror served
  it, signature included, so `sha256sum` over the file gives it. It was the
  digest of the signed text as the verifier normalized it, with CR LF line
  endings and no final newline, which matched no file the mirror serves and
  differed from what the same release recorded unsigned. A repository trusted
  unsigned records the digest of its `Release` file, as before.
- A Debian plan naming one package twice is refused at `build` with
  `DebianError::Config`, as an Alpine plan naming one twice is. Both entries
  were installed, the later version's files extracted over the earlier's, into
  a root whose database registers one package of a name.
- The Gentoo layer leaves out, and counts in `GentooEvent::Index::skipped`, a
  binhost index record whose `SLOT` is empty or whose slot, flag lists or
  dependency classes are folded over several lines. Such a record was resolved
  to, and `Plan::to_document` then refused the plan recording the resolution.
- `ProvisionError` quotes the path in its `Io`, `EntryUnsafe`, `EntryRefused`,
  `EntryUnsupported` and `SourceChanged` messages, writing a control character
  as an escape. Those paths include an archive entry's own name, and a refused
  entry named with a terminal escape sequence carried the sequence raw onto the
  terminal the error was printed on.
- The Debian layer reads a `.deb` only where its members are laid out as
  dpkg-deb requires: `debian-binary` first, stating format 2, then
  `control.tar`, then `data.tar`, with only members whose names begin with `_`
  between them. It found each member wherever it lay, and never read
  `debian-binary`, so a package dpkg-deb refuses for its layout was read and
  installed.
- Every archive reader refuses a GNU sparse member, with
  `ProvisionError::EntryUnsupported`, as the tarball extractor did. GNU tar's
  old sparse format follows the header of a file with more than four runs of
  data with extension blocks its size does not count, so the readers that pass
  over members, of a `.deb`'s control member, an apk's segments and a gpkg
  container, read the archive's next header from inside the member's data and
  ended the archive early, silently.
- A Gentoo binary package's image archive no longer sets the mode and
  modification time of the root it is merged into where it spells its wrapper
  directory `image/.` or `image/./`. The wrapper's own entry lands nowhere
  however it is spelled; only `image` and `image/` were recognized as it.
- A compressed `Tarball` may hold sixteen mebibytes after its end-of-archive
  marker once decompressed, where it was refused past one. GNU `tar -b 4096`
  pads its archive to two-mebibyte records, which was refused. A plain archive
  is read to its marker and no further, where it was read on for nothing.
- `AlpineError::Collision` quotes the path the two packages ship with `{:?}`,
  and a base layer refused because a package watching paths has no archived
  trigger script quotes the paths it watches. The first is an archive entry's
  own spelling and the second a line of the base's `triggers` file, which the
  base's own scripts can rewrite; each reached the terminal raw, control
  characters included.
- An Alpine index record, a plan, or a base layer's database stating a control
  identity whose last base64 character carries bits past the digest is refused
  as it is read, with `AlpineError::Index`, `AlpineError::PlanDocument` or
  `AlpineError::Config`. The identity was admitted and could never equal the
  one computed over the package, so the refusal came at download as an
  `AlpineError::Digest`, worded as a mirror serving another package.
- The Alpine layer keeps a package in its cache under its file name and the
  SHA-1 its control identity names, as
  `musl-1.2.5-r23.1b6c50426d3c0656e9c5a567a5a59601c7f4307a.apk`. Two packages
  sharing a file name, such as one architecture's build and another's or an
  Alpine package and its postmarketOS republish, replaced each other's entry
  in a cache two runs share. An entry under the previous name is not read, and
  the package is downloaded again.
- An Alpine bootstrap holds no file open per package. It held every package's
  file open from the cache pass through extraction, so a closure of about a
  thousand packages, the scale of a postmarketOS image, exhausted the common
  open-file limit of 1024 and failed with a misleading error about staging a
  download. Each package is now opened again and checked again in full before
  it is extracted. A package cache download batch whose staging file cannot be
  created, read back, or published now reports that failure, where it left the
  package to the per-mirror walk to fail on.
- An Alpine index none of whose records is for the architecture it was fetched
  for, or for `noarch`, is refused with `AlpineError::Index`. One key signs
  several architectures' indexes, every postmarketOS architecture among them,
  so another architecture's index verifies; its records were all dropped, and a
  postmarketOS repository substituted this way vanished from the resolution
  without an error. An index that holds records of the architecture keeps
  dropping the others, as `apk` refuses to install them.
- An index fetched as Alpine's `edge` that describes itself by the `.0` of a
  release older than v3.24 is refused with `AlpineError::Index`. Any release's
  `.0` bound as `edge`, so an older release's index from before its first point
  release could be served in its place.
- `alpine::KeySet::insert` refuses a key name that is not one file name: empty,
  `.`, `..`, or holding a `/` or a NUL. A bootstrap writes each key to the
  root's `/etc/apk/keys` under its name, which such a name placed elsewhere or
  failed to place. The refusal quotes the name.
- An Alpine resolution records an index's `DESCRIPTION` with each run of
  whitespace in it, line breaks included, as one space. A description of
  several lines, which a repository of the caller's own may write, resolved
  and then made the plan impossible to write as a document.
- A gzip stream followed by zero bytes to its end is read as `gzip` reads it,
  the zeros as padding. `bsdtar` leaves them when it writes a compressed
  archive to a pipe, filling its last record, and every such `.tar.gz` was
  refused as a gzip stream that does not decode. Zeros a member or anything
  else follows, and other bytes after the last member, are refused as before,
  as `gzip` complains of them.
- A `ConfigError` names every path and value it carries with `{:?}`, and so
  does the subject of a setup error that names a mount or the command: the
  mount's paths, the command, and the candidates a path lookup searched. A
  control character in a `RestrictedProfile`'s rootfs, command, working
  directory, hidden or read-only path, or `PATH` reached the terminal raw when
  the error was printed, so a profile from an untrusted source could carry an
  escape sequence onto it.
- A NUL byte in the `PATH` a path lookup searches is reported as
  `ConfigError::EmbeddedNul` naming that `PATH`. It named a search candidate
  built from it instead.
- `CopyIn` copies a sparse file sparse. A hole in a source file is found with
  `SEEK_DATA` and `SEEK_HOLE` and left a hole in the copy, where it was written
  as the zeros it reads as, so a file a sandbox made long with
  `truncate -s 16T` filled the destination's disk.
- A run that uses a package cache removes from it the staging files a run
  killed outright left behind, where each stayed as a hidden `.partial` file,
  one more for every killed run: a stage3 download several hundred megabytes
  long among them. A staging file is held under an `flock` for as long as it is
  being written, so only one nothing is writing is removed.
- An export refuses an entry owned by, or whose access control list names, an
  id the identity map it reads through does not hold, where that map does not
  hold the kernel's overflow id either, as the default single-identity map does
  not. It fails with `ProvisionError::EntryRefused` naming the entry, where it
  recorded the entry as owned by 65534: a tree built under the subordinate map
  and exported with the default map was archived with every entry the caller
  did not own given to `nobody`.
- A provisioner that is given no cache directory derives its own beside the
  tree it builds however the tree's path is spelled. A tree named with a
  trailing slash, as `/srv/upper/`, had its downloads placed inside the tree,
  within reach of the packages extracted there.
- A publication, a removal or a pool publish refuses a lock path that holds
  anything but a regular file. A named pipe left at the path held the call
  waiting forever for a reader.
- `HttpFetch` reports a read its own timeout ends as a timeout, an
  `io::ErrorKind::TimedOut` naming the timeout, where it reported the bare
  `EAGAIN` of the socket, "Resource temporarily unavailable".
- `HttpFetch` reads a response whose status line or field values hold bytes
  that are not UTF-8, the obs-text RFC 9110 permits, where any such byte failed
  the fetch. A field the client acts on is still refused where one holds such a
  byte.
- The Gentoo layer refuses a symbolic link at any directory between its
  package cache and a binary package's entry, where it followed one, and a
  download into the entry, and the read back out of it, went wherever the link
  led.
- A host-side write into a tree gives the directories it made their modes, and
  those it carried up from a layered build's base their owner, when the write
  itself fails. They were left at `0700` and owned by the calling user, and a
  `usr/` left so in a kept upper hid the base's `0755` one from then on.
- A directory a host-side write carries up from a layered build's base keeps
  the base directory's modification time, as an extraction's carry and the
  overlay's own copy-up keep it. It was given the time of the write.
- An extended attribute that was empty when its length was asked, and held a
  value by the time it was read, is read with that value by a copy into a root
  filesystem and by a layered build's carry, where it read as empty.
- **Breaking.** A configuration error carries a `source()` only where an OS
  error occurred. Under the host's own root, a symbolic link `build` would have
  to make in the host's tree is refused with the new
  `ConfigError::SymlinkInHostRoot`, naming the link, where it was
  `ConfigError::MountTargetMissing` carrying an `EROFS` no syscall returned. An
  overlay work directory on another filesystem than its upper is refused with
  the new `ConfigError::OverlayWorkOnAnotherFilesystem`, naming both, where it
  was `ConfigError::OverlayDirUnusable` carrying a made-up `EXDEV`. A consumer
  matching either case moves to the new variant. `MountTargetMissing` now says
  a target is not in the host's root only where the lookup found nothing there,
  and otherwise that it could not be looked up.
- **Breaking.** `ExitStatus::exited` takes the exit code as a `u8`, the eight
  bits a parent collects of a process's exit. It took an `i32`, so it made
  statuses no process can exit with: `ExitStatus::exited(256)` reported failure
  while its `shell_code()` was 0. `ExitStatus::code` still answers an `i32`.
- A procfs a path made read-only covers, such as `read_only("/proc")`, is
  refused as `ConfigError::NestedUsernsProcfsReadOnly`, naming it. It was
  refused as `ConfigError::NestedUsernsNeedsProcfs`, which says the sandbox
  mounts no procfs at all.
- An Alpine resolution, `available`, and a bootstrap's index read stop when
  the observer asks, which is now asked before each mirror the read walks, as
  the Debian and Gentoo index reads ask. A read walking unreachable mirrors
  could not be stopped until every one had failed. Each index request also
  states the ceiling the layer holds an index to, so `HttpFetch` refuses one
  whose declared length is past it before reading the body.
- The Alpine and Gentoo builders, and an Alpine `Repository`, refuse a mirror
  URL carrying whitespace or a control character with a configuration error,
  as the Debian layer's do. An Alpine mirror is written into the finished
  root's `/etc/apk/repositories` one to a line, and a `file://` mirror or a
  caller's own transport carried a newline in one through, adding a repository
  nobody configured.
- A layered Debian or Alpine build reads the base's `/etc/shadow`, and an
  Alpine one its `/etc/passwd` and `/etc/group`, only where the upper lets the
  merged root show them. A whiteout or an opaque directory at `/etc` in the
  upper hides them, and they were read anyway, so the days a run's account
  tools wrote were taken for the base's and left undated under
  `source_date_epoch`, and an Alpine package's owner was named by the base's
  ids rather than the root's.
- `Pool::publish` removes the staging `.deb` a publish killed outright left
  beside a pool file, from each directory it publishes into, as the package
  cache removes a killed run's staging downloads. Such a file was left in the
  pool for good.

### Internal

- The vendored Gentoo service keyring is refreshed to the bytes
  `qa-reports.gentoo.org` publishes. They add certifications of its keys made
  by keys it does not hold, and an older self-signature of the release key; no
  key, user ID, expiry or revocation changed, so nothing it vouches for did.
- CI runs `fcage` inside Docker, from a stock image, under the generated
  seccomp profile, Docker's own profiles, and an unmasked procfs, and asserts
  what the container chapter says of each.
- The classic-BPF vocabulary, the seccomp install, and the unit tests'
  interpreter of a seccomp program moved from the hardening layer to
  `mechanism::seccomp`, which the network filter and the hardening layer share.
- The pre-configure overlay walks its source by descriptor, as `CopyIn` does,
  and opens each file with `containment::open_typed_file`.
- The Gentoo layer spells a database entry's `COUNTER` file once, beside
  `DB_DIR`, and reads a container's metadata files through the one conversion
  the root's reader uses.
- The relay and the supervisor open their signal descriptors through one
  `mechanism::sys::signalfd`.
- The network stack's tap helper and the listener `Pending::listen` makes run on
  one helper, `mechanism::netns`, which joins the sandbox's user and network
  namespaces and hands one descriptor back. `NetStack::attach` refuses a
  `Network::Host` sandbox by the network it was built with rather than by
  comparing namespace links.
- CI runs clippy over every target for x86, 32-bit arm, aarch64, and riscv64,
  the architectures beside the runner's that the library builds for.
- The relay suite reads the caller's terminal to its end once a session
  returns. It stopped reading as the session ended, so a test of all of a
  command's output failed whenever the relay ran ahead of the reader.
- A digest the crate takes of a stream, through `digest::stream`,
  `digest::stream_each` or a `DigestWriter`, is a `Digest`, as one of bytes in
  hand through `Digest::of` is.
- The test of a reaped child's processor time measures the child's work in
  processor time, as its own `/proc` record states it, rather than in wall
  time, which a preempted or throttled child is charged less than.
- Every test skip is also appended to the file `FERRODAY_CAGE_SKIP_LOG` names,
  one line each, and CI lists the skips its test steps logged.
- The restriction suites take the grants a host binary runs under from one
  `common::grant_system_trees`.
- The network stack builds a flow's guest-facing TCP socket in one
  `tcp::guest_facing_socket`, which an outbound flow and a published one share.
- Every TCP flow of the network stack starts through one `TcpFlow::new`.
- A socket of an address's family is opened through one
  `mechanism::netns::socket_for`, which the network stack's flows and the
  listener `Pending::listen` makes share.
- The network stack's tap helper's errors take their wording from the phrases
  its step enum declares.
- The terminal baseline's end-of-file character is one
  `terminal::BASELINE_VEOF`, which the relay's fallback reads.
- Two unit tests that waited on a descriptor by hand wait through the
  testkit's `fd::readable_by`.

## [0.5.2] - 2026-11-10

`fcage` 0.6.1, which requires library 0.5.2 and changes nothing else.
`cargo install --locked` builds `fcage` from the lockfile it was published with,
which for 0.6.0 names irongall 0.1.1 and for 0.6.1 names 0.1.2.

### Security

- The library requires irongall 0.1.2, with which the Debian and Gentoo layers
  verify an archive's signed documents. irongall 0.1.0 and 0.1.1, which earlier
  releases admitted, could disregard a revocation, or a newer self-signature
  narrowing an older one, that an unsigned change to its certificate left in
  place, and so accept a signature made with a key the certificate withdraws.
  The library reads certificates only from the keyrings it embeds and the files
  its caller names, so earlier releases were exposed only through a keyring
  file that someone other than the caller could alter.

## [0.5.1] - 2026-11-02

`fcage` 0.6.0, unchanged. Its dependency on the library is a caret range over
0.5.0, which 0.5.1 satisfies, so a fresh install of it builds against this
release.

### Fixed

- A Debian release that lists a component under a prefix, as the security
  archive lists `updates/main`, offers it under the part after the last `/` as
  well, as apt reads the field. A repository naming `main` against
  `debian-security` was refused before any index was read.
- A Debian release with no `Architectures` field offers every architecture,
  and one with no `Components` field every component, as apt reads them. Such a
  release, which `apt-ftparchive release` writes unless configured otherwise,
  was refused. An index the release lists no digest for is still refused.

## [0.5.0] - 2026-11-01

`fcage` 0.6.0. Entries below marked **Breaking.** change the library's API and
behaviour and `fcage`'s flags, exit codes and output, so both take a new minor
version. `fcage` requires library 0.5.0.

### Security

- Every launch, of a sandbox or a restriction, refuses a directory on a standard
  stream it hands to the command, with the new `Error::StreamIsDirectory`. A
  directory descriptor, inherited or given through `Stdio::from_fd`, let the
  command walk the host's filesystem from it by path, past the sandbox's root.
  The launch refuses one before it creates anything.
- **Breaking.** Every launch, of a sandbox or a restriction, gives the command a
  fresh session keyring in place of the caller's. A sandboxed command previously
  inherited the caller's session keyring, so it possessed, and could read
  through `keyctl`, every key the caller's login session held. It possesses none
  of them now, and a command that used one no longer finds it. Each running
  command's keyring counts against the calling user's kernel key quota, and a
  launch that finds the quota exhausted fails with `Error::KeyQuotaExhausted`.
  Two reaches remain. A key whose permissions grant its owner read stays
  readable, since the command runs as that owner. A restricted command can also
  link the calling user's user, user session, and persistent keyrings into its
  own and read their keys, which a sandbox's own user namespace prevents. The
  curated seccomp policy, which denies `keyctl`, closes both. Key descriptions
  stay listed in `/proc/keys`.
- **Breaking.** A restriction confines its command's signals, and its
  connections to abstract sockets, to the processes it started, on a kernel
  with Landlock ABI 6 (Linux 6.12) or later. A restricted command could
  previously signal every process of the calling user, and reach the session
  bus and the X server through their abstract sockets. On such a kernel every
  restriction also has a Landlock domain, which refuses it ptrace access to
  processes outside it, `/proc/<pid>/environ` among them. A caller whose
  command needs either reach names fewer scopes through
  `RestrictionBuilder::landlock_scope`, or `fcage --landlock-scope`. On an
  older kernel, or one without Landlock, the default scopes are dropped, and a
  scope named that way is refused at `build` with
  `ConfigError::LandlockScopeUnenforceable`. An empty list names none and builds
  on every kernel.
- **Breaking.** `fcage`: a standard stream that is a regular file or a block
  device is relayed through a pipe rather than handed to the command. A command
  could previously reopen such a file through `/proc/self/fd` with more access
  than the stream carried: rewrite a file given as standard input, or read back
  and truncate a log opened for appending. Input the command does not read is
  returned to the file, so the next reader starts where the command stopped, and
  two output streams on one file keep the order the command wrote in. A relayed
  standard input puts the command in a session of its own, as `--stdin null`
  does, so it has no controlling terminal and `/dev/tty` fails to open. A stream
  that is neither a pipe, a socket, a character device, nor a file, such as a
  directory, is refused. A refused stream, and a relay that cannot read the
  input or deliver the output, exit 125. `fcage` is not dumpable during a
  restricted run, so a restricted command cannot reopen the file through
  `fcage`'s own descriptors.
- An overlay layer path holding a `\` names the directory it names. Overlayfs
  unescapes every layer path it is given, so an upper written `up\x` was
  mounted as `upx`, and the sandbox's writes landed in a directory other than
  the one whose ownership the build had checked. Layer paths are escaped in the
  mount options.
- A seccomp `Dword` condition whose value or mask is wider than 32 bits is
  refused at `build` with `ConfigError::SeccompInvalid`. It was truncated, so
  `masked_eq_dword(0, 1 << 32, 0)` masked with zero and matched every call, a
  filter more permissive than the one configured.
- **Breaking.** The curated seccomp policy denies creating a namespace. It also
  denies `open_tree_attr`, the mount API's newest call, and `pidfd_getfd`, which
  copies a descriptor out of another process under the same check
  `process_vm_readv` makes. `unshare`, and `clone` whenever its flags create a
  namespace, fail with `EPERM`. `clone3` is answered `ENOSYS`, from which the C
  library falls back to `clone`, so processes and threads start as before. A
  command that builds a sandbox of its own, such as a browser, a container
  runtime, or `fcage`, needs a policy of its own.
- On x86_64, the guard a denylist seccomp filter carries against the x32
  syscall ABI answers every x32 syscall `ENOSYS`. It answered with the policy's
  listed action, so a listed action that lets a syscall run, such as
  `SeccompAction::Log`, let every x32 call through, past an errno the policy
  gave that syscall.
- **Breaking.** A sandbox's Landlock filesystem grant no longer follows a
  symbolic link on its path. A grant whose path crosses a link, at any
  component, fails the launch with `ELOOP` at `SetupStep::LandlockAddRule`,
  reported against the grant, rather than covering wherever the link points. On
  a root where `/lib` is a link to `usr/lib`, grant `/usr`. A restriction's
  grants are host paths and still follow the host's links.
- A read-only bind is made read-only before it is attached: the host tree is
  cloned detached, restricted, and moved onto the target the setup resolved. It
  was attached and then remounted by path, so a sandbox sharing a writable root
  could rename between the two and leave the bind writable. Before Linux 5.12
  the remount still follows the attach, through the bind's own descriptor
  rather than its path.
- The network stack refuses AWS's IPv6 instance-service block, `fd00:ec2::/32`,
  whose metadata service at `fd00:ec2::254` serves the instance role's
  credentials. The IPv4 metadata service was already refused as link-local.
- The network stack holds an address under NAT64's well-known prefix,
  `64:ff9b::/96`, to the rules for the IPv4 address it embeds. A guest could
  reach `169.254.169.254`, the host's loopback, or its own IPv4 subnet through a
  NAT64 translator on the host. Every other IPv4 destination stays reachable
  that way.
- Verifying a signed document no longer recurses without bound. rPGP 0.20, which
  irongall replaces, parsed nested embedded signatures by unbounded recursion. A
  signed document fetched from a mirror (a Debian `InRelease`, a Gentoo pointer,
  digest document or binary package Manifest) could exhaust the stack and abort
  the process before any signature was checked.
- The `ruzstd` floor moves to 0.9.1. ruzstd 0.9.0 let a crafted zstd block
  decode past the format's block size, outside the window cap
  (RUSTSEC-2026-0344), which `Tarball` and the unsigned Gentoo binary-package
  index reached.
- A zstd stream of many frames decodes in time linear in their number. Each
  frame wrapped the stream in one more reader, so a stream of a hundred thousand
  empty skippable frames took seconds to decode, and exhausted the stack in a
  build without tail-call optimization. The unsigned Gentoo binary-package index
  reached it.
- Verifying a signed document is bounded before it is parsed: at most one
  mebibyte and 16 signatures. A cleartext document is framed in time linear in
  its length. Framing one and checking each signature against each key cost more
  than the document's length, so a mirror serving a crafted `InRelease`, Gentoo
  pointer, digest document or binary package Manifest could make the host spend
  minutes of CPU before any signature was accepted. A Debian `InRelease`, and the
  `Release` of a mirror trusted unsigned, is fetched under the same one-mebibyte
  ceiling, where nothing bounded it but the bundled client's body limit. The
  Gentoo pointer document's ceiling drops from one mebibyte to 64 KiB, and a
  binary package's Manifest from four mebibytes to one.
- A certificate's primary key verifies a document only where the certificate's
  own self-signatures grant it the signing capability, and a self-signature that
  states no key flags grants none. A certify-only primary, as several of
  Gentoo's vendored service keys are, was accepted as a signer for the stage3
  pointer, digest documents and binary package Manifests. Six of Gentoo's
  eleven vendored certificates can no longer sign, and `Gentoo::keyring_horizon`,
  and so `fcage --gentoo-keyring-horizon`, reports four that can.
- Only a text signature verifies a cleartext-signed document. A standalone or
  timestamp signature by an archive key covers no document, and rPGP verified
  one against any body sharing its first byte.
- The Debian provisioner bounds a package index's decompression by the
  uncompressed length the signed release states for it, or by 256 MiB where the
  release states none, and refuses an index that expands past it. A few
  megabytes of compressed index could expand without bound in memory.
- The Gentoo binary-package index, which nothing signs, is read only as gzip or
  plain text, the two forms the archive publishes. It is refused rather than
  truncated when it decompresses past 64 MiB, three times the largest the
  archive publishes, where the ceiling was 256 MiB. It is read one stanza at a
  time, in place, and a dependency class is parsed only for a build a
  resolution chooses; a record whose class runs past 64 KiB is skipped. Reading
  it cost up to about 47 times its length in memory, some 12 GB at the old
  ceiling, and now costs at most about three times. Its parser bounds how
  deeply dependency groups nest, at 16 levels, skipping a stanza that nests
  deeper as it skips any other unreadable stanza, and splits a
  `category/name-version` in time linear in the line's length. A few tens of
  kilobytes of parentheses from a mirror overflowed the stack and aborted the
  host process, and a line of hyphens cost the square of its length.
- Ordering a Gentoo install takes memory linear in the resolution. An unsigned
  binhost index could make it quadratic: a chain closed by a two-package loop
  made every round report every package still waiting as a cycle, 1.8 GB for
  8,000 index records. Each cycle is now found once, and
  `GentooEvent::DependencyCycle` names its members once, in name order. A cycle
  is broken only where it waits on nothing outside itself, and a runtime
  dependency orders its dependent after the build that answered it.
- A Gentoo resolution is bounded in the work an unsigned index can make it do.
  An atom nothing answered was matched against every build of its name twice,
  once to choose and once to explain. Many builds of one package and many
  distinct atoms naming it cost their product: minutes of CPU for under a
  megabyte of index. What the index offers an atom is now worked out once per
  spelling. A resolution refuses an index that makes it choose more than 16,384
  builds, choose builds stating more than 262,144 dependency atoms, or hold
  atoms against more than 4,194,304 candidates, each far past what resolving the
  whole archive takes.
- An Alpine bootstrap matches a trigger's path pattern in time bounded by the
  pattern's and the path's lengths. A pattern of many `*`s, from a package's
  signed metadata or a layered base's `triggers` file, could hold the bootstrap
  for minutes per directory.
- A layered Alpine build reads its base's trigger state in time and memory in
  proportion to the base. One package is one trigger however many lines name it,
  and a base watching more than 4096 paths is refused. A base whose scripts had
  rewritten `lib/apk/db/triggers` and `scripts.tar` could exhaust the host's
  memory or CPU in the next `stage_layer`. A trigger matching more than 16,384
  directories is refused, naming the package.
- A package or tarball downloaded into a cache is checked before it is renamed
  into place, in every layer, so another run sharing the cache never reads
  unverified bytes there. The Alpine and Gentoo layers published a complete body
  first and checked it on the read that followed. A cache entry is opened only
  when it is a regular file: a symbolic link or a named pipe planted at a cache
  path reads as a missing entry and is replaced, rather than followed out of the
  cache or waited on.
- The Gentoo stage3 is extracted from the descriptor its SHA-512 was taken
  through, so another run renaming a download over a shared cache entry between
  the check and the extraction cannot substitute unverified bytes.
- The Gentoo binary-package cache keys each container by its full archive path,
  architecture, generation and binhost included, so binhosts sharing a
  `cache_dir` no longer serve each other's builds: an `x86-64-v3` build could
  reach an `x86-64` root. Containers cached under the previous layout are not
  read again and can be deleted.
- A Gentoo binary package is held, once its Manifest verifies, to the root it
  merges into and to what the resolution read about it. Its signed `CHOST` must
  be one the root's own packages were built for. A root whose database states
  none takes the first package's, so a replayed plan naming two targets merges
  nothing. Its `SLOT`, `USE`, `IUSE`, `RDEPEND`, `PDEPEND` and `BUILD_TIME` must
  be what the unsigned index stated, and its MD5 the index's. A mirror could
  substitute another architecture's or C library's genuine build, or describe a
  build other than the one it served. Binhosts sharing a target, such as
  `x86-64` and `x86-64-v3`, cannot be told apart by anything Gentoo signs, and
  the guide states that limit.
- A Gentoo binary package holding more than 16 entries is refused as the
  entries arrive, before its Manifest is read. A mirror could make the scan
  that precedes verification spend hours of CPU on millions of empty members.
- A Debian bootstrap with a `cache_dir` installs from a copy of each package in
  a directory only the run writes, so dpkg reads the bytes the extraction
  verified. It re-read each package from the shared cache, by path, minutes
  after verifying it. A `cache_dir` that is that directory itself, under
  whatever path names it, is used as it stands and kept.
- A Debian bootstrap initializes the dpkg database through the tree's own root,
  so a package that ships `var/lib/dpkg` or `var/lib/dpkg/status` as a symbolic
  link out of the tree cannot make the bootstrap create files on the host.
- A Debian repository's mirror URL holding whitespace or a control character is
  refused at `build`. It is written verbatim into the finished root's
  `sources.list`, where a space split the line and a newline added a source of
  its own.
- Publishing into a `debian::Pool` follows no symbolic link and waits on no
  named pipe. `Pool::publish` opens each `.deb` it is given only where its path
  holds a regular file, and refuses anything else as `DebianError::Io` naming
  the path. A build pipeline publishes from a directory its build sandbox wrote.
  A planted `x.deb` link there made the host copy a file of the sandbox's
  choosing into the pool, and a planted pipe hung the publish. Inside the pool,
  a link or a pipe where a package or an index copy belongs is replaced, and one
  where the index being merged into belongs fails the publish.
- Laying a tree down sets no mode by name. A chmod by name follows a symbolic
  link at the entry, so a process racing the tree between an entry's creation
  and its mode could have the mode applied to a file of its choosing.
  Extraction, the pre-configure overlay, the host-side writes into a provisioned
  root, and overlay layer creation set each mode through a descriptor for the
  entry they created. `CopyIn` applies the source tree's modes from inside the
  identity map, and removing a tree sets none.

### Added

- `Error::KeyQuotaExhausted`, reported when the calling user's kernel key quota
  leaves no room for the sandbox's session keyring, with the `EDQUOT` as its
  source, and `SetupStep::ReplaceSessionKeyring`, the step that replaces it.
- `SetupStep::AllocateTerminal` and `SetupStep::SendTerminal`, the steps a
  terminal launch's allocation now reports under.
- `LandlockScope`, `ParseLandlockScopeError`, `CageBuilder::landlock_scope`, and
  `RestrictionBuilder::landlock_scope`, which confine a command's signals or
  abstract-socket connections to the processes of its own Landlock domain. A
  sandbox takes none by default and needs one only where `pid_namespace(false)`
  or `Network::Host` exposes the host's processes. A scope nothing else bounds,
  a sandbox's there or any a restriction names, is refused at `build` with
  `ConfigError::LandlockScopeUnenforceable` on a kernel below Landlock ABI 6.
  Profile key `landlock-scope`; `fcage`: `--landlock-scope LIST`.
- `SeccompRules::errno_for`, which answers one syscall with an errno of its own
  ahead of the policy's actions. Profile: an `errno` table in
  `[hardening.seccomp]`; `fcage`: `--seccomp-errno SYSCALL=ERRNO`, which joins
  the seccomp policy the other flags or a profile set, and is refused beside the
  curated one.
- `SeccompRules::syscall`, which reads a syscall's number on the host
  architecture from its name, and `SeccompRules::errno`, which reads an errno
  from its name, in any letter case, or from its number. A profile's seccomp
  table and `fcage`'s seccomp flags read names the same way. `errno` refuses a
  value no failed syscall reports, outside 1 to 4095.
- `CageBuilder::mount` and `CageBuilder::mounts`, which add a `Mount` of either
  kind to the one mount sequence, so a sequence read back through `get_mounts`
  carries over to another builder whole.
- `RestrictionBuilder` reports its configuration through the getters
  `CageBuilder` has for the settings the two share: `get_command`, `get_args`,
  `get_envs`, `get_base_env`, `get_current_dir`, `get_stdin`, `get_stdout`,
  `get_stderr`, `get_stop_with_caller` and `get_rlimits`.
- `CageBuilder::get_landlock_fs`, `get_landlock_net`, `get_landlock_scope`,
  `get_seccomp` and `get_keep_capabilities`, which read a builder's hardening
  posture as the other getters read its settings. A consumer vetting a profile
  it did not write can read it whole, and extend its seccomp rules rather than
  replace them. `get_keep_capabilities` answers for both capability setters:
  `None` leaves the capabilities alone, and an empty list drops them all.
- `RestrictedProfile` implements `TryFrom<CageBuilder>`, which holds a builder
  to the restricted policy and returns `ConfigError::ProfileOperationForbidden`
  as a value. Deserializing a `RestrictedProfile` reports the same refusal
  through the serde format's own error.
- `ResolvedInputs::run_as`, the `Identity` the command switches to,
  `ResolvedInputs::no_new_privileges`, `ResolvedInputs::pid_namespace`, and
  `ResolvedInputs::hostname`, the name the command sees, the host's own where
  none is configured. A hardening posture that requests Landlock records
  `ResolvedHardening::Applied::landlock_abi`, the kernel's ABI its requests are
  narrowed to. A record previously read the same for two builds that differed
  in any of these.
  `Identity::get_uid`, `get_gid` and `get_groups` read the identity it reports,
  as they read `CageBuilder::get_run_as`.
- `ConfigError::OverlayOptionsTooLong`, refusing an overlay whose mount options
  exceed the 4095 bytes `mount(2)` passes on whole. The kernel cut a longer
  string short, and the remainder could mount a different work directory.
- `ConfigError::IdentityMapUnavailable::source`, the configured identity-map
  delegate's own error, which `source()` now returns.
- `RangeMapBlocker::NoNewPrivileges`, which `host::range_map_blocker` reports for
  a caller running under `no_new_privs`.
- `Error::KillHandle`, which `Running::kill_handle` returns where it cannot
  duplicate the handle's descriptors. It returned `Error::Signal`, though nothing
  was signalled.
- `ExitStatus::exited` and `ExitStatus::signaled`, which build the status a
  command would report, for a caller that reports an outcome of its own in the
  same convention.
- `ErrorChain`, which renders an error and every cause beneath it on one line,
  as `error: cause: cause`. `fcage` and the examples print every error through
  it.
- `NetStackBuilder::host_loopback_port`, which maps connections to the gateway
  address on one port onto host loopback, where `host_loopback(true)` maps every
  port. The two combine. `fcage`: `--netstack-host-port PORT`.
- `NetStackBuilder::publish`, which publishes a TCP port of the guest on a host
  address: `attach` listens there and carries each accepted connection to the
  guest. Published connections count against a budget of their own, 128 at
  once, so a peer holding them open cannot exhaust the guest's outbound
  connections. `NetStackHandle::published` reports the bound addresses,
  including a port the kernel chose for port 0. `NetStackError::PublishInvalid`
  refuses a publication at build, and `NetStackError::Publish` reports a
  listener that could not bind. The profile keys are `host-loopback-ports` and
  `[[publish]]` tables of `host` and `guest-port`. `fcage`: `--netstack-publish
  HOST GUEST_PORT`, which reports a kernel-chosen port on standard error and
  refuses a guest port of 0 as a usage error.
- `NetStack::forwards`, which answers whether the stack carries the guest's
  traffic to a destination: the forwarding policy every attachment applies,
  asked of one address.
- `provision::Remove::overlay_upper`, which removes the upper layer of an
  overlay root together with the work directory the library manages beside it,
  and leaves the publication lock alone. `provision::remove`, which the guide
  had named for this, leaves the work directory behind. `fcage`:
  `--remove-overlay-upper DIR`, which takes `--identity-map` as
  `--remove-rootfs` does.
- `ProvisionError::RemoveDestInvalid`, with which `provision::remove` and
  `Remove` refuse a destination that names no tree: an empty path, or one with
  no final component such as `.`. An empty path succeeded having removed
  nothing, and `.` was refused in a publication's words, "cannot publish a
  rootfs".
- `DebianBuilder::id_mapper` and `AlpineBuilder::id_mapper`, which supply the
  delegate that establishes a range identity map: for the preflight, for every
  sandbox the bootstrap's package scripts run in, and for the removal of a
  staged layer. A map only a site-specific delegate establishes could not be
  provisioned before.
- `Box<F>` implements `Fetch` for any transport `F`, and `Arc<M>` and `Box<M>`
  implement `IdMapper` for any delegate `M`, each forwarding every method. A
  transport or a delegate chosen at run time is passed as a `Box<dyn ..>`, and
  one delegate instance is named to several builders as an `Arc`.
- `DebianBuilder::source_date_epoch`, which gives every maintainer script
  `SOURCE_DATE_EPOCH`, so the accounts a bootstrap creates record the epoch's
  day in `/etc/shadow` rather than the day it ran. An epoch in the first day of
  1970 records no day, as `useradd` does; the zero `systemd-sysusers` writes for
  it is emptied once the scripts have run. A negative epoch is refused at
  `build`. `fcage`: `--debian-source-date-epoch EPOCH`, which refuses a negative
  epoch as a usage error.
- `AlpineBuilder::source_date_epoch`, which gives every install script
  `SOURCE_DATE_EPOCH` and dates the accounts a bootstrap creates by the epoch's
  day. busybox's `adduser` reads the clock whatever the environment says, so the
  days the run wrote into `/etc/shadow` and `/etc/shadow-` are rewritten once
  the scripts have run. An epoch in the first day of 1970 records no day, as
  `useradd` does. A negative epoch is refused at `build`. `fcage`:
  `--alpine-source-date-epoch EPOCH`, which refuses a negative epoch as a usage
  error.
- `debian::PlannedPackage::size` records the length of the `.deb`, written as
  `Size` in a plan document. Installing a plan holds each download to it.
- `DebianError::Cancelled`, which `Debian::observe(..).resolve()` and
  `.available()` return when the observer cancels. They stop at each mirror the
  release and index walks ask, and a bootstrap also stops before each dpkg wave.
- `debian::Priority::ALL`, every Debian priority band, most essential first.
- The Debian provisioner recognizes `loong64`: a `loongarch64` host maps to it,
  a foreign bootstrap's preflight looks for the `qemu-loongarch64` handler, and
  the root gets the `/lib64` link the architecture's loader lives under.
- `AlpineError::Ownership`, which fails an Alpine bootstrap whose entry could
  not be given the owner its package states.
- A Gentoo provision keeps the stage3's signed digest document beside the
  tarball in `cache_dir`. A resolution reads that copy before asking the
  archive, and verifies it at every use. A pinned build id then provisions from
  a populated cache after the archive has dropped the build, for as long as the
  key that signed the document is in force.

### Changed

- **Breaking.** irongall verifies OpenPGP signatures in place of `pgp`. It
  accepts keys of Ed25519, and of RSA from 2048 to 8192 bits, over SHA-2 and
  SHA-3 digests. A signature by an ECDSA or Ed448 key no longer verifies. A
  caller's keyring holding no other key is refused by `DebianBuilder::build`
  and `debian::RepositoryBuilder::build`. A signature naming such a key as its
  issuer is refused as one, naming the key.
- A signature dated more than 30 minutes after the host's clock is refused, and
  on a host whose clock reads before 1970 every signature is. A future-dated
  signature was accepted, and a clock before 1970 skipped the expiration checks.
- **Breaking.** A signature by a key that has since expired is refused, though it
  is dated within the key's lifetime. It was accepted, so `allow_stale_release`
  could resolve a historical archive state whose signing keys had all expired;
  apt refuses it. Installing a kept Debian plan verifies no release, and is
  unaffected. A Gentoo plan, a pinned stage3, and a cached binary package are
  verified at every use, and stop verifying once the key that signed them
  lapses.
- A certificate whose governing self-signature rests on SHA-1 and was made on
  or after 1 February 2023 verifies nothing. One made over SHA-1 before that
  date still grants what it states, as every SHA-1 self-signature did.
- Where a release carries several acceptable signatures, a Debian plan's
  `Signed-By` and `Signing-Key` record the first in the order the release
  carries them. They recorded the signature of the first certificate in the
  keyring that had made one. A plan for Debian 12 names its archive automatic
  signing key, where it named its stable release key.
- A `debian` build depends on 23 crates, counting this one, where it depended on
  163, and a `gentoo` build on 24: irongall has no dependencies of its own. Both
  decode gzip through `miniz_oxide` alone, where `pgp` had selected `flate2`'s
  zlib-rs backend. An `alpine` build depends on 23, where it depended on 52: it
  verifies an apk index's signature through irongall too, and no longer depends
  on `rsa` or `sha1`.
- **Breaking.** An Alpine signing key is read and verified by irongall, where
  the `rsa` crate read it. `alpine::KeySet::insert` refuses a key whose modulus
  is narrower than 2048 bits, the floor every RSA key the crate verifies with is
  held to, or whose exponent is even, and accepts one up to 8192 bits, where the
  ceiling was 4096. Every key Alpine and postmarketOS publish is 2048 or 4096
  bits. A key is read only as `abuild-keygen` writes it, an RSA
  `SubjectPublicKeyInfo` in a PEM `PUBLIC KEY` block.
- **Breaking.** A terminal launch allocates its pseudoterminal inside the
  sandbox, from the `/dev/ptmx` the command sees, rather than on the host before
  the fork. `ttyname` now names the terminal, so `tty`, `who`, and `GPG_TTY`
  work inside, and under a `run_as` identity the replica belongs to that
  identity. The allocation needs the managed `/dev` or a `devpts` instance the
  caller mounts: a terminal launch with `mount_dev(false)` or
  `managed_mounts(false)`, in a root that ships no `/dev/ptmx`, previously ran
  on a host pseudoterminal and now fails with `SetupStep::AllocateTerminal`. A
  restriction's terminal still comes from the host's `/dev/ptmx`.
- `Cage::spawn_pending`, `spawn_pending_with` and `spawn_pending_terminal`
  return once the command is at its gate, with every namespace and mount in
  place. A setup step that fails before the gate is reported by the pending
  launch rather than by `Pending::proceed`. `Pending::netns_pid` names a process
  that stays alive until the handle is consumed or dropped.
- `Running::wait` and its deadline forms return once the supervisor has exited,
  rather than as soon as the command's status arrives. With a PID namespace that
  is after the kernel has torn the namespace down.
- **Breaking.** A working directory, for a sandbox or a restriction, is held to
  the rule every configured absolute path is: a `..` component is refused at
  `build` with `ConfigError::WorkdirNotAbsolute`. Its message now reads "not a
  normal absolute path".
- **Breaking.** A seccomp policy that answers a syscall with errno 0, or with a
  number past 4095, is refused at `build` with `ConfigError::SeccompInvalid`.
  That covers a `SeccompAction::Errno` listed or default action and
  `SeccompRules::errno_for`. Zero made a syscall report a success it never
  performed, and the C library reads a larger number as the value the syscall
  returned.
- A profile naming `identity-map = "subordinate"` loads in a build without the
  `subid` feature, and `build` decides. A configured `id_mapper` that reports an
  allocation establishes it, and without one the build refuses it, naming the
  feature. It was refused as it loaded, so such a profile could not round-trip.
- **Breaking.** A Debian bootstrap, and a layered build's increment, keeps no
  record of its run. Once its last configure wave has run it removes
  `/var/log/dpkg.log`, `/var/log/alternatives.log`,
  `/var/cache/ldconfig/aux-cache`, and `/var/lib/dbus/machine-id`, and empties,
  in place, an `/etc/machine-id` a package wrote, keeping the owner and mode the
  package gave it. In a layered build's upper, a record the run deleted from the
  base stays deleted rather than reappearing from the base. A program that asks
  for the machine id in a sandbox, with no boot to generate one, now finds none
  until `systemd-machine-id-setup` or `dbus-uuidgen --ensure` runs in the root.
- **Breaking.** An Alpine bootstrap, and a layered build's increment, removes
  the `/etc/machine-id` its scripts generated once the last trigger has run.
  `dbus`'s service generates a fresh id from the missing file before it starts.
  A program that asks for the machine id in a sandbox now finds none until
  `dbus-uuidgen --ensure=/etc/machine-id` runs in the root.
- **Breaking.** A Debian bootstrap no longer writes its trust anchor over the
  `debian-archive-keyring` package's own file, where the package's next upgrade
  replaced a caller's keyring with Debian's. A keyring given with
  `DebianBuilder::keyring` is written to
  `/usr/share/keyrings/fcage-archive-keyring.gpg`, a path no package ships, and
  the root's `sources.list` names it. With the embedded keyring, `sources.list`
  names the package's `/usr/share/keyrings/debian-archive-keyring.gpg` where dpkg
  records the package as installed and owning that file, so the root follows
  the archive's key rotation; a root without it gets the embedded keyring at the
  `fcage-archive-keyring` path. An additional repository whose keyring would
  take either path is refused.
- **Breaking.** A Debian root carries no apt source, and no keyring, for a
  repository whose first mirror is a `file://` URL. A sandbox rooted at the tree
  does not see that host path, and a `file://` primary leaves no `sources.list`.
  A repository allowing a stale release writes `check-valid-until=no` into its
  source, so the root's apt accepts the release the bootstrap accepted. The
  guide shows how to make a local pool visible to the root's apt.
- **Breaking.** `DebianBuilder::build` and `debian::RepositoryBuilder::build`
  refuse a keyring named together with `trust_unsigned(true)`, with
  `DebianError::Config`. The keyring was ignored.
- **Breaking.** A Debian resolution ranks repositories as apt does by default. A
  release marked `NotAutomatic`, such as `experimental`, or `NotAutomatic` with
  `ButAutomaticUpgrades`, such as a backports suite, supplies a package only
  where no higher-ranked repository offers it. It supplied one wherever its
  version was higher. An `include` entry written `name/release`, in
  `fcage --debian-include` as well, installs the package from the repository
  configured with that suite, with the versioned dependencies it needs. `build`
  refuses an entry naming a suite no repository is configured with. The base
  system is seeded from the primary repository alone, and a layered build
  upgrades what its base holds only as apt would, never downgrading it.
- **Breaking.** `debian::DebianError::HashMismatch { path, .. }` is
  `DebianError::Digest { subject, expected, actual }`, the shape the Alpine and
  Gentoo errors use: `subject` is the URL the bytes were fetched from, or the
  path of a cached package. `Signature`, `Release`, and `Index` gain a
  `subject`, the URL of the release or of the index. A release that lists no
  index for a component is reported as `Release`, and an index that does not
  decompress as `Index` rather than `Io`, with the decoder's failure as its
  `source`. An index that expands past its stated length is reported apart from
  one that does not decode.
- **Breaking.** A host failure on the download path, in staging, writing,
  reading back, or publishing a download, and a package cache that cannot be
  created, are `ProvisionError::Io` in every layer. Gentoo reported both, and
  Debian and Alpine the download steps, as the layer's own `Io`.
- **Breaking.** No error's message repeats its cause. Each error type's
  `Display` says what failed and what it was operating on, and the cause
  underneath, an OS error or another of the library's errors such as the
  `ConfigError` inside `Error::Config`, is reached only through `source()`. A
  chain renderer such as anyhow's `{:#}` prints each layer once, where it printed
  the OS error two or three times. A consumer that prints an error with `{}` now
  prints its outermost layer alone, and renders the chain to keep the cause:
  through `ErrorChain`, or its own error-reporting crate.
- **Breaking.** `alpine::KeySet::insert` reports a key that is not a usable RSA
  public key as `AlpineError::Config`, naming the key once, rather than as
  `AlpineError::Signature`. `AlpineError::Container` gains `source`, the failed
  read where a container could not be read, which its reason no longer repeats.
- **Breaking.** `DebianBuilder::fetcher`, `AlpineBuilder::fetcher` and
  `GentooBuilder::fetcher` take the transport by value, as `impl Fetch +
  'static`, rather than as a `Box<dyn Fetch>`: pass the transport itself, or a
  `Box` of one chosen at run time. `Debian` and `DebianBuilder` no longer carry
  a lifetime parameter, and `debian::Observed` carries one, as Alpine's and
  Gentoo's do.
- **Breaking.** `Export`, `CopyIn` and `Remove` name the identity map and its
  delegate as `CageBuilder` does: `map` is now `identity_map`, and `mapper` is
  now `id_mapper`, which takes the delegate by value, as `impl IdMapper +
  'static`, and keeps it. Pass the mapper itself, cloned or shared through an
  `Arc` for each builder that needs it. `CopyIn` and `Remove` no longer carry a
  lifetime parameter. `BuildLayer`, which keeps the delegate it was staged with,
  is no longer `UnwindSafe` or `RefUnwindSafe`.
- **Breaking.** `debian::Available` and `alpine::Available` are one type,
  `provision::Available`, which `Debian::available` and `Alpine::available`
  return. Gentoo's type of that name, the stage3 variants a pointer document
  publishes, is `gentoo::Variants`, and `Gentoo::available` and
  `gentoo::Observed::available` are `variants`. `Variants::names` replaces
  `Available::variants`.
- **Breaking.** `debian::build_depend_names` takes the architecture the root is
  built for, and evaluates each alternative's architecture restriction against
  it: literal names, `any`, `<os>-any`, and `any-<cpu>`. It takes each
  alternative that applies, in order, up to the first that no build profile
  restricts, so its answer covers every profile selection. The restrictions were
  ignored, so a control file with a `[hurd-any]` dependency failed to resolve. A
  comment line in `debian/control` is skipped rather than read as a field.
- **Breaking.** The Gentoo plan document is `ferroday-cage-gentoo-plan 2`.
  `gentoo::PlannedPackage` gains `slot`, `use_flags`, `iuse`, `rdepend`,
  `pdepend` and `build_time`, which the document records as `Slot`, `Use`,
  `Iuse`, `Rdepend`, `Pdepend` and `Build-Time`. A version 1 document is
  refused for its format; resolve it again. A merged package's `BINPKGMD5` is
  the container's own MD5 rather than the index's.
- **Breaking.** An archive coordinate holding a character a URL path cannot
  carry as written, such as `%`, `?`, `#`, or one outside ASCII, is refused at
  `build`. That covers a Debian or Alpine suite, release, component or
  architecture, a pool's coordinates, and a Gentoo architecture, build id or
  binhost. Such a value passed the builder and then failed every fetch, or
  reached the server decoded as something else.
- **Breaking.** `ConfigError::OverlayUpperIsRoot` is
  `ConfigError::OverlayLayerIsRoot`, which names the layer, so a work directory
  at `/` is no longer reported as an upper. It also covers a layer path ending
  in `..`.
- **Breaking.** `ConfigError::EmbeddedNul` and `ConfigError::HostnameInvalid`
  are struct variants naming the value they refuse, and
  `ConfigError::MountFlagsInvalid` names the raw mount's target. A NUL in an
  environment variable's name is `EnvNameInvalid`, and a NUL in the hostname is
  `HostnameInvalid`.
- **Breaking.** `Error::NestedUsernsBudgetExhausted` is
  `Error::NamespaceLimitReached`, with a `step` naming the creation the kernel
  refused. It reports `ENOSPC` from creating the sandbox's own namespaces as
  well as the command's nested ones. It names the limits it can stand for: a
  `user.max_*_namespaces` count, or the nesting depth of user and PID
  namespaces. It and `Error::TerminalsExhausted` carry the kernel's error as
  `source`, returned from `Error::source`. Match them with `{ .. }`.
- **Breaking.** The struct variants of `ResolvedRoot`, `ResolvedIdentity`,
  `ResolvedHardening`, `ResolvedMount`, and both `UnheldReason`s are
  `#[non_exhaustive]`, as every other struct variant is. A pattern naming their
  fields needs `..`, and they cannot be constructed outside the crate.
  `ResolvedHardening::Applied` gains `landlock_scope`.
- **Breaking.** `RangeMapBlocker::HelperCannotMapRoot` is removed, and
  `host::range_map_blocker` no longer reports a `newuidmap` whose file
  capabilities lack `CAP_SETFCAP`. Match on the remaining variants.
- **Breaking.** `fcage --no-base-env` no longer passes the host's `TERM`, so the
  command gets only the variables the run names. Pass it with `--setenv` where
  the command needs it.
- **Breaking.** A plan given beside a setting that shapes a resolution is
  refused. `GentooBuilder::build` refuses a `plan` given with `install` atoms or
  `prefer_use` preferences, with `GentooError::Config`, as the Debian and Alpine
  builders refuse theirs; the plan superseded both in silence. `fcage` refuses
  each such pair as a usage error: `--debian-plan` beside `--debian-include`,
  `--debian-exclude`, `--debian-base-priority` or `--debian-pin`,
  `--alpine-plan` beside `--alpine-include`, `--alpine-exclude` or
  `--alpine-pin`, and `--gentoo-plan` beside `--gentoo-install` or
  `--gentoo-prefer-use`. The Debian and Alpine pairs failed at `build`, exiting
  125.
- `fcage` refuses an `https://` mirror on every mirror flag, as a usage error,
  since it fetches over `http://` and `file://` only.
- An Alpine or Gentoo fetch failure names the bootstrap it stopped, as a Debian
  one does: `the Alpine bootstrap could not fetch a resource`, with the fetch's
  own error beneath it. A Gentoo host failure reads `a Gentoo bootstrap step
  failed while ...`, as Debian's and Alpine's do, rather than repeating
  `ProvisionError::Io`'s words.
- Extraction resolves a symbolic link in the tree as the root filesystem does:
  an absolute link re-anchors at the destination, so `var/run -> /run` carries
  an entry beneath it to the root's own `run/`, and the pre-configure overlay
  merges through such a link rather than replacing it. A link naming a path the
  root does not hold no longer reads as an escape: an entry beneath it is
  refused with `ProvisionError::EntryRefused`. Nothing is written outside the
  destination either way, and an entry whose own path is absolute or contains
  `..` is still `EntryUnsafe`.
- `CageBuilder::get_resolv_conf` also answers `false` where a mount of the
  caller's claims `/etc/resolv.conf`: one at the path, or a host tree bound or
  moved over a directory above it. Those mounts replace the library's bind, and
  the getter now says so.
- An export leaves out the extended attributes the host assigns rather than the
  tree carries: security-module labels (`security.selinux`, `security.SMACK64*`,
  `security.apparmor`), integrity measurements (`security.ima`, `security.evm`),
  and overlayfs bookkeeping (`user.overlay.*`, `trusted.overlay.*`). An archive
  of one tree is then the same from any host.
- An overlay layer path may hold a `:`, which is escaped in the mount options. A
  `,` is still refused with `ConfigError::OverlayPathInvalid`.
- A Landlock rule the kernel refuses at launch, such as a grant on a path the
  sandbox does not have, is reported with the grant it came from in
  `Error::Setup`'s detail, as a failed mount or resource limit is.
- An Alpine install script runs with exactly the environment `apk` gives one:
  `PATH`, `APK_SCRIPT` and `APK_PACKAGE`, plus `SOURCE_DATE_EPOCH` where one is
  set. It also received `HOME=/root`.
- An Alpine `include` or `exclude` naming a repository tag, such as
  `busybox@edge`, is refused at `build`. Repository tags are not supported, and
  such a name failed the resolution as a package nothing offers.
- A Debian bootstrap and a layered build replace `start-stop-daemon` with a
  stand-in that starts nothing while packages configure, as debootstrap does,
  and restore it afterwards. A maintainer script that starts its daemon
  directly no longer runs it during the build.
- `DebianBuilder::build` and `debian::RepositoryBuilder::build` parse a caller's
  keyring and refuse one holding no key whose signatures can be verified, such
  as one of DSA keys alone, with `DebianError::Config`. A bad keyring failed
  only after the first release had been fetched. A certificate the verifier
  cannot read, such as a version 3 or 5 key or an exported secret key, is passed
  over, as `gpgv` passes it over, and a refusal names the first one passed over.
  A keyring whose packet framing is damaged is refused whole.
- A signature by a revoked certificate is refused with the revocation and the
  key named. The certificate was dropped as the keyring was read, so the refusal
  said only that no key in the keyring had made a signature. A caller's keyring
  whose every certificate is revoked passes `build`, and the first verification
  refuses it.
- `DebianBuilder::build` refuses `extract_only` alongside `base_layer`.
  `stage_layer` configured the increment regardless, so the setting was ignored.
- `provision::file_url` percent-encodes every byte outside the unreserved set
  and `/`, so a path holding a space, a newline, or a non-UTF-8 byte names one
  URL, and the bundled fetcher decodes it back. It no longer fails for a
  non-UTF-8 path.
- A plan document's numbers are read only as the writer spells them: digits,
  with no leading zero, and a sign only where the field can be negative. A
  `Size` of `+5` or `0010`, a `-0`, or an archive or index stanza numbered
  `+1`, is refused rather than read and written back differently.
- The guide's recipe for a reproducible provenance record declares the procfs a
  container needs, and the doctests run it. As written it failed `build`.
- **Breaking.** `CertificateHorizon::expires` is a `gentoo::Expiry`: a date,
  `Expiry::Never` where nothing bounds the certificate, or `Expiry::Unknown`
  where no date of it can be established. A certificate whose self-signatures
  this crate cannot verify, as for Gentoo's 2004 DSA-1024 release key, reports
  `Expiry::Unknown` and no user id, where it reported both.
  `fcage --gentoo-keyring-horizon` prints `unknown` for such a certificate.

### Fixed

- A foreign-architecture bootstrap's preflight reads `binfmt_misc`'s host-wide
  switch, and refuses a host where `/proc/sys/fs/binfmt_misc/status` reads
  `disabled`, before anything is downloaded. Where `binfmt_misc` is not mounted,
  as in a container that never mounted it, the preflight lets the bootstrap
  proceed rather than refusing it: the kernel holds the host's registrations
  either way, and a missing handler fails the first foreign binary with
  `ENOEXEC`.
- A launch no longer fails now and then with `SetupStep::OpenMountTarget` and
  `EAGAIN` when a rename or a mount elsewhere on the host races the lookup of a
  mount target reached through a `..` symbolic link, such as `etc/resolv.conf ->
  ../run/systemd/resolve/stub-resolv.conf`. The kernel's request to retry such a
  lookup is honored wherever the crate resolves a path inside a tree.
- Without a PID namespace, and under every restriction, the launch stage that
  supervises the command from outside the sandbox ignores signals as a PID
  namespace's init does. It keeps only `SIGCHLD` and the signals that report a
  fault. A `^C`, a hangup, or a shell's `kill %1` sent to the caller's process
  group ended it. The command's outcome was then lost, and a command in a
  session of its own ran on unsupervised, past `stop_with_caller`. The command
  still starts with every signal at its default, and `SIGKILL` still ends the
  launch stage.
- Every process the library forks starts with every signal blocked, and the
  caller's signal mask is restored as soon as the fork returns. A signal handler
  the caller installed could run in a forked child before the child had reset
  its dispositions.
- A launch that is torn down signals and reaps its launch stage through a pidfd
  taken at the fork. In an application that reaps child processes of its own,
  the launch's `SIGKILL` could reach an unrelated process that had reused the
  stage's pid.
- A Landlock grant on a file or a device node, such as `--landlock-ro
  /etc/hostname` or `--landlock-rw /dev/null`, no longer fails every launch with
  `EINVAL`. The grant is narrowed to the rights that act on a file, which are
  the only ones the kernel accepts there.
- A seccomp policy naming a syscall number below zero, or at or above
  `0x4000_0000`, is refused at `build` with `ConfigError::SeccompInvalid`. A
  number past 32 bits panicked inside `build`.
- A range identity map the bundled delegates cannot write is refused at `build`
  rather than failing every launch with `EPERM`. `DirectMapper` refuses a uid map
  naming outside uid 0 without `CAP_SETFCAP`. `SubidMapper` refuses any map on a
  host whose shadow helpers cannot establish one: a helper missing from `PATH`
  or without its setuid bit or file capability, a symbolic-link `/etc/subuid` or
  `/etc/subgid`, or a caller under `no_new_privs`. The Debian and Alpine
  provisioners' preflight refuses the same before it downloads anything.
- A subordinate allocation read from `/etc/subuid` and `/etc/subgid` takes in
  every entry under the caller's user name or uid, as `newuidmap` honours them.
  It took only the entries under whichever of the two matched first.
  `IdentityMap::Subordinate` maps the whole allocation, and an outside id two
  entries grant is mapped once.
- A run-as identity under a range map whose gid map is the caller's own gid
  alone now launches. `newgidmap` denies `setgroups` when it writes such a map,
  so the launch failed at `SetupStep::SetGroups`. The command keeps the group
  list it inherited, as under the single-identity map, and a run-as group list
  under such a map is refused at `build` with
  `ConfigError::RunAsGroupsWithSingleMap`.
- An export, a copy in, or a removal given a malformed range identity map, or a
  delegate that resolves one, refuses it by name, as `build` does. It reached
  the kernel and failed with `EINVAL` at the write.
- A file bind onto a path an overlay's upper had deleted, or that lies in a
  directory the upper made opaque, no longer leaves an empty file in the upper
  after the run. The target was judged present because a lower held it, so the
  empty file the launch created was never removed, and it hid the deletion. A
  target created over a deletion has the deletion restored.
- A file a launch creates in the root as a file bind's target, such as a
  host-network sandbox's `/etc/resolv.conf`, is removed only once the sandbox is
  gone. Even then it is removed only while the name still holds that file.
  Dropping a `Running` while the sandbox ran unmounted the sandbox's bind; the
  file now stays in the root instead. Two sandboxes on one root that bind onto
  the same such target no longer unmount each other's bind.
- With host networking, a bind of a host directory over `/etc` no longer
  receives an empty `resolv.conf` from the launch, and a read-only one no longer
  fails the launch with `EROFS`. The managed bind yields to such a bind as it
  does to a mount at `/etc/resolv.conf` itself.
- A refused build leaves no overlay upper or work directory behind. They are
  created once the rest of the configuration is accepted, and removed again when
  the overlay itself is refused.
- A command of `.` or `..` under `path_lookup` is refused at build as the
  relative path it is, rather than failing at launch with `EACCES`.
- A restriction's refusal of a bare command name no longer suggests path
  lookup, which a restriction does not offer. `ConfigError::CommandNotAbsolute`
  carries `lookup_offered`, which is `false` for a restriction.
- `build` judges the procfs a nested user namespace needs as the launch uses it.
  A raw remount or propagation change at `/proc` no longer makes it refuse the
  profile with `NestedUsernsNeedsProcfs`, since neither mounts anything over the
  procfs. A raw move is read as `mount(2)` reads it. A procfs serves only where
  it is the writable root of one, which the nested identity map is written
  through. A read-only procfs, or a bind or move of anything else, such as
  `/proc/sys`, is refused rather than failing at launch.
- A raw mount whose flags carry the legacy `MS_MGC_VAL` magic number is read as
  `mount(2)` reads it, with the magic discarded. Its bits overlap `MS_PRIVATE`
  and `MS_SLAVE`, so `build` took such a mount for a propagation change. A
  procfs mounted that way failed the procfs requirement, and a mount at
  `/etc/resolv.conf` did not replace the managed bind.
- Waiting on a sandbox without a PID namespace no longer spins at full CPU while
  a process the command left behind holds its captured output open. The wait
  watched the exited command's pidfd in place of each finished channel, and a
  pidfd reports a hangup once its process is reaped.
- `Relay::run`, and so `fcage --terminal`, honors the `Escalation` deadline and
  the relayed signals until the command's exit is collected. End-of-file on the
  sandbox's terminal ended the session's supervision, so a command that closed
  its standard streams outlived `--timeout` and ignored `SIGINT` and `SIGTERM`
  until it exited on its own. The caller's terminal is restored as soon as the
  relaying ends, before that wait.
- A terminal session ends when its command does, once what the terminal still
  held is delivered. Without a PID namespace, and under every restriction, a
  process the command left behind could hold the terminal open. The session, and
  `fcage --terminal --timeout`, then ran on past a timeout, a kill, or an
  interrupt. What such a process writes after the command exits is not relayed.
- A terminal relay started in the background, `fcage --terminal ... &`, no
  longer puts the shell's terminal into raw mode. Raw mode is entered only while
  the relaying process is in the terminal's foreground process group, at the
  start and on each `SIGCONT`, so `fg` enters it and `bg` does not.
- `relay::restore_terminal`, and the panic hook `install_panic_restore`
  installs, restore only a terminal whose raw session is in force, with the
  settings that session found, and only while the process is in that terminal's
  foreground. The hook rewrote the first session's terminal, discarding its
  type-ahead, at any later panic in the process. It now also reaches a session
  relayed on another terminal.
- The network stack no longer spins at full CPU when a UDP reply cannot be
  delivered to the guest: a host socket is waited on only while the guest's side
  has room for its reply. TCP and UDP are carried only from the guest's own
  address, and a frame from any other source is dropped, since nothing sent back
  to it can be delivered.
- The network stack no longer answers IPv6 neighbor solicitations for addresses
  on the guest's subnet other than the gateway, as it already withheld ARP and
  ICMP echo for them. A connection to such an address now fails silently, as the
  guide describes, rather than with a reset. A request behind a hop-by-hop
  options header is held to the same rule, and TCP and UDP behind one are
  carried like any other.
- `NetStackBuilder::build` refuses an interface name holding a vertical tab or
  the byte `0xA0`, which the kernel refuses, rather than failing at `attach` as
  `TapCreate`.
- `fcage --netstack` binds the host's `resolv.conf` only when it names a
  nameserver the stack forwards to. A link-local resolver, such as AWS's
  `169.254.169.253`, was counted as reachable and bound into a sandbox that
  could not reach it. A host directory bound over `/etc` replaces the composed
  bind, as it replaces the library's own.
- `fcage` no longer panics, exiting 101, when the reader of its standard output
  or standard error goes away. Output that is the run's purpose, `--help`,
  `--version` and the Gentoo listings, exits 141, as a writer to a closed pipe
  does. A warning before a launch, or a provisioning run's progress, stops the
  work at its next clean point and exits 141, so a bootstrap piped into `head`
  stops. A diagnostic of a failure keeps the failure's exit code. A `--terminal`
  session whose output reader goes away exits 141 rather than 125.
- `fcage` checks a launch's profile, network-stack configuration and standard
  streams before it provisions the root. A mistake in any of them was reported
  only after a bootstrap, and a refused run now provisions nothing.
- `fcage --export-rootfs` and `--export-to` refuse a value spelled as another
  flag, as every other flag does. `--export-to --clamp-mtime=0` wrote an archive
  named `--clamp-mtime=0`, without the clamp, and exited 0.
- A provision-and-exit `fcage` run no longer refuses a flag's value that looks
  like a flag, such as `--rootfs --mydir`, as a launch flag.
- `fcage --remove-rootfs` and `--remove-overlay-upper` refuse, as usage errors,
  an empty destination, which removed nothing and exited 0, and a path with no
  final component such as `.`. `--gentoo-installed` refuses an empty root, which
  it read as a root with nothing installed.
- `fcage` no longer suggests a joined `--flag=VALUE` form for `--bind`,
  `--ro-bind`, or `--setenv`, which take two values and have none.
- `fcage --timeout` and `--kill-after` refuse a number of seconds too small to
  be a nanosecond, which rounded to no time at all.
- `fcage --help` states what `--restrict` requires, that `--restricted-profile`
  refuses an overlay root, and that `--path-lookup` relaxes the absolute-command
  rule. It names `--debian-include`'s `NAME/RELEASE` form, and its synopsis
  lists the Gentoo listing modes.
- A layered build no longer hides the links its base holds to directories. A
  package shipping `lib64/` or `sbin/` over a merged-usr base, as the Gentoo
  binhost's lvm2 does over a stage3, made real directories in the upper that hid
  the base's `lib64 -> usr/lib64` and `sbin -> usr/bin`, and the merged root
  lost its dynamic loader. Every entry an increment extracts, and every file the
  layer writes into the upper, is placed where the mounted overlay would place
  it, in all three layers and in the pre-configure overlay. A Debian increment
  lays no merged-usr links of its own, since the base decides the layout. An
  entry that is not a directory is refused over a directory the base holds, and
  one beneath a base directory the calling user cannot search fails naming the
  entry.
- A base directory a layered build writes beneath arrives in the upper with the
  base's owner, group and extended attributes, as the overlay's own copy-up
  carries it. Its POSIX access control lists are among them. It arrived owned by
  the calling user, with no attributes. Under the single-identity map an owner
  other than the caller's cannot be represented, and the directory arrives owned
  by root.
- A layered build's `stage_layer`, in all three layers, removes the overlay
  upper on failure only where the call created it. An upper that already
  existed is the caller's and stays, holding whatever the failed call wrote into
  it. Any failure removed it, and the earlier increments it held.
- A layered Gentoo build reads the base's package database as the overlay shows
  it. An entry the upper whites out, or hides under an opaque directory, no
  longer counts as installed, and an entry a command in the sandbox changed one
  file of is read from both layers, the changed file from the upper and the rest
  from the base. It was read from the upper alone and refused for carrying no
  `SLOT`.
- `CopyIn` lays a source's `bin/`, `sbin/`, `lib/` and `lib64/` into a
  merged-usr root through the root's aliases, resolving each from the root as
  the sandbox would, and leaves the owner, mode, and modification time of a
  directory the root already has as they are. It failed on every merged-usr
  root, and a source staged under umask 077 left the root's `/etc` at `0700`. A
  file or dangling link at a directory's name is replaced, as `overlay_tree` and
  the extractor replace it. So is an empty directory at the name of a file, a
  link, or a named pipe, while a directory holding anything still fails the
  copy.
- `CopyIn` follows a symbolic link at the source path itself, as it does at any
  other component of the caller's path. The pre-check followed it and the walk
  then refused it.
- An export fails with `ProvisionError::SourceChanged`, naming the file, when a
  file grows or shrinks while it is read, as `CopyIn` does. It archived the file
  cut or zero-padded and succeeded.
- An export and a `CopyIn` no longer hang when a named pipe takes a regular
  file's place between the walk inspecting the name and opening it, and neither
  reads another file under the first one's metadata. A copy reports it as
  `ProvisionError::SourceChanged`, and an export fails naming the step.
- An export sorts each directory in memory set aside before it starts, so a
  directory of a hundred thousand entries exports in under a second rather than
  minutes. A tree whose open directories together hold more entries than that
  memory, several hundred thousand, fails the export rather than being written
  out of order.
- `Export` writes an owner or group id larger than 2097151 in a pax record, as
  GNU tar does, rather than failing the export. The header's own field holds
  2097151, so a reader that ignores pax records does not take the entry for
  root's.
- Two threads exporting to the same path with `Export::write_to_path` each
  publish a complete archive. They shared a staging file name, so one could
  publish the other's archive while it was still being written.
- Removing a tree no longer recurses. `provision::remove`, `Remove`, `ensure`'s
  staging cleanup, and a `BuildLayer`'s disposal walk the tree iteratively with
  a few descriptors at any depth. A tree a sandbox nested deeply could abort the
  host process on a stack overflow, from `BuildLayer`'s drop, or fail with too
  many open files and stay unremovable.
- `provision::remove` and `Remove` hold the publication lock while they run, and
  `ensure` checks after taking the lock that the lock file it holds is still the
  one at the path. A removal running beside a publication of the same
  destination could let two provisioners run at once.
- `provision::ensure` removes its staging tree when the tree cannot be synced or
  published, as it does when the provisioner fails. Its final rename no longer
  replaces an empty directory another process made at the destination after the
  check: the publication fails and leaves that directory in place.
- The Debian package pool's publish lock is close-on-exec, so a process spawned
  during a publish no longer keeps the pool locked after the publish returns.
  The export's internal duplicate of its frame stream is close-on-exec as well.
- A provisioner's host-side read of a file inside a tree no longer waits on a
  named pipe left at that path, or holds a file a script made arbitrarily large.
  Nothing but a regular file is opened, and each read refuses a file past a
  ceiling suited to what it reads, so `truncate -s 1T /etc/shadow` in a
  maintainer script fails the step rather than exhausting the host's memory.
- A Debian or Gentoo cache entry that does not verify is downloaded again in the
  same run, as an Alpine one already was. A corrupt `.deb` the batched prefetch
  did not deliver was kept, and every later run failed extracting it; a Gentoo
  stage3 or binary package failed the run.
- A write the package cache refuses while a download arrives, such as on a full
  disk, is reported as `ProvisionError::Io` naming the staging file, and stops
  the mirror walk. It was reported as the mirror's failure, so each mirror in
  turn downloaded as much as fitted and the last was blamed. A batched download
  stops at the same failure.
- A `DebianObserver` or `AlpineObserver` bound with `observe` stops a
  provisioning run when its `cancelled` answers true. A Debian run consulted only
  the `Provision` observer, and an Alpine one only for a layered build. A Debian
  or Alpine run asks while a package downloads, not only between packages, as a
  Gentoo run already did for its tarball. A batch of downloads fetched at once
  still stops at the batch's end.
- `DebianEvent::Downloading` counts the packages being downloaded rather than the
  plan's, as `AlpineEvent::Downloading` does.
- A Debian repository whose release declares `Acquire-By-Hash` is read from a
  mirror or a proxy that serves only the named index files, as apt reads it. An
  index the by-hash path does not serve is asked for by name, and one served
  there with the wrong digest is still refused.
- `Debian::stage_layer` lays the pre-configure overlay into an increment that
  installs nothing, as it does into any other.
- A Debian or Alpine pin holding a version two repositories offer over different
  bytes selects the repository recording the pinned bytes. Debian took the
  earlier repository's copy and Alpine the later one's, and refused the pin
  where that copy was a rebuild.
- Alpine versions compare as apk 3 compares them where a suffix carries no
  number: `1.0_p` orders below `1.0_p0`, rather than equal to it. This affects
  which of two repositories' records is selected, `=` constraints, and pins.
- An Alpine plan whose package states an architecture other than the plan's or
  `noarch`, or a control identity that is not a `Q1` digest, is refused when the
  document is read and at `build`. The architecture was written verbatim into
  the root's installed database.
- An Alpine plan naming one package twice is refused at `build`, as a pin naming
  one twice already was. Installing it wrote two installed records for the
  package and ran its scripts twice.
- An Alpine root built under a range identity map gives each entry the owner its
  package states, as apk does. The archive's user and group names are looked up
  in the root's own `/etc/passwd` and `/etc/group` after the package's
  pre-install, with the archive's ids where the root has no such account. The
  installed database records the ids given. `dbus-daemon-launch-helper`, which
  is setuid and `root:messagebus`, arrived owned by root, so the bus could not
  run it. Under the single-identity map, and in an extract-only root, every
  entry is owned by root, and the database now records that rather than the
  archive's ids.
- An Alpine package an `install_if` brings in is installed after the packages
  its condition names, as apk orders it.
- Where two Alpine packages built from one source package ship the same path,
  the one installed later takes it, whatever their `replaces` fields say, as apk
  decides it. A `replaces` priority on the earlier one kept the file.
- A layered Alpine build finds a base package's archived trigger script by its
  whole name. A package whose name and version began another's, such as `a` at
  `1` and `a-1.5`, could be handed the other's script.
- An Alpine container segment past its compressed-size ceiling stops the read
  once the ceiling is crossed, rather than once the gzip member ends.
- Gentoo atoms follow portage and the package manager specification. A
  `=cat/pkg-1.2*` atom matches only at a version-part boundary, so
  `=dev-lang/python-3.1*` no longer admits 3.12. A package name may not contain
  `.`, a slot may not begin with `-`, `.` or `+`, and a USE flag must begin with
  a letter or digit. `cat/pkg::repo` is refused as a repository dependency
  rather than as a malformed slot.
- Gentoo resolution honors the blockers that packages already in the root
  state, refusing a build one of them blocks as portage does.
  `GentooEvent::Conflict` gains `stated_in_root`. A root whose database holds a
  runtime dependency class that does not parse is refused by
  `gentoo::installed`.
- A Gentoo any-of dependency is taken as portage takes it. An alternative that
  lists several packages together, such as `virtual/zlib`'s zlib-ng with
  minizip-ng, is satisfied only by all of them, rather than by any one. An
  alternative that would take a slot the root or the resolution already holds
  gives way to the next, rather than refusing the group.
- Replaying a Gentoo plan holds it to the root it installs into. A package the
  root already has at the planned version is skipped. The rest are verified,
  and their signed metadata is checked for an occupied slot and for blockers
  either way, before anything is merged. A plan replayed over a newer stage3
  registered two versions of one package in one slot.
- A Gentoo merge continues the merge ordinal from the greater of the root's
  counter file and every ordinal its package database records, as portage does.
  A removed or rolled-back counter file reissued an ordinal. A root whose
  counter cannot take another ordinal is refused before anything is merged,
  rather than panicking or wrapping.
- A Gentoo binary package holding a member twice, or two image or metadata
  archives, is refused. So is one whose metadata archive inflates past 16 MiB,
  whichever of its entries hold the bytes. A symbolic link whose target is not
  UTF-8 is refused rather than recorded with the target altered.
- A Gentoo binary package that is cut short, or that ships a path its database
  entry cannot record, is reported as `GentooError::Container` naming the
  package. It was reported as a host I/O failure, or as the root's database
  being unreadable.
- A mirror that redirects to an `https://` URL, which the bundled client cannot
  follow, is a mirror that could not serve the request, so a walk over several
  mirrors asks the next one. It ended the walk as a malformed URL. The refusal
  names the remedy without naming one layer's builder.
- A `Tarball` is read to the end of its stream, past the archive's
  end-of-archive marker, so a compressed stream's final integrity check is
  compared, and a zstd frame's content checksum is compared as each frame ends.
  A damaged final block was extracted as though it were sound. More than a
  mebibyte after the marker is refused.
- A tar member in one of GNU's pax sparse formats, 0.0, 0.1 or 1.0, is refused
  with `ProvisionError::EntryUnsupported`, as an old-format sparse member
  already was. Such a member's header claims a regular file, and it was
  extracted as its packed data, or as a `GNUSparseFile.*` directory with the
  real path missing.
- A tar archive is refused as malformed where a pax header or a GNU long name is
  followed by the end-of-archive marker, with no entry for it to describe. One
  ending without the marker already was.
- A malformed archive is reported for what is wrong with it. A corrupt first
  header, or a first entry the reader refuses, is `ProvisionError::Archive` with
  the reason, rather than `FormatUnrecognized`, whose message no longer says the
  compression went unrecognized. An empty hardlink target, or a NUL byte in a
  symbolic link's target, is `EntryRefused` rather than `EntryUnsafe`, which
  asserts an escape attempt.
- The bundled HTTP client reads a response's framing to its grammar: a
  `Content-Length` or chunk size with a sign is refused, `Transfer-Encoding` is
  read as a list in which only one `chunked` is accepted, and a folded header
  line continues the field before it rather than starting a new one. The tar
  reader refuses a pax number with a sign.
- The bundled HTTP client keeps a connection after a refusal whose page is
  framed and small, such as a 404, as it already did after a redirect. Falling
  back to another index encoding on one mirror no longer opens a new connection.
  A server may answer `408 Request Timeout` as it closes an idle connection. On a
  reused connection the request is then retried once on a fresh one, where the
  mirror was reported as failed.
- `HttpFetch::timeouts` takes a zero timeout as none, for connecting or for each
  read, where it failed every connection. Every step is also held to the
  fetch's `request_timeout`, which now bounds a fetch's total time.
- `HttpFetch::fetch_all` no longer panics when the host refuses to start a
  worker thread, as a task limit does. It fetches with the workers that started,
  and on the calling thread where none did.
- An xz block that chains more than one filter before LZMA2 decodes. Since
  0.4.2 such a block was refused. `xz` writes at most one such filter, so no
  archive it produced was affected.

### Internal

- `mechanism::resolve::openat2` is the one `openat2` call, retrying a raced walk
  for every caller, the post-fork stages included, up to 64 times.
  `provision::containment::open_dir` is built on it, and `open_dir_path` is its
  allocation-free form for the copy-in child.
- `mechanism::frame::send_with_fd` and `recv_with_fd` pass a descriptor over a
  socket for every caller that does: the supervisor's pidfd, the network stack's
  tap, and a terminal launch's primary.
- `mechanism::frame` holds the rest of the helper children's wire as well:
  `write_whole` for a file that takes its content in one write, `retry_on_intr!`
  for every single interrupted call, and `encode_record`, `decode_record` and
  `read_record` for the outcome record every helper child sends.
  `frame::read_full_or_short` fills a buffer and reports how much arrived, and
  `read_full_or_eof` is built on it. `idmap::single_identity_lines` formats the
  single-identity map's two lines before a fork. A short identity-map write in a
  sandbox stage reports `EMSGSIZE`, as the host side already did.
- `mechanism::has_exited` and `mechanism::await_exit` ask whether a process has
  exited, or wait until it has, through its pidfd, for any process rather than
  only a child of the caller's. The placeholder guard and every failed launch
  ask them.
- Every range identity map passes through `idmap::resolve_delegate`, which takes
  the configured delegate, whose refusal is final, or the bundled chain, and
  validates the request and the delegate's answer: a build, an export, a copy
  in, a map-assisted removal, and the Debian and Alpine preflights, which ask it
  through `idmap::establishable`. `host::helper_blocker` is the one answer to
  whether the shadow helpers can establish a map, which `SubidMapper::resolve`
  and `host::range_map_blocker` both ask. `idmap::is_own_gid_alone` is the one
  reading of a gid map no group list can be set under.
- `ErrorChain` is the one walk of an error's causes, recorded in the idiom
  census, and every place the library turns one of its own errors into a text
  reason renders it through `ErrorChain`.
- `path::parent_of` names the directory a path's final component is in, `.` for
  a bare name. A publication and its lock, a removal, the staging file, a cache
  entry, the export, an overlay layer, and a build layer's upper ask it. The
  idiom census records it.
- The host side's reading and writing of a tree is `provision::containment` and
  `provision::rooted`. `containment::create_dirs` creates a chain of missing
  directories for the extractor and `Rooted` alike, and `containment::copy_up`
  is the layered walk both take over a base. `containment::is_whiteout` and
  `is_opaque` are the one definition each of the overlay's markers, which the
  launch's placeholder checks, the layered walk, the Gentoo database view and
  both bootstraps ask. `containment::open_typed_file` opens a file a walk just
  inspected for `Rooted`, the export child and `CopyIn`, and `open_created_fifo`
  opens a named pipe just created for the extractor and the copy-in child.
  `containment::replacing` replaces whatever holds a name for the copy-in child
  as well, and `containment::host_assigned_xattr` is the one list of the
  attributes the export and a layered carry leave out.
- The copy-in child's `COPY_OWN` frame gives an entry the tree already holds its
  owner from inside the identity map, provided the name still holds the entry
  recorded. `provision::copyin::reown` sends it, through the
  `provision::identity::Ownership` a tree is written under, for a layered
  build's carried directories and an Alpine package's declared owners alike.
- `provision::layer::Staging` takes a build layer's upper for the `stage_layer`
  of all three layers, and removes it on failure only where it created it.
- `provision::cache` holds the package cache: `PackageCache`, the one way a
  cache directory is created, the one way an entry is opened, and the one
  staged, verified download path, mirror walk and batch alike, for all three
  layers. `Pool::publish` opens its `.deb` inputs through `cache::open_entry`
  too. `provision::Staged` is the one staging file, which every download,
  `write_atomically`, the Debian pool, and `Export::write_to_path` write
  through.
- `provision::lock_exclusive` takes every lock file, and `provision::remove_tree`
  over `mechanism::delete_tree` removes every tree. `clippy.toml` refuses
  `rustix::fs::flock`, `rustix::io::dup`, `std::fs::remove_dir_all`,
  `rustix::fs::chmodat`, `rustix::fs::chmod`, and `rustix::rand::getrandom`,
  each with the answer that replaces it. `host::fill_random` is the
  `getrandom` answer.
- `TarReader::read_entry` is the one bounded read of a tar entry into memory,
  for Debian control files, Alpine metadata members, Gentoo container members and
  tar's own long names. `compress::read_fully` is the one filling read under
  the decoders, and `compress::Codec` names the formats `decompress` recognizes.
- `provision::document::parse` reads every field-and-stanza document, a Debian
  index, release or status file, the Gentoo binhost index and every plan, one
  stanza at a time, in place. `document::header` and `document::number` read
  every plan document's header and number fields, in all three layers.
- `provision::accounts` is the shadow-file mechanism the Debian and Alpine
  bootstraps share, and `accounts::ids` reads the id a root's `/etc/passwd` or
  `/etc/group` gives a name. `binfmt::preflight` is the one refusal of a foreign
  bootstrap. `provision::fetch::percent_decode`, moved out of the Debian index
  reader, decodes a URL's escapes for that reader and the bundled fetcher alike.
- `provision::debian::bootstrap::is_configured` is the one reading of a dpkg
  `Status` field, for a bootstrap's verification and a layer's view of its base.
- `mechanism::overlay_options` composes an overlay's mount options for a build
  and for the host probe, `spec::validate_command` validates the command for both
  builders, and `MountAction::arrival` reads what a mount op brings to rest on
  its target, for the placeholder, procfs and `resolv.conf` checks alike.
  `mechanism::raw_mount_flags` reads a raw mount's flags as `mount(2)` acts on
  them, and `spec::covers` answers whether a path lies at or under a mount
  target the launch froze.
- The Gentoo layer checks a path component with `path::is_ordinary_component`,
  and splits a name from its version through one `version::version_hyphen` that
  the package-name rule shares.
- `limits::Resource` and Debian's `Priority` are declared through
  `roster_enum!`, and the `roster` module is unconditional.
- `poll::slot` is gone. A `poll` loop leaves a finished channel out of the
  polled slice, as the `poll` module states.
- `fcage` and the examples state their exit codes once each. `fcage`'s
  `output` module makes every write of its own and decides what a reader gone
  means for it. `fcage` reads its seccomp flags' syscall names through
  `SeccompRules::syscall`, and no longer depends on the `syscalls` crate.
- The `orchestrator`, `gentoo-binhost` and `fetch-sandbox` examples set
  `test = true`, so `cargo test` runs the tests that hold their documented
  invocations to the build.
- `lzma-rust2` moves to 0.25, whose own reader accepts the memory limit. The xz
  decode runs through that reader, and the reader this crate wrote over the
  sans-I/O decoder to apply the limit is gone. The cap, and what an archive over
  it does, are unchanged.
- Dependencies refreshed within their ranges. The `alpine` feature no longer
  enables `rsa`'s `std` feature, so an Alpine-only build carries neither
  `getrandom` nor `libc`.
- `md-5` moves to 0.11, the `digest` generation `sha2` is on, so a `gentoo` build
  carries one `digest` and the MD5 hasher is driven through the same `Digest`
  trait as the SHA-2 ones.
- `tools/rust_source.py` is the one reading of a source file the census tools
  take: every comment and every test-only item removed. It finds an item's end
  by matching delimiters, and reads a `cfg` predicate rather than matching its
  spelling. `tools/check-seam.py` expands grouped imports and resolves `super::`
  paths, and finds 40 reaches past the provisioning seam, twelve of them
  internal. `tools/check-parity.py` finds every builder in the API snapshot
  rather than a list of them, which brings it to 23. It holds a launch builder's
  setting to a flag a launch takes. `tools/check-keyrings.py` reports a keyring
  Debian adds. `docs/check-links.py` builds a heading's anchor as mdBook does,
  and checks it against a build's own. `tests/stability.rs` fails on a public
  enum or struct variant without `#[non_exhaustive]`, and on a forwarding
  implementation of `Fetch` or `IdMapper` that leaves out one of the trait's
  methods.
- Every test skip goes through the testkit's `require` module, which honors its
  `REQUIRE` variable at every site, and `FERRODAY_CAGE_REQUIRE_LANDLOCK_NET` is
  folded into `FERRODAY_CAGE_REQUIRE_LANDLOCK`. The testkit holds one copy of
  each fixture and harness, the tar writer, the pseudoterminal and the process
  helpers among them, and enables none of the library's features. Its bounded
  process runner starts a child in a process group of its own through
  `spawn_grouped`, and ends the whole group past the deadline.
- CI pins every action by commit and every installed tool by version, checks
  mdBook's download against its digest, and builds the semver baseline from the
  last release tag with its own lockfile. It sets
  `FERRODAY_CAGE_REQUIRE_OVERLAY` and `FERRODAY_CAGE_REQUIRE_LANDLOCK_SCOPE`,
  installs the pinned toolchain with `rustup toolchain install`, and checks out
  without persisting credentials.
- The profile-format pin covers every key the format can carry, a pin of the
  resolved provenance record's serialized keys covers every key the record can
  carry, and `NetStackBuilder`'s keys have a pin of their own.
- `provision::openpgp`'s tests hold what the module adds over irongall: the
  bound on a document's size and signatures, the split between keyring and
  signature errors, the fields of `Verified`, the freshness flag, the refusal of
  a keyring that could vouch for nothing, and the policy choices the module
  makes. The acceptance rules are tested in irongall, which states them.

## [0.4.5] - 2026-09-26

`fcage` 0.5.0, unchanged. Its dependency on the library is a caret range over
0.4.4, which 0.4.5 satisfies, so a fresh install of it builds against this
release.

### Fixed

- The crate builds against rustix 1.1.5. That release withdrew the module the
  launch mechanism took its fork, exec, exit, and signal calls from. Releases
  up to 0.4.4 fail to compile wherever a fresh resolution selects it. The
  mechanism makes those calls itself.

## [0.4.4] - 2026-09-12

`fcage` 0.5.0. Two of its entries below are breaking, so it takes a new minor
version while the library, whose changes are additions and corrections, takes
a patch. It requires library 0.4.4, for `VERSION`.

### Added

- `VERSION`, the library's own version as its manifest states it. A containment
  defect lives in the library rather than in whatever binary linked it, and a
  consumer versions independently, so a report needs both numbers.
- `fcage`: `--keep-lock`, which leaves the `DIR.lock` sibling in place when
  `--remove-rootfs DIR` deletes `DIR`. It reaches `provision::Remove::remove_lock`,
  which the CLI previously left at its default, so a `DIR.lock` beside a
  directory that merely *holds* rootfs trees was deleted without being named.
- `provision::debian::DebianError::Configure` carries `packages`: the packages
  dpkg named under `Errors were encountered while processing`, in the order it
  listed them, appended to the error's `Display` as `, processing systemd,
  udev`. The variant is `#[non_exhaustive]`, so the field is additive for a
  caller that matches on it. Empty when dpkg failed without naming any package.
  Why each one failed is unchanged: dpkg writes it beside the list, and it
  reaches a `DebianObserver` as `DebianEvent::CommandOutput`.

### Changed

- **Breaking (`fcage`).** `--gentoo-keyring-horizon` no longer prints an
  earliest-expiry summary line. Every certificate in the keyring is an equally
  trusted anchor and the layer accepts a signature from any of them, so which
  one the archive signs with is not something the keyring records; reducing the
  list to its earliest expiry reported the keyring as nearly stale whenever it
  held a short-dated certificate nothing currently signs with. The final line is
  now the spread, `11 certificates, 10 can sign	expiring between ... and ...`.
  The per-certificate lines are unchanged.
- **Breaking (`fcage`).** `fcage --version` prints the library's version after
  its own, as `fcage 0.5.0 (ferroday-cage 0.4.4)`, where it printed only
  `fcage 0.4.1`. A script that took the version from the end of the line now
  reads the library's, and one matching the whole line no longer matches. Read
  `fcage`'s own version as the line's second word.
- `fcage`: provisioning that finds the destination already present now says so,
  on a run that names no command and so provisions and exits. Such a run
  previously exited 0 having done nothing, which an empty directory the caller
  had just created is indistinguishable from. All four provisioning flags now
  state the precondition in `--help`.
- `fcage`: `--export-rootfs` checks its source and destination before the walk
  begins, so a missing directory is reported as `cannot export ./nope` rather
  than from wherever the walk met it.
- `fcage`: `--gentoo-installed` reports an empty listing rather than printing
  nothing, since an absent package database is what a root of another
  distribution looks like.
- `fcage`: the `--netstack` resolver warning names the flags that answer it
  (`--ro-bind FILE /etc/resolv.conf`, `--netstack-host-loopback`,
  `--no-resolv-conf`) instead of phrasing the remedy as a goal.
- `fcage`: a profile error is one diagnostic again. The `toml` crate's `Display`
  ends with a newline of its own, so the three sites that wrapped one left a
  blank line behind.
- The guide's quick start shows the `id` output a sandbox actually produces.
  Under the single-identity map the command keeps its inherited supplementary
  groups, each presenting as the overflow gid, where the example had shown the
  list cleared.
- `docs/src/quick-start.md`, `provisioning.md`, `debian.md` and `gentoo.md` are
  rewritten for readability: long sentences split, one term per concept, and
  the repository's own spellings throughout. Two claims were wrong rather than
  merely long and are corrected with them, namely that `--remove-rootfs` offers
  no control over the lock sibling, and the Gentoo keyring reduction above.
- `docs/src/debian.md` points at `examples/deb-layer-pipeline.rs`, the one
  example no chapter named.
- The single-identity map's ownership coverage is documented where it stops.
  Substituting `chown` and `chgrp` covers a maintainer script that runs one of
  those commands; a compiled helper calling `fchownat()`, and any POSIX ACL
  naming an unmapped id, reach the kernel and fail. `IdentityMap::Single` and
  the guide's Debian chapter say so, and name `systemd` as the package most
  installations meet that needs a range map. No behavior changes.

### Fixed

- `provision::containment`'s directory open bounds its `EAGAIN` retry, which was
  unbounded where the module's own replacement retry is deliberately bounded.
  `openat2` answers `EAGAIN` when a rename races the walk, so something renaming
  components in a loop could spin a walk over a tree the crate does not trust.

### Internal

- `tools/parity.toml` covers `Remove`, `Export`, `CopyIn` and `Tarball`. The
  gate scoped itself to the six launch and provisioning builders, so
  `Remove::remove_lock` was a public setting with no flag and nothing recorded
  that it had none.
- The crate and `mechanism` module documentation named two homes of `unsafe`
  where there are three; `CONTRIBUTING.md` had it right. `mechanism` no longer
  states a count or names the complement, which is what made it go stale.
- `the_command_runs_one_user_namespace_deeper_than_the_sandbox` compares the
  `ns/user` link's content rather than `readlink`'s exit status. Linux 7.1
  withholds the identifier by returning success with an empty result where
  older kernels answer `EACCES`, so the status test read the newer kernel's
  refusal as permission granted and failed.

## [0.4.3] - 2026-08-26

`fcage` 0.4.1, unchanged: the entry filter is code, and no argument carries one.

### Added

- `provision::Export::filter` takes a predicate and writes only the entries it
  answers `true` for, with `provision::ExportEntry` and `provision::ExportKind`
  as what it is offered: where the entry sits inside the tree spelled
  absolutely, the kind, the permission bits, the ownership the rootfs intends,
  the size, and the unclamped modification time. Excluding a directory excludes
  everything under it. An export that names no filter writes what it always
  did.

## [0.4.2] - 2026-08-25

`fcage` 0.4.1. The two crates version independently and this is the first
release where their numbers differ within one section, so the `fcage` entries
below are that version's rather than this heading's.

### Internal

- Dependencies refreshed. `smoltcp` moves to 0.14, whose TCP work is the part
  that reaches this crate: out-of-window receive handling and MSS selection are
  more RFC-compliant, Reno and CUBIC were corrected, and fast retransmit
  improved. `lzma-rust2` moves to 0.20, which fixes an out-of-bounds panic when
  encoding more than about 2 GiB through one stream and decodes LZMA2 chunks as
  they arrive rather than buffering each. Everything else moved within its
  existing range.

  `sha1`, `md-5` and `rand` stay a generation behind on purpose: `pgp` holds the
  RustCrypto 0.10 line and the `rand` 0.8 line, and a crate this one shares with
  `pgp` is better shared than duplicated. They move when `pgp` does.

- The xz dictionary bound is the decoder's own. `lzma-rust2` 0.20 accepts a
  memory limit and checks it against each block header as it parses one, so the
  container walk that applied the bound from outside — a second parser of the
  same format, which could only ever be as accurate as its agreement with the
  first — is gone. The cap and what an archive over it does are unchanged.

### Fixed

- A copy into a rootfs resolves every source entry against the descriptor of
  the directory holding it. The walk typed each entry without following a
  symbolic link and then read, opened, or descended into it by path, resolving
  the name afresh — so an entry replaced by a symbolic link between the two was
  followed: a directory descended out of the source, or a file streamed from
  wherever the link pointed.
- Dropping a `BuildLayer` leaves any `<upper>.lock` sibling alone and removes
  the increment under the identity map it was staged with. An upper is a
  directory a caller named as a build layer rather than a published rootfs, so
  the lock is a path the layer never created — and an explicit range map
  allocates ids the subordinate default's delegate chain would not.
- **`fcage`.** An `--alpine-repository keys=` naming nothing is a usage error
  rather than a directory path. Read as one it named the working directory, and
  the run ended at an io failure about a directory the caller never typed.
- **`fcage`.** A bare `--` draws no flag suggestion. It is every flag's prefix,
  so the abbreviation rule answered it with whichever one sorted first.
- A `binfmt_misc` registration that is present but unreadable is reported as a
  handler that cannot be used, not as one that is not registered. The preflight
  advised installing a handler the kernel already held.
- A plan document carrying a folded field a newer writer added is written back
  folded, rather than refused. The reader accepts one, so refusing to write it
  meant a document this library reads and cannot re-emit — the one thing
  carrying an unknown field exists to prevent.
- `AlpineEvent::Downloading` counts the packages being downloaded rather than
  the plan's. The event fires only for a cache miss, so a fetch of one package
  out of a ten-package plan was reported as reaching nine of ten.
- A layered Alpine build terminates a base's carried `triggers` file before
  appending its own lines, as it already did for the carried package records.
- `Alpine::resolve` refuses a provisioner configured with a `base_layer`, as
  `provision::ensure` already did for the same value. It reported the whole-root
  closure — hundreds of packages the base already carries — where
  `resolve_layer` is the read half of what such a provisioner does.
- An Alpine increment with nothing to install still writes its state, so what a
  caller reads back from the merged view does not depend on whether the delta
  happened to be empty. A request the base already satisfied reached
  `/etc/apk/world` only when something else was installed alongside it.
- An Alpine bootstrap installing a `plan` writes the plan's packages into
  `/etc/apk/world`. `plan()` forbids `include()`, so the world came out empty
  and nothing in the finished root said what it wanted — which is what a later
  `apk fix` acts on.
- `debian::host_architecture` reports `armel` on an ARMv6 machine, not `armhf`.
  armhf's baseline is ARMv7-A, so a bootstrap for it on such a host was taken
  for native — the preflight that demands a qemu handler passing silently — and
  the target's own binaries met a `SIGILL`.
- A Gentoo binary package is extracted from the container its Manifest was
  verified against. The second pass re-opened the path, so two builds sharing a
  cache directory could have one extract bytes the other published between the
  passes.
- A Gentoo container member of exactly the size ceiling is accepted rather than
  refused for holding "more than" it. The refusal now reads the length the
  entry declares, which is the bound the read already had.
- A Gentoo `|| ( )` group asks for nothing rather than for something no
  candidate can answer. Kept as a dependency it refused the whole resolution,
  naming an atom with no name.
- `GentooEvent::Planned` reports a saturating total rather than overflowing on
  the sizes an index published, which are a mirror's own numbers and bounded by
  nothing. A debug build panicked on them.
- A Gentoo index record carrying an `MD5` that is not one is left out of the
  index, as a record with any other unusable field already was. Such a record
  could pass no digest check and projected a plan document this crate emits and
  refuses to read back.
- A decompressor's refusal survives to the caller instead of being reported as
  an unrecognized format. A failure before the first tar header — the xz
  dictionary bound's refusal among them — was reclassified as "not a tar
  archive", discarding the reason the guard exists to produce.
- **`fcage`.** A listing whose reader stops early — `fcage --gentoo-packages
  amd64 | head` — exits 141 in silence, as an export already did, rather than
  panicking with exit 101. Rust ignores `SIGPIPE`, so the write returns `EPIPE`
  and `println!` had nowhere to report it.
- **`fcage`.** A profile's `stop-with-caller = false` holds. `fcage` defaults the
  tie on, and that default was applied as though it were a setting, so it
  overrode the profile's answer and left the key unreachable through `fcage`.
- A mount of the caller's own onto `/etc/resolv.conf` replaces the managed one
  rather than being superseded by it — the library's for a host-network
  sandbox, and the one `fcage --netstack` composes. Both were applied after the
  caller's mounts, so the sandbox's DNS was the host's however explicitly the
  caller said otherwise. Every kind of mount counts: a `Mount::Raw` carries a
  source and the kernel's own flags, so a bind spelled through it claims the
  target as much as `bind_ro` does.
- An empty command path is refused at `build` as `ConfigError::CommandMissing`,
  by a cage and by a restriction alike. Under `path_lookup` a cage read it as a
  bare name, found every `PATH` entry a candidate, and deferred an `execve` of a
  directory to launch.
- A userspace-networking flow whose host side has hung up is reclaimed only
  after the hangup deadline passes with *nothing moving*. The clock ran from the
  moment the guest's transmit buffer filled and consulted nothing after that, so
  a guest draining more slowly than the host queued was reset while it was still
  reading.
- A Gentoo package rebuilt against a new sub-slot replaces the base's copy in a
  layered build's merged view rather than joining it. The merge matched on the
  whole `slot/subslot`, where a slot is the part before the slash, so the view
  described a root holding two instances of one slot.
- A Gentoo `~` atom admits every spelling of the version it names. Two versions
  the format's ordering calls equal were compared as text, so
  `~cat/pkg-1.0_alpha` refused a published `1.0_alpha0` that `=cat/pkg-1.0_alpha`
  accepts.
- A `.deb`'s control member is bounded decompressed as well as compressed, as
  Alpine's control segment already was. The member is a compression format, so
  one comfortably inside the wire bound could decompress to an unbounded
  `./control` and be accumulated in memory.
- A plan set alongside a `base_layer` is the increment a layered build installs.
  The layered path read no plan at all, and `plan()` forbids `include()`, so the
  seed was empty: `stage_layer` returned a build layer over an empty upper
  having installed nothing, and `resolve_layer` reported that same empty
  closure.
- `Debian::resolve` answers with the plan the provisioner was configured with,
  rather than resolving a fresh closure the same value would not install. The
  documentation states the two cannot drift and recommends the plan as a
  build-cache key.
- A pax global extended header no longer states a path, size, owner or digest
  for the entries after it. A global `size` split one archive member into two,
  since the bytes past the declared size were read as the next header, which is
  a member set no other reader agrees with.
- Merging a Gentoo binary package leaves the root's own mode and modification
  time alone. The wrapper directory an image archive is built under stripped to
  the empty path and was read as the archive's root entry, so every merge
  applied that directory's metadata to the rootfs root.
- Serializing a seccomp policy that lists no syscall is a serialization error
  rather than a profile that cannot be read back. `SeccompRules::allowing([])`
  rendered as a bare `[hardening.seccomp]` table, which the reader then refused
  for naming neither side.
- A restriction starts its command in `/` where none is configured, which is
  what `RestrictionBuilder::current_dir` documents as the default. The command
  inherited the caller's own working directory instead, so the same restriction
  ran differently depending on where it was launched from. Note that a
  restriction that resolved a relative path against the inherited directory
  resolves it against `/` now, and does so without an error: this is the one
  fix in the release that relocates a working command rather than turning a
  wrong result into a right one or into a failure. Such a caller sets
  `current_dir` to the directory it was inheriting.
- A `Location: //host/path` redirect resolves to that host, as RFC 3986 defines
  a network-path reference, rather than to a doubled-slash path on the mirror's
  own host. The same-host policy then refuses it unless cross-host redirects are
  enabled.
- An interim `1xx` response is read past rather than reported as the answer. A
  server sending `103 Early Hints` before the response, which RFC 9110 permits
  whether or not the client asked for hints, failed the fetch with a status
  error.
- A redirect's own page is not held to the cap on the resource being fetched. A
  mirror answering a request for a small signed index with an ordinary HTML
  redirect page failed the fetch before the redirect was followed.
- `HttpFetch::request_timeout` bounds the walk over the addresses a host
  resolves to, not only the reads once a connection is open. A host with eight
  addresses and no route to some of them waited the connect timeout for each,
  which multiplies past the ceiling the caller set on the fetch.
- A redirect refused for leaving the mirror's host is a failure a mirror walk
  advances past, as a redirect chain that never arrives already was. One
  CDN-redirecting mirror in a list aborted the whole walk.
- **Security. `fcage`.** `--debian-repository trust-unsigned=false` disabled
  archive signature verification. The field's presence is the whole of its
  meaning and its value was discarded, so a value written to turn it off turned
  it on. A value on `trust-unsigned` or `allow-stale-release` is now a usage
  error; the setting is left out to have it off.
- **`fcage`.** A flag written where a separated value belongs is a usage error
  rather than the value. `fcage --remove-rootfs --identity-map=subordinate`
  took the map's spelling as the tree to delete and reported success having
  removed a path of that name in the working directory instead. A value that is
  genuinely spelled like a flag is written joined, `--remove-rootfs=--odd`, and
  a value that merely begins with a dash is unaffected.
- A rootfs export refuses a symbolic link whose target fills the mechanism's
  link buffer rather than exporting the truncated target as a whole one.
  `readlinkat` truncates and reports success, so the `ERANGE` the export tested
  for is one the kernel never returns.
- The rootfs export builds on every architecture. A lint expectation on the
  link-count field held only where `st_nlink` is already 64 bits, so a clippy
  run on any other architecture failed on the unfulfilled expectation.
- A layered Debian build removes an ownership-tool stub only where the file
  still holds the stub, as the full bootstrap already did. The increment's
  unpack wave runs after the stubs are written, so a real `chown` or `chgrp` the
  increment installed was deleted and the base's copy revealed in its place.
- A Gentoo resolution refuses a build that would occupy a slot the root already
  holds, as it already refused one occupying a slot another chosen build holds.
  Merging registers a database entry beside what is installed and unmerges
  nothing, so a same-slot upgrade over a stage3 laid a second image down over
  the first's paths and left a `/var/db/pkg` portage reads as a conflict.
  `GentooEvent::Occupied` gains `installed`, which says which of the two the
  slot's holder is.
- A subkey re-bound over time is judged on the newest binding its certificate
  issued. The hash floor and the critical-subpacket rule were applied when
  choosing which binding governs rather than to the one that does, so a newer
  binding that narrowed a subkey's authority but rested on a weak hash was
  passed over and the superseded, broader grant governed instead.
- A Debian repository set is refused when an additional repository would write
  the keyring the primary's `sources.list` names, rather than accepted and
  written in the order that leaves the primary archive verified against the
  additional repository's key.
- Debian version comparison reads a version only as far as dpkg would. A
  version carrying an interior NUL made the comparison of two version fields
  spin without either cursor advancing, which a caller's plan document or a
  base layer's own `dpkg/status` could reach.
- A stream that ends before its first tar header is refused as
  `ProvisionError::FormatUnrecognized` rather than read as a complete archive
  holding nothing. An empty file, a download that produced nothing, and a
  compression stream decoding to an empty payload were each published as a
  finished, empty rootfs, which every later `provision::ensure` then returned as
  `Provisioned::Existing` without consulting the source again. An archive
  missing only its final terminator is still tolerated.
- `relay::Signals::install` restores the caller's signal mask when it blocks the
  relayed set and then cannot open the descriptor. The blocked set survived a
  failed call with nothing draining it, so a program that reported the failure
  and carried on no longer answered `SIGINT`, `SIGTERM`, `SIGHUP`, or `SIGQUIT`
  at all.
- **`fcage`.** A failed `--export-rootfs ... --export-to FILE` leaves an
  existing archive at `FILE` as it found it. The destination was opened, and so
  truncated, before the export had established it could produce anything, and
  removing the partial result does not bring the previous archive back.

### Added

- `Remove::remove_lock` sets whether the `<dest>.lock` sibling goes with the
  tree. It defaults to `true`, which is what `provision::remove` does — right
  for a published rootfs, wrong for a destination that merely holds published
  trees, where the sibling is an unrelated path the caller never named as a
  target.
- `Export::write_to_path` writes the archive to a named file, which then appears
  complete or not at all: the bytes go to a staging file beside it, which is
  synced and renamed over the destination. A destination inside the tree being
  exported is refused with the new `ProvisionError::ExportDestInside`.
- **`fcage`.** `--netstack-cidr6`, `--netstack-no-ipv4`, `--netstack-no-ipv6`,
  and `--netstack-interface`, which complete the native network stack's
  command-line surface. A stack running one protocol alone, on a host or for a
  workload where the other is unwanted, was expressible only from a program.
- **`fcage`.** `--debian-plan`, `--debian-pin`, `--alpine-plan`, and
  `--alpine-pin` take the plan documents a previous resolution wrote, as
  `--gentoo-plan` already did, so a reproducible install is expressible at a
  shell prompt for each of the three userlands.

### Internal

- `tools/parity.toml` records every public builder setting against the flag that
  reaches it or the reason it has none, and `tools/check-parity.py` holds the
  record to the API snapshot and to the CLI's flag table. The CLI's own tests
  read that table, so a library setting absent from it was absent from both
  sides of every comparison they could make.

## [0.4.1] - 2026-08-22

### Added

- `FetchJob::parts` is public, so a `Fetch` implementation outside the crate can
  override `Fetch::fetch_all`. A job's sink was reachable only from inside, which
  left the batching seam documented as an extension point that nothing but the
  bundled client could extend.

## [0.4.0] - 2026-08-22

### Added

- The `gentoo` feature installs prebuilt packages from the archive's
  binary-package host into the root it bootstraps. `GentooBuilder::binhost`
  names the sub-architecture tree and `install` takes dependency atoms;
  `Gentoo::packages`, `gentoo::installed`, `Gentoo::resolve_packages`,
  `Gentoo::stage_layer` and `GentooBuilder::base_layer` come with it. A builder
  that names no package does exactly what it did before, byte for byte.
- `gentoo::Plan` is the layer's plan document, `ferroday-cage-gentoo-plan 1`.
- `GentooBuilder::prefer_use` states a preference among the builds of one
  version.
- `GentooError` gains `Index`, `Container`, `Database`, `PlanDocument` and
  `Resolve`, and `GentooEvent` gains `Index`, `Planned`, `Merging`,
  `DependencyCycle`, `Unsatisfiable`, `Conflict` and `Occupied`.
- `fcage` gains `--gentoo-binhost`, `--gentoo-install`, `--gentoo-prefer-use`
  and `--gentoo-plan` on a provisioning command line, and two listings that
  answer without provisioning: `--gentoo-packages` prints what a binhost
  publishes, and `--gentoo-installed` prints what a root already has.
- A `gentoo-binhost` example provisions a stage3, installs prebuilt packages
  into it, and runs a command against the result.
- `md-5` is a new direct dependency of the `gentoo` feature.
- `relay` drives the caller's side of an interactive terminal session:
  `relay::Relay` is the byte loop between the caller's terminal and the
  sandbox's, `relay::Signals` blocks the eight signals such a session handles
  and reads them back as data, and `relay::restore_terminal` with
  `relay::install_panic_restore` undo raw mode on every exit the process can
  observe.
- `relay::Escalation` states the `timeout(1)` policy — terminate at the
  deadline, kill after the grace, report no status either way — as a value a
  waiter drives.
- `FetchRequest::scheme` answers what scheme a request's URL names, so a
  transport that routes on it reaches the crate's own answer instead of
  splitting the URL itself.
- `DebianEvent::Unsatisfiable` reports one dependency the resolver could not
  satisfy, carrying what could not be supplied, who asked for it, and what the
  wall was.
- A `cross-arch-test` example and a guide chapter for it: a sandbox that
  bootstraps a Debian root for an architecture the host cannot execute, then
  compiles and runs a C program inside it through the `qemu-user` binfmt
  handler.
- `Gentoo::observe` binds a `GentooObserver` for one call, as the Debian and
  Alpine layers already allow.
- `Fetch::fetch_all` fetches a batch of resources, answering one outcome per
  job. It carries a default body — one `fetch` per job, in order — so a
  transport that overrides nothing behaves exactly as it did before.
- `HttpFetch::concurrency` sets how many resources one batch fetches at once
  (the default is 4). (library)

### Changed

- A Debian resolution reports every refusal rather than stopping at the first.
- `Signals` documents what dropping the handle costs.
- `Fetch` and `FetchRequest::url` document that a URL's scheme compares case-
  insensitively (RFC 3986 §3.1).
- `DebianEvent::Fetching` documents that it announces an intent to fetch, which
  a batch emits for every URL before asking for any of them.
- `HttpFetch` holds a connection open between requests, as HTTP/1.1 does by
  default, instead of sending `Connection: close` on every one. A response of
  either framing is held; a peer speaking anything older than HTTP/1.1 is not.
- `HttpFetch` fetches four resources at once through `Fetch::fetch_all`, each
  on a connection of its own; `HttpFetch::concurrency` changes how many.
- `HttpFetch::request_timeout` bounds one fetch rather than one request inside
  it: a redirect chain and the retry a reused connection is allowed come out of
  a single budget.

### Fixed

- An xz archive can no longer name its own memory cost. A block declaring an
  LZMA2 dictionary over 128 MiB is refused from the header, before the decoder
  allocates and zeroes it. This is a robustness fix on the provisioning path,
  not a sandbox escape.
- A response that declares both chunked framing and a `Content-Length` is
  refused rather than read by the chunked framing alone.
- The Debian resolver enforces the version constraint a dependency declares,
  where it previously parsed it away.
- A dependency group nothing satisfies fails the resolve rather than being
  dropped from the closure. A resolve that succeeded and should not have now
  fails, which is a behaviour break under the pre-1.0 rule; both refusals reach
  a caller as `DebianError::Resolve`, so no public type changes.
- A resolved-inputs record names the resource limit that was set.
- `fcage` aborts a `--provision-gentoo` run whose rootfs is missing, as it
  already does for the other three provisioners, rather than skipping
  provisioning and launching against a root that was never built.
- A Gentoo resolution previewed through `resolve_packages` no longer discards
  the diagnostics it produces. See the `observe` entry above.
- `fcage` no longer mistakes a mode flag written among a command's own
  arguments for a mode of its own.

### Internal

- A binary package's download is bounded by this layer's own ceiling as well as
  by the size the index published for it.
- `GentooBuilder::build` refuses a plan whose architecture is not the
  builder's, and one whose binhost the builder contradicts.
- A named pipe in a package's image is registered as portage's own `fif` line
  rather than as a file with a digest.
- An atom for a package the binhost publishes in no version names what the root
  has of it.
- A download that cannot stage, write or publish names what it was downloading.
  The stage3 and every binary package share one download path, whose three
  diagnostics named a stage3 whichever of the two had failed.
- `fcage --terminal` drives the library's relay rather than a copy of its own.
- The identity map's overlap check no longer depends on its caller having
  already refused a zero count and an extent running past the last usable id.
- Every clippy suppression the workspace carries is an `expect` rather than an
  `allow`, so one that stops suppressing anything is reported. Three had
  already gone dead.
- The Debian layer's pin holder is `pub(super)`, which is the reach it has and
  the reach its Alpine counterpart already declared.
- `SeccompPolicy` derives `Clone` rather than spelling out the impl `derive`
  would have produced, 470 lines from the type.
- A live resolution builds its plan records as struct literals.
- Feature-gated documentation is one `cfg_attr` per section rather than one per
  line of prose. The crate carried 54 of them for what is now 18.
- `Capability` and the Alpine layer's `ScriptKind` are declared through
  `roster_enum!`, which derives each `ALL` from the variant list instead of
  keeping a second copy of it by hand.
- Each of the three version comparators states whether it is total or partial
  and why, so a reader moving between them meets a rule rather than an
  inconsistency.
- The `io` and `at` constructors four error types carry are declared by
  `failure::path_io_error!` rather than written out four times.
- The three userlands walk their mirrors through one `provision::walk_mirrors`
  rather than eight copies of the same nine lines, and join a mirror-relative
  path through `provision::mirror_url`.
- The three map-assisted helpers declare the seven steps of the shared map
  sequence in a `wire_enum!` `map` block, which supplies the variants and the
  `From<MapStep>` each had written out as a seven-arm translation.
- A bootstrap's configuration, its configure wave, and the site an Alpine
  maintainer script runs at are each one borrowed value rather than up to
  fourteen positional arguments re-threaded through five call levels.
- The four public read-half entry points on each of the Debian and Alpine
  layers hold their body in one place rather than in a private twin beside it.
- Every flag `fcage` accepts is declared once, in one table, with what it
  takes, which invocation it belongs to, what `--help` says about it, and what
  it sets.
- A field added to either the cage builder or the restriction builder is
  refused until it is classified against the other.
- Two decisions are recorded where the code they are about is: why the crate
  writes its `Display` impls out rather than deriving them, and what the xz
  dictionary guard costs by being a second parser of a container the decoder
  also parses.
- What each userland reaches for outside the provisioning seam is recorded in
  `tools/seam.toml`, and `tools/check-seam.py` fails on any difference. A
  userland naming another is refused outright.

## [0.3.0] - 2026-08-11

### Changed

- **Breaking.** The transport seam is `provision::{Fetch, FetchRequest,
  FetchError, HttpFetch, file_url}`, moved out of `provision::debian`. No
  re-export is left at the old paths, and `file_url` reports a `FetchError`
  rather than a `DebianError` — so `Pool::mirror_url` returns
  `DebianError::Fetch` where it returned `DebianError::Config` or
  `DebianError::Io`. It was
  never Debian's: it speaks HTTP and `file://` and knows nothing of an
  archive's format, and every userland provisioner needs one. Under the old
  paths a provisioner built without the `debian` feature had no transport at
  all, not even the built-in client.
- **Breaking.** `BuildLayer` is `provision::BuildLayer`, moved out of
  `provision::debian`: it is the overlay upper a layered build installs into
  and the handle that disposes of it, with nothing in it about any particular
  userland. No re-export is left at the old path. It is the overlay upper a layered
  build installs into and the handle that disposes of it — a path, the work
  directory beside it, and the identity map that decides how both are removed —
  with nothing in it about any particular userland. Every userland provisioner
  that stages an increment returns one. No re-export is left at the old path.
- **Breaking.** `Stream` is `provision::Stream`, moved out of
  `provision::debian` and `provision::alpine`, which each defined their own.
  `DebianEvent::CommandOutput::stream` and `AlpineEvent::CommandOutput::stream`
  both carry the shared type. No re-export is left at the old paths.
  The two definitions were identical, down to the documentation: a provisioner
  that runs a command in a cage has output to attribute to a standard stream
  whichever archive it provisions from, and the attribution says nothing about
  the archive.
- An Alpine bootstrap fetches packages over its repository's whole mirror list,
  not only the mirror that served the index.
- A mirror walk advances only past a failure that says *this* mirror could not
  serve the resource, which is `provision::FetchError`'s own question now
  rather than one each layer answers.
- **Breaking.** Every OS failure a library error carries is now an `io::Error`
  and is returned from `source()`. Each `errno: i32` field on `Error`,
  `ConfigError`, `IdMapError` and `NetStackError` is a `source: io::Error`;
  `io::Error::raw_os_error` gives the number back. `NetStackError::NamespaceJoin`
  and `NetStackError::Pump` hold `Option<io::Error>`, the two failures that
  genuinely carry no OS error. Those four types are consequently no longer
  `UnwindSafe` or `RefUnwindSafe`. `Error`, `ConfigError`, `IdMapError`, and
  `NetStackError` stored a raw `errno: i32` and then rendered it by
  constructing an `io::Error` at each `Display` arm — twenty-odd sites undoing
  the same representation — while `ProvisionError`, `DebianError`, and
  `FetchError` carried the error itself.
- **Breaking.** `FetchError::Io::op` is a `&'static str` and `FetchError::io`
  takes its arguments as `(op, url, source)`. Every error constructor in the
  crate now reads operation, then locator, then cause; this one read locator
  first. Both arguments were `impl Into<String>` before, so a stale call would
  have compiled and silently produced a transposed message — narrowing `op` to
  `&'static str` makes it a compile error instead.
- **Breaking.** `ParseCapabilityError::name` is `ParseCapabilityError::text`,
  matching `ParseFsAccessError::text` and `ParseNetAccessError::text`. Three
  parse errors in one file answered the same question under two names.
- `Debian::observe` takes a `DebianObserver` rather than a bare
  `FnMut(DebianEvent<'_>)` closure. A closure is still an observer — the trait
  carries a blanket impl for one — so existing callers are unaffected.
- `AlpineBuilder::build` validates a `plan()` and a `pin()` against the
  configuration, which `plan()`'s documentation already described and only
  `preflight` partly did.
- An Alpine plan document is held to the index's own grammar as it is read.
- An apk container's signature segment may hold more than one `.SIGN.*` member,
  and the first that names a trusted key and verifies is the one that answers.
- A `k:` provider priority of zero is no priority, as are a negative and an
  unreadable one. A record publishing `k:0` was auto-selectable where an
  unranked one was refused as ambiguous.
- An Alpine resolution takes an alternative provider rather than refusing an
  upgrade it does not need.
- A `.PKGINFO` whose `datahash` is not a SHA-256 in lowercase hex is refused as
  the malformed metadata it is, rather than reaching the data-segment
  comparison and being reported as a digest mismatch — an authenticity-
  flavoured answer to a spelling.
- The Alpine index walk reports `AlpineEvent::Fetching` for each index it asks
  for.
- **Breaking.** `fcage`'s `--debian-repository` and `--alpine-repository`
  refuse a spec whose only mirror field is `mirror-fallback=`, and one that
  gives `mirror=` twice. Both were read positionally, so a lone backstop was
  promoted to primary and a repeated `mirror=` demoted the earlier value to a
  backstop ahead of the declared ones.
- `fcage` exits 125, not 2, when `--alpine-keys` or an `--alpine-repository`'s
  `keys=` names a directory it cannot read at provision time.
- **Breaking.** The shared tar reader refuses an entry whose `APK-
  TOOLS.checksum.SHA1` pax record is not a SHA-1, and that reader serves the
  `.deb` data member and the `Tarball` provisioner too.
- An Alpine resolution reports an increment that breaks a refusal a base
  package declares, where the base breaks the same refusal itself.
- The size-ceiling message says `the stream exceeded the maximum size accepted
  for it` where it said `the response body exceeded the maximum size`.
- Both crates describe the root filesystem as one you supply *or bootstrap*,
  and carry `alpine` among their keywords in place of `container`.
- **`fcage`.** The crate carries a readme of its own rather than the library's.
- The readme and the guide's introduction name the three userlands where they
  describe what the library does.

### Added

- The `gentoo` feature: a provisioner for a Gentoo userland, reached through
  `provision::gentoo::{Gentoo, GentooBuilder, GentooError, GentooEvent, Stage3,
  Available, CertificateHorizon}`.
- `fcage --provision-gentoo ARCH` provisions a root from a signed stage3, with
  `--gentoo-variant`, `--gentoo-build-id`, `--gentoo-mirror`, `--gentoo-mirror-
  fallback`, `--gentoo-cache` and `--gentoo-max-pointer-age` mirroring the
  builder they configure.
- The `ebuild-sandbox` example provisions its stage3 from the archive with
  `--variant`, rather than only from a tarball the caller had already obtained.
- `tools/check-keyrings.py` compares every vendored trust anchor — Debian's
  archive keyring, Alpine's and postmarketOS's signing keys, and Gentoo's
  service keys — against what its distribution publishes today, and fails on a
  key that changed, one that appeared, or one that is vendored and no longer
  published.
- The `alpine` feature: a provisioner for an Alpine Linux userland, reached
  through `provision::alpine::{Alpine, AlpineBuilder, AlpineError,
  AlpineEvent}`.
- `fcage --provision-alpine RELEASE`, with the `--alpine-*` options mapping
  onto the builder as the `--debian-*` set does. The two provisioners are
  mutually exclusive.
- The `musl-build` example: a C build sandbox that bootstraps an Alpine root
  with the toolchain, builds a source tree in a cage over a copy of it, and
  collects the artifacts to a directory the caller names, leaving the host with
  no compiler on it.
- `ExitStatus::shell_code` and `Error::shell_code` return the process exit code
  a launcher reports: the command's own code or `128 + signal` for the first,
  and 127 / 126 / 125 for a command that does not exist, cannot be executed, or
  a launcher failure for the second.
- `provision::debian::host_architecture` reports the Debian architecture name
  for the host — what `DebianBuilder::architecture` and `Pool::architecture`
  default to.
- `provision::debian::DebianObserver`, the bootstrap's progress and
  cancellation sink, shaped like `ProvisionObserver`: one `progress` method,
  one defaulted `cancelled`.
- `Observer` has the closure blanket impl `ProvisionObserver` always had, so
  `cage.run_with(&mut |event: Progress| ...)` works the way
  `Provision::observe(&mut |event| ...)` does.
- `Priority` implements `FromStr` and `Display`.
- `ProvisionError::at`, `DebianError::at`, and `FetchError::at` build the same
  errors as their `io` constructors, as a `map_err` argument.
- `provision::debian::file_url` builds the `file://` URL naming a local path,
  which is how a repository on this machine is addressed:
  `RepositoryBuilder::mirror` reads that form, and `Pool::mirror_url` answers
  with it for the pool it writes.

### Fixed

- A mirror walk advances past an answer that is over the size the resource may
  weigh, and past a redirect chain that never arrives at one.
- A tar entry that names a directory and declares data is refused rather than
  read as one or the other.
- A tar entry whose real path arrived in a GNU long-name entry or a pax record
  is read as the file it is, rather than as a directory when its header's own
  truncated name happens to end in a separator.
- An Alpine root's files agree with the database that records them when two
  packages contest a path.
- An Alpine package is extracted from the file its verification read, not from
  the path that file was at.
- A failed write while downloading an Alpine package is reported as the I/O
  failure it is.
- `fcage` no longer counts `nameserver8.8.8.8` — no separator — as a routable
  nameserver when deciding whether a `resolv.conf` needs the network stack.
  glibc ignores such a line.
- The network stack answers address resolution and ICMP echo only for the
  addresses it holds.
- `fcage --terminal --timeout` acts on the deadline on every wakeup rather than
  only on the one `poll` timed out on.
- A `Filename` or `SHA256` in a Debian plan document is held to its shape. See
  Changed, above.
- The `HttpFetch` transport refuses a URL carrying a space or a control
  character.
- An export child that fails before it reaches its map gate reports the step it
  reached.
- A removal child abandoned at its map gate is reaped once.
- A profile that mounts a procfs, mounts a second, and covers the second is no
  longer refused as having none.
- A raw mount carrying `MS_BIND` is read as the bind it is.
- An `APKINDEX` record whose `C:` field is the right length and the right
  alphabet but not one the encoder can produce — `Q1` followed by padding — is
  refused as the malformed record it is, rather than at fetch time as a mirror
  serving the wrong bytes.
- The copy-in child's outcome record is checked for length before it is
  decoded, as the gate's other two readers already were.
- `fcage --rootfs R --provision-debian trixie --` — a provisioning run ending
  on a bare separator — is accepted. It names no launch setting, and the check
  for one read the separator as a flag.
- A mount-target directory's mode is applied through a descriptor opened
  `O_NOFOLLOW`, not by path.
- The `HttpFetch` transport parses `HTTP://` and `FILE://` as the schemes they
  are.
- A failure the copy-in child hits before it reaches its map gate — its
  descriptor sweep, or its `unshare` — now names the step it reached.
- The provisioning children report `DenySetgroups`, `WriteGidMap`, and
  `WriteUidMap` as the distinct steps they are.
- `fcage --terminal` with a `--timeout` larger than the clock can express no
  longer panics.
- `HttpFetch::request_timeout` with a duration larger than the clock can
  express removes the bound rather than panicking on the same addition, which
  is how every other timeout in the crate reads one.

### Internal

These change no public API and no behaviour; they are recorded because they
change where a reader looks.

- The guide's Rust blocks are compiled by `cargo test`.
- One download cache for the three network suites, in `ferroday-cage-testkit`
  beside the scratch directories.
- The five step enums the forked helpers report through — the launch stage's,
  the copy-in child's, the export child's, the removal child's, and the network
  stack's tap helper's — are declared through one `wire_enum!` macro.
- The three parent-side map-gate drivers are one `drive_map_gate`, and the
  kill-and-reap that ends an abandoned child — with the reasoning for why
  closing the gate cannot release it — is one `abandon_gated_child`.
- The framed byte protocol the copy-in and export children speak has one set of
  primitives in `mechanism::frame`, and the four bounds both sides of it must
  agree on are declared once in `mechanism::bounds`.
- `FsAccess` and `NetAccess` — the same letter-set bitflag type written twice —
  are one macro and two invocations.
- The profile format's keys come from `rename_all` on the container.
- The launch teardown removes its mount-point placeholders through the same
  contained-tree type the Debian bootstrap's host-side steps use, rather than
  through its own `openat2` walk.
- One `Duration`-to-`Timespec` conversion, one poll-slot helper, one absolute-
  path splitter, one `retry_on_intr!`, and one hex encoder, each replacing two
  or three copies.
- The examples share their argument-parsing helpers through
  `examples/common/mod.rs`, and both test suites share their fixtures through a
  new `ferroday-cage-testkit` workspace crate that is never published: one
  rootfs fixture, one scratch directory, one tar writer, one `ar` writer, one
  hex encoder, and one pseudoterminal reader, replacing between two and five
  copies each.
- One splitter for a path that names something inside a tree, over the bytes
  such a path is.
- One `openat2` for opening a directory the kernel keeps inside a tree, with
  the containment flag and the descriptor's access as its arguments.
- `fcage` states the `--timeout` escalation once, as a value both of its waits
  drive: the plain blocking wait and the terminal relay, which must keep moving
  bytes while the escalation happens.
- Two guards hold the workspace to its shared vocabulary, which
  `CONTRIBUTING.md` now lists as a table rather than as prose.
- `provision::digest` digests under a named algorithm.
- Both plan formats are pinned by a golden document as well as by a round trip.
- `deb-layer-pipeline` names each component's output directory and layer upper
  by its position as well as its last path segment. Two `--component` paths
  ending in the same segment — `a/src` and `b/src` — shared both.
- The `features` job documents the whole feature powerset, so a doc link that
  resolves only under `--all-features` fails there rather than in a consumer's
  build.
- `tools/check-idioms.py` scans the crates' examples as well as their `src`
  trees.
- `provision::containment` owns the create-over-what-is-already-there answer,
  which the extractor and the host-side `Rooted` each spelled: the same unlink-
  and-retry, the same attempt bound, the same rationale in both comments,
  differing only in what a failure was called.
- `provision::alpine::version::name_of` is where a dependency entry's name
  ends.

## [0.2.0] - 2026-08-06

### Security

- A read-only bind is a boundary. The command enters a nested user namespace
  before it hardens, and the kernel locks a mount's flags exactly when it
  copies a mount tree into a new user namespace — so past that point no
  restriction on a mount the sandbox established can be lifted.
- The sandbox's root mount carries `nosuid`, so a set-user-ID or set-group-ID
  binary in the rootfs confers nothing on the command that executes it, and a
  file capability recorded on one is ignored. A provisioned rootfs applies the
  tree's permission bits verbatim, so a Debian or Alpine root ships set-user-ID
  binaries owned by in-namespace uid 0; a non-root `run_as` identity could
  otherwise execute its way back through one.
- The Debian bootstrap's host-side steps are contained to the tree they write
  into. They interleave with the dpkg waves — a statoverride seed, the
  ownership stubs, the finished rootfs's apt sources — so most of them run
  after arbitrary maintainer scripts have executed inside a cage rooted at that
  tree, as root of its namespace.
- **Breaking.** `trust_unsigned` requires a transport that authenticates what
  it serves: every mirror of an unsigned repository must be `file://` or
  `https://`, compared case-insensitively, and any other scheme is refused at
  `build`. The guard previously refused the literal prefix `http://`.
- No caller descriptor survives the command's `execve`. A `Stdio::Fd`
  disposition's descriptor is deliberately kept through the launch's sweep so
  the command stage can copy it onto a standard stream, and it was then left as
  it was — surviving the exec at whatever number the caller held it at, which
  contradicts both the crate's "a descriptor table holding only its standard
  streams" and the sweep's own contract.
- A fetch is bounded by the size its verified source declares. The signed
  release records the length of every index and the index the length of every
  package, and both were discarded: an index fetch was bounded only by the
  built-in fetcher's two-gigabyte ceiling, or by nothing at all for a caller-
  supplied transport, while the release that named it said it was a few
  megabytes.
- An index-supplied pool path may not percent-encode a traversal.
  `pool/%2e%2e/%2e%2e/etc/passwd` is non-empty, relative, all-graphic and
  carries no `..` component as written, so it passed a check whose documented
  claim is that a `Filename:` cannot escape a mirror root — and a server that
  decodes before resolving may serve something above that root.

### Added

- `FetchRequest::sized` states the size a resource is expected to be, and
  `FetchRequest::size` reports it.
- `DebianBuilder::pin` holds a resolution to the versions a previously resolved
  `Plan` recorded, where `plan` replaces the resolution outright.
- A plan reports what the archive says each package weighs and which source
  package it was built from.
- A tree written under the single-identity map is removed through that map when
  the plain removal is refused.
- A pseudoterminal of the sandbox's own.
- `Error::Terminal` and `Error::TerminalsExhausted`, the latter for a host that
  has run out — `/proc/sys/kernel/pty/max` states the ceiling — and
  `SetupStep::SetControllingTerminal`.
- `fcage`: `--terminal`, which allocates a pseudoterminal for the sandbox,
  copies this terminal's current size into it, and relays the two.
- `CageBuilder::stdout` and `CageBuilder::stderr`, with `get_stdout` and
  `get_stderr` beside them, and the same pair on `RestrictionBuilder`.
- `ConfigError::StreamAttachmentConflict`, for a launch that attaches a conduit
  of its own to a stream the sandbox directs elsewhere.
- `ResolvedInputs::streams`, reporting where each of the three standard streams
  is wired, as the new `ResolvedStreams` and `ResolvedStdio` types.
- `ConfigError::OverlayDirUnowned`, for an overlay layer directory already
  occupied by something other than a directory the calling user owns, and
  `ConfigError::OverlayUpperIsRoot`, for an upper at the filesystem root —
  which has no parent for the work directory beside it, and would put the
  sandbox's writes over the whole host root.
- `RangeMapBlocker::SubordinateAllocationUnknown`, for a host where the
  subordinate allocation could not be determined at all — `getsubids` failing,
  or `nsswitch.conf` sourcing subordinate ids from a module beyond `files` with
  `getsubids` not installed.
- `SetupStep::NewSession`, naming the launch's session change in a setup error.
- `ProvisionError::EntryRefused`, for an entry that cannot be handled for a
  reason that is not a containment failure: a malformed archive (a path
  component that is not a directory, a symbolic link with no target), a source
  tree past a limit the copy protocol carries, or a source id the destination's
  identity map has no place for.
- A repository's suite and components, and a bootstrap's architecture, are
  checked when the repository or the builder is built.
- A signing subkey is admitted only when its binding carries the subkey's own
  back signature, as RFC 9580 requires.
- A release signature made with a public-key algorithm below the floor is
  refused: DSA outright, and RSA under 2048 bits.
- A signature carrying a critical subpacket that cannot be interpreted is
  refused, as RFC 9580 requires.
- A release signature dated before its signing key existed is refused, closing
  the key's validity window at the end the expiry check does not.
- Release signatures, subkey bindings and back signatures made with MD5, SHA-1
  or RIPEMD-160 are refused.
- `ResolvedArchive` records the component key that made the release signature
  in a new `signing_key` field, written to a plan document as `Signing-Key`.

### Changed

- The Debian bootstrap's host-side steps state the modes they write rather than
  taking them from the process umask: `0755` for a directory it creates, `0644`
  for a file, and the mode already stated for a script or a shadow file.
- The guide gains [what the sandbox does not
  hide](https://gregordinary.github.io/ferroday-cage/how-the-sandbox-is-built.html#what-the-sandbox-does-not-hide).
- **Breaking.** `ResolvedArchive::signed_by`, and a plan document's `Signed-
  By`, name the verifying certificate's primary key rather than the subkey that
  made the signature. It is the identity a keyring entry is named by and the
  one to pin a repository against, and unlike the signing key it survives an
  archive rotating its subkey. The subkey is still reported, as `signing_key`.
- **Breaking.** A container requires a procfs wherever its nested user
  namespace's identity map is established through one, by path, and a profile
  that mounts none is then refused at build time with the new
  `ConfigError::NestedUsernsNeedsProcfs`. The managed profile mounts one by
  default; this is reachable only from a profile that sets
  `managed_mounts(false)` or `mount_proc(false)` and declares no procfs of its
  own.
- **Breaking.** The command holds no capability over the namespaces the sandbox
  created, because it is now root of a *child* of the user namespace that owns
  them. In practice: it cannot bind a TCP port below 1024, cannot open a raw
  socket or send ICMP — `ping` no longer works inside a sandbox — and cannot
  change the hostname or reconfigure the network interfaces the setup brought
  up.
- **Breaking.** Every launch holds two user namespaces rather than one, and a
  namespace is charged against `user.max_user_namespaces` at every level up to
  the initial namespace.
- `SetupStep` gains eight variants for the new steps: `NestedUnshare`,
  `NestedDenySetgroups`, `NestedWriteGidMap`, `NestedWriteUidMap`,
  `AwaitNestedIdentityMap`, `OpenSandboxProcfs`, `NestedMapGate`, and
  `NosuidRootfs`.
- **Breaking.** `Stdin` is renamed `Stdio`, and `CageBuilder::stdin`,
  `CageBuilder::get_stdin`, and `RestrictionBuilder::stdin` take and return it.
  One enum now serves all three standard streams, so the name no longer claims
  less than the type covers, and the session rule and the descriptor-sharing
  semantics have one home rather than two.
- The curated seccomp policy denies `ioctl` for the `TIOCSTI` and `TIOCLINUX`
  requests, the two that write to a terminal's input queue, and allows it
  otherwise.
- An overlay work directory on a different filesystem from the upper is refused
  at build time, naming the work directory, rather than failing the mount with
  a bare `EXDEV` from a syscall the caller never issued.
- The subordinate-id helpers are resolved to an absolute path by the same
  lookup `host::range_map_blocker` uses to judge their privilege, and that path
  is what executes.
- `Terminal::size` leaves a zero dimension at its default rather than passing
  it through.
- **`fcage`.** The `--terminal` relay blocks `SIGTTOU`.
- The overlay documentation no longer steers callers at `/var/tmp`, which is
  mode `1777` everywhere.
- A package is downloaded and installed without ever being held in memory.
- A self-signature dated in the future no longer governs a key's expiry.
- A signature refused by a validity gate — a hash or public-key algorithm below
  the floor, a missing creation time, a retired signing key, a signature that
  has itself expired — is now a `DebianError::Signature` rather than a
  `DebianError::Release`.
- A subkey that could not verify a release now says why.
- The zstd decoder bounds each frame's window through `ruzstd` rather than
  reading the window out of the frame header itself.
- `flate2`'s backend is named in the manifest rather than left to the crate's
  default, so a build without the `debian` feature reaches gzip through
  `miniz_oxide`, which forbids unsafe code outright.
- `lzma-rust2` moves to 0.18, `ruzstd` to 0.9, and `sha2` to 0.11. `fcage`
  reads profiles through `toml` 1.1. No public API changes.

### Fixed

- The built-in fetcher reads a response's status line only from a line that
  begins `HTTP/`.
- A run-as identity sets no-new-privileges, in every build of the library and
  whatever else the sandbox requests.
- **`fcage`.** `--terminal` no longer spins at 100% CPU when `fcage`'s own
  standard input is a pipe whose writer has closed, or names no open file at
  all.
- The network stack's tap helper closes its inherited descriptor table before
  joining the sandbox's namespaces.
- **`fcage`.** The `--terminal` relay's signal descriptor decodes the signal
  number in the host's byte order rather than little-endian, and a record
  naming a number the build has no name for is skipped rather than ending the
  drain for that wake.
- The command's standard output and standard error can be directed somewhere,
  which closes the rest of the caller's terminal.
- A sandboxed command that does not inherit the caller's standard input no
  longer reaches the caller's terminal.
- The supervisor waits for any child rather than for any child of its own
  process group.
- A launch that fails after its mount targets are created no longer leaves them
  behind.
- The mount targets a launch creates are judged, and removed, inside the root
  rather than against the host's.
- An overlay's upper and work directories are no longer adopted from an entry
  the calling user does not own.
- `unique_hex` keeps its uniqueness claim when `getrandom` fails or returns
  short. Its result was whatever `getrandom` wrote over a pid seed, so on a
  host without it every call within one process returned the same string.
- A subordinate map no longer emits more extents than a map file can carry.
- One unparsable line in `/proc/self/uid_map` no longer disables
  `DirectMapper`'s coverage check for both id spaces.
- `Running::wait` returns an error rather than panicking if the pump ever
  reports no outcome for an unbounded wait, and the pump checks for its
  observer before reading a captured stream rather than after — where a zero-
  length buffer would have taken the read for end-of-file and discarded the
  output, masking the mismatch the check exists to catch.
- A `.deb` handed to `Pool::publish` no longer chooses where in the pool it is
  written.
- A `.deb`'s control file can no longer dictate its own `Packages` entry.
- The derived dpkg statoverride records each path once. dpkg treats two records
  for one path as an unrecoverable fatal error — `dpkg-statoverride --list`
  aborts, and with it every dpkg wave after the file is written — and an
  install set reaches that honestly: two selected packages can ship one path,
  since the resolver reads `Depends` and `Provides` and never `Conflicts` or
  `Replaces`; one `data.tar` may list a path twice; and a layered build's
  increment may re-ship a path its base already overrode.
- A bootstrap that fails partway no longer leaves its downloaded packages
  beside the rootfs it did not publish.
- A `stage_layer` that fails disposes of the overlay upper it created, and of
  the package cache beside it.
- A pinned `Plan` whose package names an archive index past the plan's own
  archive list is refused when the provisioner is built, rather than panicking
  partway through a download.
- A `file://` URL naming a host other than this one is refused.
- A `SHA256` line of a `Release` whose digest is not 64 lowercase hex
  characters is dropped rather than carried.
- A tar header's mode is refused rather than wrapped when the GNU base-256 form
  carries a negative value, as the uid and gid beside it already were.
- `CopyIn` computes a mapped id in the width its own containment test uses. An
  identity-map extent whose `inside + count` passes `u32::MAX` overflowed — a
  panic in a debug build, a wrapped id in a release one.
- A bootstrapped rootfs's own root directory is mode `0755`, the mode `base-
  files` gives `/`, rather than the mode of whichever package was extracted
  last.
- A file bind whose target the rootfs ships as a symbolic link no longer
  creates a file at the link's destination.
- A file bind's created target carries mode `0644` exactly, rather than that
  mode narrowed by the launching process's umask.
- A copy the in-map child refuses reports the step the child failed at, not the
  broken pipe the walk saw afterwards.
- A copy-in frame naming an entry with a NUL inside it is refused rather than
  read as the prefix before it.
- A symbolic link copied into a rootfs carries the modification time its frame
  names, its own rather than its target's. It was decoded and dropped, so every
  copied link was stamped at the moment of the copy.
- The overlay support probe closes the descriptors it inherited before it runs,
  as the export, copy-in, and removal children each do.
- The export, copy-in, and removal children ignore `SIGPIPE` rather than being
  terminated by it.
- An archive certificate whose primary key has expired no longer verifies a
  release through one of its signing subkeys.
- A release signature that carries no creation time is refused.
- Every signature a keyring key made over a release is judged, not only the
  first that verifies against it.
- A signature expiration of zero seconds no longer expires a signature at the
  instant it was made. Zero and an absent subpacket are the two wire forms of
  "does not expire", as they already were for a key expiration.

## [0.1.4] - 2026-08-03

### Fixed

- An archive whose signing key had its expiration removed by a later self-
  signature verifies again.
- `provision::CopyIn`'s type documentation described the identity translation
  backwards, saying a source tree's ids are interpreted as in-rootfs ids.
- `fcage`: a profile setting `resolv-conf` or `managed-mounts` now governs the
  `resolv.conf` composed for `--netstack`, as the matching flag always has.
- The native network stack no longer holds a flow slot for the ten seconds a
  finished TCP exchange spends in `TIME_WAIT`.
- The native network stack no longer acts on IPv4 fragments.
- A UDP reply is no longer lost when the guest's receive ring is momentarily
  full.
- The native network stack documented every refused TCP destination as answered
  with a reset.

### Changed

- The mirror setters document that the built-in fetcher speaks `http://` and
  `file://` only, so an `https://` mirror needs a transport supplied through
  `DebianBuilder::fetcher`.
- `fcage`: the warning raised when the host's nameservers are all on loopback
  no longer claims the sandbox has no working DNS.
- `fcage`: `--netstack-host-loopback` documents that it maps the gateway onto
  `127.0.0.1` alone, so a resolver on any other loopback address is not reached
  — including systemd-resolved's `127.0.0.53` stub, the configuration that
  raises the loopback-nameserver warning.
- `fcage`: `--no-resolv-conf` records that it opts out of the `resolv.conf`
  `--netstack` composes, not only the bind `--share-net` makes.

## [0.1.3] - 2026-08-03

### Added

- `provision::CopyIn` copies a host directory tree into a rootfs with each
  entry created under the identity map the rootfs is owned through.
- `Plan::to_document` and `Plan::parse_document` are the plan's on-disk form,
  in the archive's own deb822 control format.
- `DebianBuilder::plan` installs a previously resolved `Plan` verbatim. The
  bootstrap fetches exactly the packages the plan records, by the digests it
  records, and never touches a release or a package index.
- `Plan` records the archive state it resolved against, as `Plan::archives`:
  one `ResolvedArchive` per configured repository, carrying the mirror that
  served, the suite and components, the SHA-256 of the verified release body,
  the release's `Date` and `Valid-Until`, and the fingerprint of the key that
  verified it.
- `provision::debian::foreign_interpreter` reports the `qemu-user` interpreter
  a foreign-architecture binary is executed through, as an `Interpreter`
  carrying the qemu target name, the registered path, that path canonicalized,
  whether the handler is enabled, and its flag letters.
- `Debian::available` reports the names a configured set of archives offers, as
  an opaque `Available` answering `contains` and `providers`.
  `Observed::available` is the reporting form.
- `Tarball` reads pre-POSIX v7 archives, alongside the ustar, GNU, and pax
  dialects it already read. v7 is the subset rather than a separate format: a
  header's first 257 bytes are laid out identically, and what v7 lacks is
  everything after them — the magic, the version, `uname`/`gname`, the device
  numbers, and the `prefix`.
- `ResolvedInputs` records the sandbox's root and the posture the launch puts
  the command under: `root`, `identity`, `network`, `rlimits`, and `hardening`,
  alongside the `env` and `mounts` it already carried.
- `Pool::date` pins the `Date` the emitted `Release` carries, in Unix seconds.
- `fcage` gains `--export-rootfs DIR`, which writes a provisioned rootfs to a
  tar archive and exits.
- `fcage` answers an unrecognized option with the nearest flag it knows, where
  one is near enough to be worth offering:
- `Pool::origin`, `Pool::label`, and `Pool::description` set the release's
  identity fields.
- `Debug` on the provisioning types that lacked it: `Pool`, `Export`,
  `Provision`, `Remove`, `Debian`, `DebianBuilder`, `RepositoryBuilder`, and
  `Observed`.

### Changed

- A Landlock grant naming no access at all — `landlock_fs(FsAccess::empty(),
  ..)` or `landlock_net(NetAccess::empty(), ..)` — is refused at build with
  `ConfigError::LandlockGrantEmpty`.
- `Limit` implements `Ord` by hand, so `Limit::UNLIMITED` compares above every
  finite limit as its documentation says.
- A network stack whose helper builds the tap but cannot hand its descriptor
  back reports `NetStackError::TapHandoff` rather than `TapConfigure`.
- `fcage` ties the sandbox to its own lifetime by default: `--stop-with-caller`
  is now on, and `--no-stop-with-caller` opts out.
- `fcage --netstack` composes no `resolv.conf` under `--no-managed-mounts`,
  whose promise is that the sandbox carries exactly the binds the command line
  names.
- A mount target the launch has to create as an empty file does not outlive the
  sandbox.
- A pool stores a `.deb` under a filename without the version's epoch, as the
  archive convention has it, where it previously encoded the epoch's colon as
  `%3a`.
- A `Repository`'s rendering names its trust anchor as `Signed(N bytes)` or
  `Unsigned`, where it previously showed `"signed"` or `"unsigned"`. Debug
  output is not covered by the stability promise.
- `fcage --help` groups its options under section headers — provisioning,
  profiles and mounts, identity and limits, the command's process, networking,
  hardening, the toggles that turn off what is on by default, and help — rather
  than presenting one flat list of roughly two hundred lines.

### Fixed

- The native network stack delivers a transfer that ends in a prompt close.
- The native network stack no longer shuts a flow's host write side down before
  the guest's handshake completes.
- A profile naming both `rootfs` and an `[overlay]` table is refused with
  `ConfigError::RootContradiction`.
- An export or removal child closes the descriptors it inherited, keeping only
  its own stream and gate.
- The Debian mirror walk advances past an unsuccessful HTTP status.
- A UDP reply larger than one packet is dropped at the relay, where the ceiling
  is documented, rather than handed to an interface that discards it at egress
  with no diagnostic at all.
- `fcage` no longer takes a command's own `--export-rootfs` or `--remove-
  rootfs` for its own.
- `fcage` no longer answers an option of another mode by suggesting the flag it
  has just refused: `--export-to` given to a launch now names the mode that
  accepts it.
- `fcage --remove-rootfs --help` prints the help rather than taking `--help` as
  the tree to delete. `fcage --export-rootfs --help` did the same, silently.
- `fcage` refuses a launch flag on a provisioning run that names no command,
  where it previously accepted and dropped every one of them.
- Concatenated gzip members all decode. Only the first was read, and because a
  tar reader tolerates a missing terminator at end of input, a concatenated
  `.tar.gz` provisioned a silently incomplete rootfs.
- A pax `uid` or `gid` record is honoured.
- A held package (`hold ok installed`) counts as installed in a base layer, so
  a layered Debian build no longer re-unpacks it.
- Excluding a package that is also a provided virtual name falls through to a
  provider instead of failing the resolution, which is what apt's own
  deselection does.
- An identity map extent ending exactly at `u32::MAX` is refused at build, as
  the kernel refuses the id `(u32)-1`, rather than failing when the map is
  applied.
- A malformed `Valid-Until` fails freshness rather than reading as a slightly
  wrong deadline: an out-of-range day no longer rolls into the next month, and
  a zone offset past 23 hours is refused.
- An HTTP redirect to another port on the same host is refused with the same-
  origin policy, which previously compared hosts alone.
- A whitespace-only line separates deb822 stanzas, as it does for every other
  reader of the format.
- `Pool::publish` writes the `Release` field `Date`, which the Debian
  repository format requires and which the emitted release previously omitted.
- `Pool::publish` writes a `Release` describing the whole suite.
- A repository declaring more than one component resolved only the first
  package of each component after the first.
- `Pool` refuses a suite, component, or architecture it cannot write.
- The default fetcher refuses a response whose header section ends without the
  blank separator.
- The default fetcher refuses a `Content-Length` it cannot use: one that does
  not parse, one past `u64`, or a repeat contradicting the first.
- The default fetcher tries every address a mirror's host resolves to, rather
  than the first alone, and reports the last failure only when none connects.
- The managed `resolv.conf` placeholder is recorded against the path the file
  is actually created at.
- The tree-copy child refuses a frame stream that ends with directories still
  open.
- A directory the extraction implies but no archive entry names is left
  traversable when it is created for the overlay walk, which runs no later mode
  pass to widen it from the `0700` it is created at.

## [0.1.2] - 2026-07-30

### Added

- `fcage` gains `--remove-rootfs DIR`, which deletes a provisioned rootfs and
  exits, including one a range-mapped sandbox wrote and a plain `rm -rf` cannot
  remove.
- `Pool` reports the layout it owns: `mirror_url` gives the `file://` URL that
  declares the pool as a `Repository`, and `dir`, `dists_dir`, and
  `release_path` give the paths a caller signing the pool needs.

### Changed

- `Pool::publish` removes any `InRelease` or `Release.gpg` the suite carries
  before writing a new `Release`, so a signature made over a superseded release
  cannot outlive it.
- A mount point the sandbox has to create carries the mode of the directory it
  stands for, applied exactly: `1777` for `/tmp` and `/dev/shm`, `0755` for
  `/dev` and `/proc`, and `0755` for a directory created on the way to either.
- The `/etc/resolv.conf` target that host networking creates when the rootfs
  ships no resolver configuration is removed once the sandbox is gone, rather
  than left in the tree.

### Fixed

- A mount point the sandbox creates no longer takes its mode from the launching
  process's umask.

## [0.1.1] - 2026-07-26

### Changed

- Both crates carry keywords chosen for how the registry is actually searched,
  and the README states the boundary against container runtimes.

## [0.1.0] - 2026-07-26

Initial public release. The [README](README.md) describes what the library
does, and the [guide](https://gregordinary.github.io/ferroday-cage/) covers
it in full.

[Unreleased]: https://github.com/gregordinary/ferroday-cage/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/gregordinary/ferroday-cage/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/gregordinary/ferroday-cage/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/gregordinary/ferroday-cage/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/gregordinary/ferroday-cage/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/gregordinary/ferroday-cage/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/gregordinary/ferroday-cage/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/gregordinary/ferroday-cage/compare/v0.4.5...v0.5.0
[0.4.5]: https://github.com/gregordinary/ferroday-cage/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/gregordinary/ferroday-cage/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/gregordinary/ferroday-cage/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/gregordinary/ferroday-cage/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/gregordinary/ferroday-cage/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/gregordinary/ferroday-cage/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/gregordinary/ferroday-cage/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/gregordinary/ferroday-cage/compare/v0.1.4...v0.2.0
[0.1.4]: https://github.com/gregordinary/ferroday-cage/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/gregordinary/ferroday-cage/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/gregordinary/ferroday-cage/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/gregordinary/ferroday-cage/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/gregordinary/ferroday-cage/releases/tag/v0.1.0
