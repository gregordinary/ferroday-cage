//! What the kernel has registered for running foreign binaries.
//!
//! A bootstrap for an architecture the host cannot execute runs the target's
//! own binaries — `dpkg` and its maintainer scripts, `busybox` and its install
//! scripts — through a `qemu-user` handler the kernel dispatches to. Whether
//! that works is a property of `/proc/sys/fs/binfmt_misc` rather than of any
//! distribution, so it is asked once here, of a table each layer states its own
//! architecture names in ([`Architectures`]).
//!
//! The handler must carry the fix-binary (`F`) flag. That flag makes the kernel
//! open and hold the interpreter when the handler is registered, so it keeps
//! working after a cage pivots into the target rootfs, where the interpreter's
//! own path no longer resolves. Without it a foreign bootstrap would need the
//! interpreter copied into the tree being built, which the launch path never
//! does.
//!
//! A handler's name is free text: Debian registers `qemu-aarch64`, another
//! distribution `qemu-aarch64-static`, and an administrator anything at all. The
//! kernel chooses one by matching the first bytes of the file it is asked to run
//! against each registration's magic, so a target's handler is found here the
//! same way ([`Registration::runs`]), by the header the target's executables
//! begin with ([`elf_header`]).
//!
//! Where several enabled registrations match, the kernel runs the one
//! registered last, passing over a disabled one. Its files do not show that
//! order, so which of several it takes is a question nothing here can answer.
//!
//! The registrations live in the kernel, and the `binfmt_misc` filesystem is
//! only where they are read. A container that has not mounted it still runs
//! foreign binaries through the host's handlers, so a missing mount is a
//! question the preflight cannot answer rather than a missing handler, and so is
//! a registration it cannot read. Neither refuses a run.

use std::path::PathBuf;

use super::digest::unhex;

/// Where `binfmt_misc` is mounted, holding one file for each registration.
const REGISTRATIONS: &str = "/proc/sys/fs/binfmt_misc";

/// `binfmt_misc`'s host-wide switch, among the registrations.
const STATUS: &str = "status";

/// The file a registration is made by writing, among the registrations.
const REGISTER: &str = "register";

/// Why a foreign binary cannot run through the host's handlers.
#[derive(Debug, PartialEq, Eq)]
enum Missing {
    /// The kernel has no handler for the architecture at all.
    Unregistered,
    /// The handler registered under this name is the architecture's, and this
    /// is what is wrong with it.
    Unusable(String, &'static str),
    /// `binfmt_misc` is switched off host-wide, so no handler runs whatever is
    /// registered.
    Disabled,
    /// Two enabled handlers run the architecture's binaries, the first carrying
    /// the fix-binary flag and the second not, and the kernel takes the one
    /// registered last, which the registrations do not show.
    Ambiguous(String, String),
}

/// What `binfmt_misc`'s own status file says, where it could be read.
#[derive(Debug, PartialEq, Eq)]
enum Interface {
    /// Mounted, and handing foreign binaries to their handlers.
    Enabled,
    /// Mounted, and switched off host-wide.
    Disabled,
    /// Not mounted where this process looks. That says nothing about the
    /// registrations, which the kernel holds whether or not it is mounted.
    Unmounted,
}

/// One architecture a layer's archive publishes, by the archive's own name for
/// it: a row of its [`Architectures`].
pub(crate) struct Architecture {
    name: &'static str,
    machines: &'static [&'static str],
    qemu: &'static str,
}

impl Architecture {
    /// The architecture the archive publishes under `name`: native to a host
    /// `uname` gives one of `machines`, and run elsewhere by the `qemu-user`
    /// interpreter for `qemu`, qemu's name for the target.
    pub(crate) const fn new(
        name: &'static str,
        machines: &'static [&'static str],
        qemu: &'static str,
    ) -> Architecture {
        Architecture {
            name,
            machines,
            qemu,
        }
    }
}

/// The architectures a layer's archive publishes, which its layer states as a
/// table: the names are each archive's own, and what is asked of them is not.
pub(crate) struct Architectures(pub(crate) &'static [Architecture]);

impl Architectures {
    /// The host's architecture, by the archive's name for it.
    ///
    /// It comes from `uname` rather than from `std::env::consts::ARCH`, which
    /// is the architecture the calling binary was compiled for.
    pub(crate) fn host(&self) -> String {
        let uname = rustix::system::uname();
        self.of_machine(&uname.machine().to_string_lossy())
            .to_string()
    }

    /// The architecture a `uname` machine name names, or the machine name
    /// itself where the table has none for it.
    ///
    /// Separate from [`host`](Self::host) so the mapping can be stated for a
    /// machine this one is not: what a name maps to is a fact about the
    /// architecture rather than about the host reading it.
    pub(crate) fn of_machine<'a>(&self, machine: &'a str) -> &'a str {
        self.0
            .iter()
            .find(|row| row.machines.contains(&machine))
            .map_or(machine, |row| row.name)
    }

    /// The `qemu-user` interpreter that runs `architecture`'s binaries, or
    /// `None` where the table has no such architecture.
    pub(crate) fn interpreter(&self, architecture: &str) -> Option<&'static str> {
        self.0
            .iter()
            .find(|row| row.name == architecture)
            .map(|row| row.qemu)
    }

    /// Whether a `host` CPU executes `target` binaries with no emulation.
    ///
    /// Identical architectures always do. Beyond that, an x86-64 host runs
    /// 32-bit x86 binaries through the near-universal IA-32 compatibility mode
    /// (`CONFIG_IA32_EMULATION`), so a full 32-bit bootstrap on it needs no
    /// qemu. The relation is directional: a 32-bit host cannot run x86-64.
    /// Other nominally-compatible pairs, a 64-bit ARM host running 32-bit ARM,
    /// say, depend on optional kernel support (AArch32 at EL0) that is absent
    /// on many hosts, so they are treated as foreign and left to require an
    /// explicit binfmt handler.
    pub(crate) fn runs_natively(&self, host: &str, target: &str) -> bool {
        host == target
            || (self.interpreter(host) == Some("x86_64")
                && self.interpreter(target) == Some("i386"))
    }

    /// Why a full bootstrap for `target` cannot run on a `host` host, as the
    /// message a caller is shown, or nothing where it can.
    ///
    /// A bootstrap the host runs natively needs nothing. A foreign one runs the
    /// target's own binaries through a `qemu-user` handler, which is what
    /// [`preflight`] asks after.
    pub(crate) fn preflight(&self, host: &str, target: &str) -> Result<(), String> {
        if self.runs_natively(host, target) {
            return Ok(());
        }
        preflight(host, target, self.interpreter(target))
    }
}

/// Why a full bootstrap for a foreign `target` cannot run on a `host` host, as
/// the message a caller is shown, or nothing where it can.
///
/// `interpreter` is the `qemu-user` interpreter that runs `target`, or `None`
/// where no qemu target covers it. `binfmt_misc` must be enabled, and a handler
/// for the target's executables registered, enabled, and carrying the
/// fix-binary flag. A refusal names the remedy and the builder's `extract_only`
/// as the alternative.
///
/// Where `binfmt_misc` is not mounted, or a registration that may be the
/// target's cannot be read or judged, the run proceeds. A handler the host
/// lacks then fails the first foreign binary the bootstrap runs, with
/// `ENOEXEC`, rather than this check refusing a run the host's registrations
/// would carry.
fn preflight(host: &str, target: &str, interpreter: Option<&str>) -> Result<(), String> {
    let Some(interpreter) = interpreter else {
        return Err(format!(
            "a full bootstrap for {target} on a {host} host needs a qemu-user binfmt handler, and \
             {target} is not a known qemu target; use extract_only instead"
        ));
    };
    judge(interface(), &registrations(), elf_header(interpreter))
        .map_err(|missing| refusal(host, target, interpreter, missing))
}

/// The message a caller is shown for `missing`, a handler the host lacks.
fn refusal(host: &str, target: &str, interpreter: &str, missing: Missing) -> String {
    match missing {
        Missing::Unregistered => format!(
            "a full bootstrap for {target} on a {host} host needs the qemu-{interpreter} binfmt \
             handler registered (install qemu-user-static and binfmt support); use extract_only \
             to lay out the root filesystem without running its binaries"
        ),
        Missing::Unusable(name, reason) => format!(
            "the binfmt handler for {target}, {name}, is registered but {reason}; a foreign \
             bootstrap needs it enabled and registered with the fix-binary (F) flag"
        ),
        Missing::Disabled => format!(
            "a full bootstrap for {target} on a {host} host needs binfmt_misc enabled, and \
             {REGISTRATIONS}/{STATUS} reads disabled (writing 1 to it as root enables it); use \
             extract_only to lay out the root filesystem without running its binaries"
        ),
        Missing::Ambiguous(fixed, unfixed) => format!(
            "two binfmt handlers for {target} are enabled, {fixed} with the fix-binary (F) flag \
             and {unfixed} without it, and the kernel runs whichever was registered last, which \
             binfmt_misc does not show; a foreign bootstrap needs every enabled handler for \
             {target} to carry the flag, so disable or remove {unfixed}"
        ),
    }
}

/// The registration the kernel runs `interpreter`'s foreign binaries through,
/// or `None` where none is seen, or where which it is cannot be told.
pub(crate) fn handler(interpreter: &str) -> Option<Registration> {
    let header = elf_header(interpreter)?;
    chosen(
        registrations()
            .into_iter()
            .filter_map(|(_, registration)| registration)
            .filter(|registration| registration.runs(&header) == Some(true))
            .collect(),
    )
}

/// Of the registrations that run an architecture's binaries, in the order of
/// their names, the one the kernel runs them through: the one enabled, since
/// the kernel passes over a disabled one, or, where none is, the first, which
/// says what there is to turn on.
///
/// `None` where several are enabled and they name another interpreter or carry
/// other flags. The kernel runs the one registered last, an order its files do
/// not show, so the answer would be a guess.
fn chosen(matching: Vec<Registration>) -> Option<Registration> {
    let (enabled, disabled): (Vec<Registration>, Vec<Registration>) = matching
        .into_iter()
        .partition(|registration| registration.enabled);
    let alike = enabled.windows(2).all(|pair| {
        (&pair[0].interpreter, &pair[0].flags) == (&pair[1].interpreter, &pair[1].flags)
    });
    match enabled.is_empty() {
        true => disabled.into_iter().next(),
        false => alike.then(|| enabled.into_iter().next()).flatten(),
    }
}

/// The preflight's decision, from what `binfmt_misc` reported: its status,
/// `None` where that could not be read, its registrations as [`registrations`]
/// returns them, and the header the target's executables begin with.
///
/// A status that could not be read decides nothing, and the registrations are
/// judged as they stand. The kernel passes over a disabled registration, and
/// takes the last registered of the enabled ones that match, which their files
/// do not show: so the target's binaries run where every enabled handler for
/// them carries the fix-binary flag, and a run is refused where only some do,
/// since which of them runs cannot be told. One that cannot be judged may be
/// the target's, so with no usable handler in sight it leaves the question
/// open, and the run proceeds.
fn judge(
    interface: Option<Interface>,
    registrations: &[(String, Option<Registration>)],
    header: Option<ElfHeader>,
) -> Result<(), Missing> {
    match interface {
        Some(Interface::Unmounted) => return Ok(()),
        Some(Interface::Disabled) => return Err(Missing::Disabled),
        Some(Interface::Enabled) | None => {}
    }
    let Some(header) = header else {
        return Ok(());
    };
    let mut open = false;
    let mut usable = None;
    let mut unfixed = None;
    let mut disabled = None;
    for (name, registration) in registrations {
        let judged = registration
            .as_ref()
            .and_then(|registration| Some((registration, registration.runs(&header)?)));
        match judged {
            None => open = true,
            Some((_, false)) => {}
            Some((registration, true)) => match check(registration) {
                Ok(()) => {
                    usable.get_or_insert_with(|| name.clone());
                }
                Err(reason) => {
                    let slot = match registration.enabled {
                        true => &mut unfixed,
                        false => &mut disabled,
                    };
                    slot.get_or_insert_with(|| (name.clone(), reason));
                }
            },
        }
    }
    match (usable, unfixed) {
        (Some(_), None) => Ok(()),
        (Some(fixed), Some((unfixed, _))) => Err(Missing::Ambiguous(fixed, unfixed)),
        (None, _) if open => Ok(()),
        (None, Some((name, reason))) => Err(Missing::Unusable(name, reason)),
        (None, None) => Err(disabled.map_or(Missing::Unregistered, |(name, reason)| {
            Missing::Unusable(name, reason)
        })),
    }
}

/// What `binfmt_misc`'s status file says, or `None` where it could not be
/// read or says something other than `enabled` or `disabled`.
fn interface() -> Option<Interface> {
    match std::fs::read_to_string(format!("{REGISTRATIONS}/{STATUS}")) {
        Ok(status) => match status.trim() {
            "enabled" => Some(Interface::Enabled),
            "disabled" => Some(Interface::Disabled),
            _ => None,
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(Interface::Unmounted),
        Err(_) => None,
    }
}

/// Every registration the kernel holds, by name and in the order of the names,
/// each `None` where it could not be read: a restrictive mount or a security
/// module can refuse one, and it is there all the same.
///
/// Empty where nothing is registered or `binfmt_misc` is not mounted, which the
/// status file tells apart. A directory that cannot be listed is one
/// registration that could not be read, under the directory's own name.
fn registrations() -> Vec<(String, Option<Registration>)> {
    let entries = match std::fs::read_dir(REGISTRATIONS) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(_) => return vec![(REGISTRATIONS.to_string(), None)],
    };
    let mut found: Vec<(String, Option<Registration>)> = entries
        .filter_map(Result::ok)
        .map(|entry| (entry.file_name().to_string_lossy().into_owned(), entry))
        .filter(|(name, _)| name != STATUS && name != REGISTER)
        .map(|(name, entry)| {
            let read = std::fs::read_to_string(entry.path());
            (name, read.ok().map(|text| parse(&text)))
        })
        .collect();
    found.sort_by(|(a, _), (b, _)| a.cmp(b));
    found
}

/// The bytes an executable begins with: the `e_ident` of its ELF header, its
/// type and its machine, which is as far as the registrations of `qemu-user`'s
/// interpreters look.
type ElfHeader = [u8; 20];

/// The header the executables of the architecture qemu calls `interpreter`
/// begin with, or `None` for one this does not know, whose handler cannot be
/// judged.
///
/// Position-independent, as a distribution's programs are. A registration masks
/// the bit that tells one from an executable at a fixed address.
fn elf_header(interpreter: &str) -> Option<ElfHeader> {
    const ELF32: u8 = 1;
    const ELF64: u8 = 2;
    const LITTLE: u8 = 1;
    const BIG: u8 = 2;
    const ET_DYN: u16 = 3;

    // The class and byte order of elf(5), and the `EM_*` machine number.
    let (class, order, machine): (u8, u8, u16) = match interpreter {
        "x86_64" => (ELF64, LITTLE, 62),
        "i386" => (ELF32, LITTLE, 3),
        "aarch64" => (ELF64, LITTLE, 183),
        "arm" => (ELF32, LITTLE, 40),
        "ppc64le" => (ELF64, LITTLE, 21),
        "s390x" => (ELF64, BIG, 22),
        "riscv64" => (ELF64, LITTLE, 243),
        "loongarch64" => (ELF64, LITTLE, 258),
        _ => return None,
    };
    let half = |value: u16| match order {
        BIG => value.to_be_bytes(),
        _ => value.to_le_bytes(),
    };
    let mut header = [0; 20];
    header[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', class, order, 1]);
    header[16..18].copy_from_slice(&half(ET_DYN));
    header[18..].copy_from_slice(&half(machine));
    Some(header)
}

/// What a `binfmt_misc` registration file says, as fields.
///
/// The file is a line-oriented listing: a bare `enabled` or `disabled`, then
/// `interpreter <path>` and `flags: <letters>`, and what the kernel matches a
/// file by, either `extension .<ext>` or `offset <n>`, `magic <hex>` and, where
/// the registration has one, `mask <hex>`.
pub(crate) struct Registration {
    /// Whether the handler is enabled. A registered-but-disabled handler is a
    /// distinct state from an absent one: the registration exists and can be
    /// switched back on.
    pub(crate) enabled: bool,
    /// The interpreter path the kernel recorded, absent from a malformed
    /// registration.
    ///
    /// Read only where a layer reports the interpreter a foreign build ran
    /// through; the preflight above never needs it.
    pub(crate) interpreter: Option<PathBuf>,
    /// The flag letters, as written.
    pub(crate) flags: String,
    /// What the kernel matches a file by.
    matches: Matches,
}

/// What the kernel hands a file to a handler by.
#[derive(Debug, PartialEq, Eq)]
enum Matches {
    /// The extension of its name, which an architecture's executables have
    /// none of.
    Extension,
    /// The bytes at an offset into it, where they equal the magic under the
    /// mask. An absent mask is one of every bit.
    Magic {
        offset: usize,
        magic: Vec<u8>,
        mask: Option<Vec<u8>>,
    },
    /// Something this does not read.
    Unknown,
}

impl Registration {
    /// Whether the kernel hands a file beginning with `header` to this handler,
    /// or `None` where the registration does not say, or asks about bytes
    /// `header` does not hold.
    fn runs(&self, header: &ElfHeader) -> Option<bool> {
        let (offset, magic, mask) = match &self.matches {
            Matches::Extension => return Some(false),
            Matches::Unknown => return None,
            Matches::Magic {
                offset,
                magic,
                mask,
            } => (offset, magic, mask),
        };
        let mut beyond = false;
        for (at, magic) in magic.iter().enumerate() {
            let mask = mask.as_ref().map_or(0xff, |mask| mask[at]);
            match header.get(offset.saturating_add(at)) {
                Some(byte) if (byte ^ magic) & mask != 0 => return Some(false),
                Some(_) => {}
                None => beyond |= mask != 0,
            }
        }
        (!beyond).then_some(true)
    }
}

/// Reads a `binfmt_misc` registration into its fields.
pub(crate) fn parse(registration: &str) -> Registration {
    let mut lines = registration.lines().map(str::trim);
    let enabled = lines.next() == Some("enabled");
    let mut interpreter = None;
    let mut flags = String::new();
    let mut extension = false;
    let mut offset = None;
    let mut magic = None;
    let mut mask = None;
    for line in lines {
        if let Some(path) = line.strip_prefix("interpreter ") {
            interpreter = Some(PathBuf::from(path.trim()));
        } else if let Some(letters) = line.strip_prefix("flags:") {
            flags = letters.trim().to_string();
        } else if line.starts_with("extension ") {
            extension = true;
        } else if let Some(at) = line.strip_prefix("offset ") {
            offset = crate::number::digits(at.trim());
        } else if let Some(bytes) = line.strip_prefix("magic ") {
            magic = hex_bytes(bytes);
        } else if let Some(bytes) = line.strip_prefix("mask ") {
            mask = Some(hex_bytes(bytes));
        }
    }
    let matches = match (extension, offset, magic, mask) {
        (true, ..) => Matches::Extension,
        (false, Some(offset), Some(magic), None) => Matches::Magic {
            offset,
            magic,
            mask: None,
        },
        (false, Some(offset), Some(magic), Some(Some(mask))) if mask.len() == magic.len() => {
            Matches::Magic {
                offset,
                magic,
                mask: Some(mask),
            }
        }
        _ => Matches::Unknown,
    };
    Registration {
        enabled,
        interpreter,
        flags,
        matches,
    }
}

/// The bytes a registration file spells as hex, or `None` where it spells none.
fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    text.trim()
        .as_bytes()
        .chunks(2)
        .map(|pair| unhex::<1>(pair).map(|[byte]| byte))
        .collect()
}

/// Validates a registration: enabled, with the `F` flag.
pub(crate) fn check(registration: &Registration) -> Result<(), &'static str> {
    if !registration.enabled {
        return Err("it is disabled");
    }
    if registration.flags.contains('F') {
        Ok(())
    } else {
        Err("it lacks the fix-binary (F) flag")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_registration_is_usable_only_when_enabled_and_fixed() {
        let good = "enabled\ninterpreter /usr/bin/qemu-aarch64-static\nflags: OCF\n";
        assert!(check(&parse(good)).is_ok());

        let disabled = "disabled\ninterpreter /usr/bin/qemu-aarch64-static\nflags: OCF\n";
        assert_eq!(check(&parse(disabled)), Err("it is disabled"));

        let no_fix = "enabled\ninterpreter /usr/bin/qemu-aarch64\nflags: OC\n";
        assert_eq!(
            check(&parse(no_fix)),
            Err("it lacks the fix-binary (F) flag")
        );
    }

    #[test]
    fn a_registration_reports_the_path_the_kernel_holds() {
        let registration = parse(
            "enabled\ninterpreter /usr/libexec/qemu-binfmt/aarch64-binfmt-P\n\
             flags: POCF\noffset 0\n",
        );
        assert!(registration.enabled);
        assert_eq!(
            registration.interpreter.as_deref(),
            Some(std::path::Path::new(
                "/usr/libexec/qemu-binfmt/aarch64-binfmt-P"
            )),
        );
        assert_eq!(registration.flags, "POCF");
    }

    /// The registration Debian's `qemu-user` packages make for `aarch64`, with
    /// the first line and the flags given.
    fn aarch64(state: &str, flags: &str) -> Registration {
        parse(&format!(
            "{state}\ninterpreter /usr/libexec/qemu-binfmt/aarch64-binfmt-P\nflags: {flags}\n\
             offset 0\nmagic 7f454c460201010000000000000000000200b700\n\
             mask ffffffffffffff00fffffffffffffffffeffffff\n",
        ))
    }

    /// The preflight's decision for an `aarch64` target on a host where
    /// `binfmt_misc` is mounted and holds `registrations`.
    fn judged(registrations: Vec<(&str, Option<Registration>)>) -> Result<(), Missing> {
        let registrations: Vec<_> = registrations
            .into_iter()
            .map(|(name, registration)| (name.to_string(), registration))
            .collect();
        judge(
            Some(Interface::Enabled),
            &registrations,
            elf_header("aarch64"),
        )
    }

    #[test]
    fn a_handler_is_found_by_the_binaries_it_runs_whatever_its_name() {
        for name in ["qemu-aarch64", "qemu-aarch64-static", "mine"] {
            assert_eq!(
                judged(vec![(name, Some(aarch64("enabled", "POF")))]),
                Ok(())
            );
        }
        // A handler under the expected name that runs something else is not the
        // target's.
        let python = || parse("enabled\ninterpreter /usr/bin/python3\nflags: \nextension .pyc\n");
        let riscv64 = || {
            parse(
                "enabled\ninterpreter /usr/bin/qemu-riscv64-static\nflags: OCF\noffset 0\n\
                 magic 7f454c460201010000000000000000000200f300\n\
                 mask ffffffffffffff00fffffffffffffffffeffffff\n",
            )
        };
        assert_eq!(
            judged(vec![
                ("python3", Some(python())),
                ("qemu-aarch64", Some(riscv64()))
            ]),
            Err(Missing::Unregistered),
        );
        assert_eq!(judged(Vec::new()), Err(Missing::Unregistered));
        // What is wrong with the target's own handler is said of it by name,
        // and another that works is enough.
        assert_eq!(
            judged(vec![(
                "qemu-aarch64-static",
                Some(aarch64("disabled", "F"))
            )]),
            Err(Missing::Unusable(
                "qemu-aarch64-static".to_string(),
                "it is disabled"
            )),
        );
        // A disabled one beside it is passed over, as the kernel passes over it.
        assert_eq!(
            judged(vec![
                ("a", Some(aarch64("disabled", "OC"))),
                ("b", Some(aarch64("enabled", "F")))
            ]),
            Ok(()),
        );
    }

    #[test]
    fn two_enabled_handlers_only_one_of_which_is_fixed_are_refused() {
        // The kernel runs the one registered last, which binfmt_misc does not
        // show, so a run through them would succeed or fail by that order.
        assert_eq!(
            judged(vec![
                ("a", Some(aarch64("enabled", "OC"))),
                ("b", Some(aarch64("enabled", "F")))
            ]),
            Err(Missing::Ambiguous("b".to_string(), "a".to_string())),
        );
        // Every enabled one fixed is a run either way, and none fixed says what
        // is wrong with the first.
        assert_eq!(
            judged(vec![
                ("a", Some(aarch64("enabled", "POCF"))),
                ("b", Some(aarch64("enabled", "F")))
            ]),
            Ok(()),
        );
        assert_eq!(
            judged(vec![
                ("a", Some(aarch64("enabled", "OC"))),
                ("b", Some(aarch64("disabled", "F")))
            ]),
            Err(Missing::Unusable(
                "a".to_string(),
                "it lacks the fix-binary (F) flag"
            )),
        );
        let refusal = refusal(
            "amd64",
            "arm64",
            "aarch64",
            Missing::Ambiguous("b".to_string(), "a".to_string()),
        );
        assert!(refusal.contains("disable or remove a"), "{refusal}");
    }

    #[test]
    fn the_handler_reported_is_one_the_kernel_is_known_to_run() {
        let interpreter = |registration: Option<Registration>| {
            registration.and_then(|registration| registration.interpreter)
        };
        let at = |path: &str, state: &str, flags: &str| {
            parse(&format!(
                "{state}\ninterpreter {path}\nflags: {flags}\noffset 0\n\
                 magic 7f454c460201010000000000000000000200b700\n",
            ))
        };
        // The enabled one, past a disabled one ahead of it by name.
        assert_eq!(
            interpreter(chosen(vec![
                at("/a", "disabled", "F"),
                at("/b", "enabled", "F")
            ])),
            Some(PathBuf::from("/b")),
        );
        // A disabled one alone says what there is to turn on.
        assert_eq!(
            interpreter(chosen(vec![at("/a", "disabled", "F")])),
            Some(PathBuf::from("/a")),
        );
        // Two enabled that agree are one answer; two that do not are none.
        assert_eq!(
            interpreter(chosen(vec![
                at("/a", "enabled", "F"),
                at("/a", "enabled", "F")
            ])),
            Some(PathBuf::from("/a")),
        );
        assert!(chosen(vec![at("/a", "enabled", "F"), at("/b", "enabled", "F")]).is_none());
        assert!(chosen(vec![at("/a", "enabled", "OC"), at("/a", "enabled", "F")]).is_none());
        assert!(chosen(Vec::new()).is_none());
    }

    #[test]
    fn a_registration_that_cannot_be_judged_lets_the_run_proceed() {
        // One the host refuses the reading of, one whose magic reaches past the
        // header, and one this does not read: each may be the target's.
        let past = "enabled\ninterpreter /q\nflags: F\noffset 18\nmagic b70001\n";
        let unread = "enabled\ninterpreter /q\nflags: F\noffset 0\nmagic 7f4\n";
        for registration in [None, Some(parse(past)), Some(parse(unread))] {
            assert_eq!(judged(vec![("unknown", registration)]), Ok(()));
        }
        // Not where the bytes it does hold rule the target out, or where the
        // mask asks about none of the rest.
        let ruled_out = "enabled\ninterpreter /q\nflags: F\noffset 18\nmagic f30001\n";
        assert_eq!(
            judged(vec![("unknown", Some(parse(ruled_out)))]),
            Err(Missing::Unregistered),
        );
        let masked = "enabled\ninterpreter /q\nflags: \noffset 18\nmagic b70001\nmask ffff00\n";
        assert!(matches!(
            judged(vec![("unknown", Some(parse(masked)))]),
            Err(Missing::Unusable(..)),
        ));
        // An interpreter whose executables are not known to this judges
        // nothing.
        assert_eq!(
            judge(Some(Interface::Enabled), &[], elf_header("m68k")),
            Ok(())
        );
    }

    #[test]
    fn each_interpreter_s_header_is_the_one_its_registration_names() {
        // The magics `qemu-binfmt-conf.sh` registers, its masks being these two.
        const MASK: &str = "ffffffffffffff00fffffffffffffffffeffffff";
        const BIG_ENDIAN: &str = "ffffffffffffff00fffffffffffffffffffeffff";
        let known = [
            ("x86_64", "7f454c4602010100000000000000000002003e00", MASK),
            ("i386", "7f454c4601010100000000000000000002000300", MASK),
            ("aarch64", "7f454c460201010000000000000000000200b700", MASK),
            ("arm", "7f454c4601010100000000000000000002002800", MASK),
            ("ppc64le", "7f454c4602010100000000000000000002001500", MASK),
            (
                "s390x",
                "7f454c4602020100000000000000000000020016",
                BIG_ENDIAN,
            ),
            ("riscv64", "7f454c460201010000000000000000000200f300", MASK),
            (
                "loongarch64",
                "7f454c4602010100000000000000000002000201",
                MASK,
            ),
        ];
        for (interpreter, _, _) in known {
            let header = elf_header(interpreter).expect(interpreter);
            let runs: Vec<&str> = known
                .iter()
                .filter(|(_, magic, mask)| {
                    parse(&format!(
                        "enabled\ninterpreter /q\nflags: F\noffset 0\nmagic {magic}\nmask {mask}\n"
                    ))
                    .runs(&header)
                    .expect("a whole header is judged")
                })
                .map(|(name, _, _)| *name)
                .collect();
            assert_eq!(runs, [interpreter]);
        }
    }

    #[test]
    fn binfmt_misc_unmounted_lets_the_run_proceed_and_disabled_refuses_it() {
        let header = || elf_header("aarch64");
        let usable = || vec![("q".to_string(), Some(aarch64("enabled", "F")))];
        // Unmounted, nothing is visible and nothing is refused: the host's
        // registrations still run foreign binaries for this process.
        assert_eq!(judge(Some(Interface::Unmounted), &[], header()), Ok(()));
        // Switched off host-wide, even a usable handler runs nothing.
        assert_eq!(
            judge(Some(Interface::Disabled), &usable(), header()),
            Err(Missing::Disabled)
        );
        // A status that could not be read leaves the registrations to decide.
        assert_eq!(judge(None, &usable(), header()), Ok(()));
        assert_eq!(judge(None, &[], header()), Err(Missing::Unregistered));
    }

    #[test]
    fn a_foreign_bootstrap_is_refused_with_the_remedy_and_the_alternative() {
        // One message for every layer: the architectures are each layer's own
        // names, and what is wrong and what to do about it is the kernel's.
        let unknown = preflight("x86_64", "vax", None).expect_err("qemu has no vax target");
        assert!(
            unknown.contains("vax is not a known qemu target") && unknown.contains("extract_only"),
            "{unknown}",
        );

        let unregistered = refusal(
            "x86_64",
            "imaginary",
            "an-interpreter-no-kernel-has",
            Missing::Unregistered,
        );
        assert!(
            unregistered.contains("needs the qemu-an-interpreter-no-kernel-has binfmt handler")
                && unregistered.contains("on a x86_64 host")
                && unregistered.contains("extract_only"),
            "{unregistered}",
        );

        let unusable = refusal(
            "x86_64",
            "imaginary",
            "aarch64",
            Missing::Unusable("qemu-aarch64-static".to_string(), "it is disabled"),
        );
        assert!(
            unusable
                .contains("for imaginary, qemu-aarch64-static, is registered but it is disabled"),
            "{unusable}",
        );

        let disabled = refusal("x86_64", "arm64", "aarch64", Missing::Disabled);
        assert!(
            disabled.contains("needs binfmt_misc enabled")
                && disabled.contains("/proc/sys/fs/binfmt_misc/status reads disabled")
                && disabled.contains("extract_only"),
            "{disabled}",
        );
    }
}
