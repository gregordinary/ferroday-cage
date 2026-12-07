//! The terminal's allocation, which the sandbox's first process makes after
//! its fork: the pseudoterminal from the sandbox's own `/dev/ptmx`, and the
//! baseline its replica starts from.

use std::os::fd::OwnedFd;

use rustix::fs::{Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use rustix::pty::{self, OpenptFlags};
use rustix::termios::{
    self, ControlModes, InputModes, LocalModes, OptionalActions, OutputModes, SpecialCodeIndex,
    Winsize,
};

use crate::terminal::{BASELINE_VEOF, Terminal};

/// The conventional line-discipline speed, and the one the kernel's own
/// `tty_std_termios` states. A pseudoterminal has no wire, so this is a value
/// programs read rather than a rate anything is clocked at.
const BASELINE_SPEED: u32 = 38400;

/// Allocates a pseudoterminal from the `/dev/ptmx` the calling process sees and
/// establishes its size and termios baseline, returning (primary, replica).
///
/// The launch calls this in the first process of the sandbox proper, after the
/// root swap. In a container, `/dev/ptmx` is then the managed `/dev`'s link into
/// the sandbox's own `devpts` instance; in a restriction, it is the host's. The
/// call runs between `fork` and `exec`, so it keeps that window's discipline:
/// raw syscalls over stack data, no allocation, and no panic.
///
/// The open refuses a magic link anywhere in the path. `/dev/ptmx` is a
/// symbolic link in the managed profile, which is followed, but a root that
/// shipped one pointing through `/proc/self/fd` would otherwise hand this
/// process one of its own descriptors in place of a multiplexer. A path that
/// names anything but a multiplexer fails at the unlock, with `ENOTTY`.
///
/// Both ends are opened `O_NOCTTY`: the allocating process takes the replica as
/// its controlling terminal deliberately, with `TIOCSCTTY`, rather than by
/// accident at the open. Both are opened close-on-exec, so no exec'd
/// descendant can hold one it was not given.
///
/// The replica is opened with `TIOCGPTPEER` rather than by the path `ptsname`
/// reports. The peer resolves from the primary's own `devpts` mount, so the
/// replica cannot be a different file than the one just allocated. It is Linux
/// 4.13, well under this crate's floor.
pub(crate) fn allocate(terminal: &Terminal) -> Result<(OwnedFd, OwnedFd), Errno> {
    // Not `provision::containment::open_dir`: this opens one device node by an
    // absolute path, where that helper opens a directory contained in a tree.
    let primary = crate::mechanism::resolve::openat2(
        rustix::fs::CWD,
        c"/dev/ptmx",
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_MAGICLINKS,
    )?;
    pty::unlockpt(&primary)?;
    let replica = pty::ioctl_tiocgptpeer(
        &primary,
        OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC,
    )?;

    termios::tcsetwinsize(
        &replica,
        Winsize {
            ws_row: terminal.rows,
            ws_col: terminal.cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
    )?;
    let baseline = baseline_termios(&replica)?;
    termios::tcsetattr(&replica, OptionalActions::Now, &baseline)?;
    Ok((primary, replica))
}

/// The termios baseline, stated field for field.
///
/// The fresh replica's own settings are read first only to obtain a `Termios`
/// to overwrite — it has private speed fields, so there is no literal to write.
/// Every mode is then *assigned* rather than composed, so what the command sees
/// is this table and not this table over whatever the kernel had. The line
/// discipline is the one field left alone: `N_TTY` is the only one a
/// pseudoterminal is created with, and its field is spelled differently per
/// architecture.
///
/// The speed is set last, because `set_speed` writes the baud bits of the
/// control modes and assigning those afterwards would drop them.
///
/// Post-fork safe, as [`allocate`] must be: the `Termios` lives on the stack
/// and every write to it is a field assignment.
fn baseline_termios(replica: &OwnedFd) -> Result<termios::Termios, Errno> {
    let mut baseline = termios::tcgetattr(replica)?;
    baseline.input_modes = InputModes::ICRNL | InputModes::IXON;
    baseline.output_modes = OutputModes::OPOST | OutputModes::ONLCR;
    baseline.control_modes = ControlModes::CS8 | ControlModes::CREAD | ControlModes::HUPCL;
    baseline.local_modes = LocalModes::ISIG
        | LocalModes::ICANON
        | LocalModes::ECHO
        | LocalModes::ECHOE
        | LocalModes::ECHOK
        | LocalModes::ECHOCTL
        | LocalModes::ECHOKE
        | LocalModes::IEXTEN;
    // The kernel's own `INIT_C_CC`, index for index. `VSWTC` is undefined on
    // Linux and `VEOL`/`VEOL2` are the "no additional line terminator" zeroes.
    for (index, code) in [
        (SpecialCodeIndex::VINTR, 0o003),
        (SpecialCodeIndex::VQUIT, 0o034),
        (SpecialCodeIndex::VERASE, 0o177),
        (SpecialCodeIndex::VKILL, 0o025),
        (SpecialCodeIndex::VEOF, BASELINE_VEOF),
        (SpecialCodeIndex::VTIME, 0),
        (SpecialCodeIndex::VMIN, 1),
        (SpecialCodeIndex::VSWTC, 0),
        (SpecialCodeIndex::VSTART, 0o021),
        (SpecialCodeIndex::VSTOP, 0o023),
        (SpecialCodeIndex::VSUSP, 0o032),
        (SpecialCodeIndex::VEOL, 0),
        (SpecialCodeIndex::VREPRINT, 0o022),
        (SpecialCodeIndex::VDISCARD, 0o017),
        (SpecialCodeIndex::VWERASE, 0o027),
        (SpecialCodeIndex::VLNEXT, 0o026),
        (SpecialCodeIndex::VEOL2, 0),
    ] {
        baseline.special_codes[index] = code;
    }
    baseline.set_speed(BASELINE_SPEED).map(|()| baseline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::terminal::Pty;

    #[test]
    fn an_allocated_terminal_carries_the_size_and_the_baseline() {
        let terminal = Terminal::new().size(43, 132);
        let (primary, replica) = allocate(&terminal).expect("a pseudoterminal is allocatable");

        // The size is established before the command exists, so nothing can
        // observe a 0x0 window; it reads back from either end.
        let pty = Pty::new(primary);
        assert_eq!(pty.size().expect("the primary reports its size"), (43, 132));

        let settings = termios::tcgetattr(&replica).expect("the replica reports its settings");
        assert_eq!(
            settings.input_modes,
            InputModes::ICRNL | InputModes::IXON,
            "the input modes are the stated baseline exactly",
        );
        assert_eq!(
            settings.output_modes,
            OutputModes::OPOST | OutputModes::ONLCR
        );
        assert!(
            settings
                .local_modes
                .contains(LocalModes::ICANON | LocalModes::ECHO)
        );
        assert!(
            settings
                .control_modes
                .contains(ControlModes::CS8 | ControlModes::CREAD)
        );
        assert_eq!(settings.output_speed(), BASELINE_SPEED);
        assert_eq!(settings.special_codes[SpecialCodeIndex::VEOF], 0o004);
        assert_eq!(settings.special_codes[SpecialCodeIndex::VMIN], 1);
        assert_eq!(settings.special_codes[SpecialCodeIndex::VEOL], 0);
    }
}
