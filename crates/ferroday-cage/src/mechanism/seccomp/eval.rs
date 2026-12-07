use super::super::plan::SockFilter;
use super::bpf::{self, more};

/// The size of `seccomp_data`, which `BPF_LEN` loads.
const DATA_LEN: u32 = 64;

/// `BPF_MAXINSNS`: the most instructions a program the kernel takes holds.
const MAX_INSNS: usize = 4096;

/// `BPF_MEMWORDS`: the scratch words a program has.
const MEM_WORDS: u32 = 16;

/// Whether the kernel's verifier accepts `program` as a seccomp filter,
/// read as the kernel reads it, the whole program before any of it runs.
///
/// The verifier refuses a program that is empty or longer than
/// `BPF_MAXINSNS`, that holds an instruction outside the set seccomp
/// takes, a load beyond `seccomp_data` or off a word boundary, a scratch
/// word out of range, a division by a constant zero or a shift by a
/// constant of 32 or more, or that does not end in a return. A jump must
/// land inside the program on both its branches, whether or not a call
/// ever takes them. A scratch word must be stored on every path to an
/// instruction that loads it: the kernel tracks which words each
/// instruction is reached with, joining the words at each jump's targets,
/// as this does. Only a jump ends the straight line it tracks. A return
/// does not, though nothing runs on past it: the instruction after one is
/// taken to be reached with the return's words as well as each jump's.
pub(crate) fn accepted(program: &[SockFilter]) -> bool {
    let len = program.len();
    if len == 0 || len > MAX_INSNS {
        return false;
    }
    // The scratch words stored on every path that reaches each
    // instruction, one bit a word: every word, until a jump to it says
    // otherwise. `stored` is what the instruction at hand is reached with.
    let mut reached = [u16::MAX; MAX_INSNS];
    let mut stored: u16 = 0;
    for (at, insn) in program.iter().enumerate() {
        stored &= reached.get(at).copied().unwrap_or(0);
        let k = insn.k;
        let fits = match insn.code {
            bpf::LD_W_ABS => k % 4 == 0 && k < DATA_LEN,
            more::LD_W_LEN
            | more::LDX_W_LEN
            | more::LD_IMM
            | more::LDX_IMM
            | more::TAX
            | more::TXA
            | more::ALU_NEG
            | bpf::RET_K
            | bpf::RET_A => true,
            more::LD_MEM | more::LDX_MEM => k < MEM_WORDS && stored & (1 << k) != 0,
            more::ST | more::STX => {
                stored |= 1u16.checked_shl(k).unwrap_or(0);
                k < MEM_WORDS
            }
            // `ALU | op | source`, an opcode of one byte.
            code if code < 0x100 && code & 0x07 == more::ALU => {
                let constant = code & more::X == 0;
                match code & 0xf0 {
                    more::ADD | more::SUB | more::MUL | more::OR | more::AND | more::XOR => true,
                    more::DIV => !constant || k != 0,
                    more::LSH | more::RSH => !constant || k < 32,
                    _ => false,
                }
            }
            bpf::JMP_JA => {
                let landed =
                    usize::try_from(k).is_ok_and(|skip| land(&mut reached, len, at, skip, stored));
                stored = u16::MAX;
                landed
            }
            // `JMP | test | source`.
            code if code < 0x100 && code & 0x07 == more::JMP => {
                let tested = matches!(code & 0xf0, more::JEQ | more::JGT | more::JGE | more::JSET);
                let landed = land(&mut reached, len, at, usize::from(insn.jt), stored)
                    && land(&mut reached, len, at, usize::from(insn.jf), stored);
                stored = u16::MAX;
                tested && landed
            }
            _ => false,
        };
        if !fits {
            return false;
        }
    }
    program
        .last()
        .is_some_and(|last| matches!(last.code, bpf::RET_K | bpf::RET_A))
}

/// Records that the instruction `skip` past the one at `at`, in a program
/// of `len` instructions, is reached with the scratch words `stored`, and
/// answers whether it lies inside the program.
fn land(reached: &mut [u16; MAX_INSNS], len: usize, at: usize, skip: usize, stored: u16) -> bool {
    let target = at.saturating_add(1).saturating_add(skip);
    match reached.get_mut(target) {
        Some(words) if target < len => {
            *words &= stored;
            true
        }
        _ => false,
    }
}

/// The `seccomp_data` a filter is run over: the syscall number, the audit
/// architecture, the address the call was made from, and the six
/// arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Call {
    /// The audit architecture the call was made under.
    pub(crate) arch: u32,
    /// The syscall number, in that architecture's table.
    pub(crate) nr: u32,
    /// The address of the instruction that made the call.
    pub(crate) instruction_pointer: u64,
    /// The six arguments, as the registers held them.
    pub(crate) args: [u64; 6],
}

impl Call {
    /// A call of syscall `nr` under the audit architecture `arch`, with
    /// `args` and then zeroes, made from address zero. Arguments past the
    /// sixth are ignored.
    pub(crate) fn new(arch: u32, nr: u32, args: &[u64]) -> Call {
        let mut all = [0; 6];
        for (slot, &arg) in all.iter_mut().zip(args) {
            *slot = arg;
        }
        Call {
            arch,
            nr,
            instruction_pointer: 0,
            args: all,
        }
    }

    /// The call as the kernel lays `seccomp_data` out, in the build's byte
    /// order.
    fn data(&self) -> [u8; DATA_LEN as usize] {
        let mut data = [0u8; DATA_LEN as usize];
        data[0..4].copy_from_slice(&self.nr.to_ne_bytes());
        data[4..8].copy_from_slice(&self.arch.to_ne_bytes());
        data[8..16].copy_from_slice(&self.instruction_pointer.to_ne_bytes());
        for (index, arg) in self.args.iter().enumerate() {
            let at = 16 + 8 * index;
            data[at..at + 8].copy_from_slice(&arg.to_ne_bytes());
        }
        data
    }
}

/// Runs `program` over `call` as the kernel does, returning the
/// `SECCOMP_RET_*` value it answers, or `None` for a program the kernel's
/// verifier would refuse, which [`accepted`] decides.
pub(crate) fn answer(program: &[SockFilter], call: &Call) -> Option<u32> {
    if !accepted(program) {
        return None;
    }
    execute(program, call)
}

/// Runs `program` over `call` without asking [`accepted`] first, for a
/// caller that has asked it once of a program it runs many calls over. A
/// program the verifier would refuse answers `None` only where the call
/// meets what it refuses.
///
/// Division by a zero index register ends the program with 0, as the
/// kernel's does, and a shift by the index register takes its low five
/// bits. Every jump goes forward, so the run ends within the program's
/// length.
pub(super) fn execute(program: &[SockFilter], call: &Call) -> Option<u32> {
    let data = call.data();
    let mut accumulator = 0u32;
    let mut index = 0u32;
    let mut scratch = [0u32; 16];
    let mut next = 0usize;
    loop {
        let insn = *program.get(next)?;
        next += 1;
        let k = insn.k;
        let operand = if insn.code & more::X != 0 { index } else { k };
        let branch = |taken: bool| usize::from(if taken { insn.jt } else { insn.jf });
        match insn.code {
            bpf::LD_W_ABS => {
                if k % 4 != 0 || k >= DATA_LEN {
                    return None;
                }
                let at = k as usize;
                let word = data.get(at..at + 4)?;
                accumulator = u32::from_ne_bytes([word[0], word[1], word[2], word[3]]);
            }
            more::LD_W_LEN => accumulator = DATA_LEN,
            more::LDX_W_LEN => index = DATA_LEN,
            more::LD_IMM => accumulator = k,
            more::LDX_IMM => index = k,
            more::LD_MEM => accumulator = *scratch.get(k as usize)?,
            more::LDX_MEM => index = *scratch.get(k as usize)?,
            more::ST => *scratch.get_mut(k as usize)? = accumulator,
            more::STX => *scratch.get_mut(k as usize)? = index,
            more::TAX => index = accumulator,
            more::TXA => accumulator = index,
            more::ALU_NEG => accumulator = accumulator.wrapping_neg(),
            // `ALU | op | source`, an opcode of one byte.
            code if code < 0x100 && code & 0x07 == more::ALU => {
                accumulator = match code & 0xf0 {
                    more::ADD => accumulator.wrapping_add(operand),
                    more::SUB => accumulator.wrapping_sub(operand),
                    more::MUL => accumulator.wrapping_mul(operand),
                    more::DIV => match accumulator.checked_div(operand) {
                        Some(quotient) => quotient,
                        None if code & more::X != 0 => return Some(0),
                        None => return None,
                    },
                    more::OR => accumulator | operand,
                    more::AND => accumulator & operand,
                    more::LSH if code & more::X != 0 || operand < 32 => {
                        accumulator.wrapping_shl(operand)
                    }
                    more::RSH if code & more::X != 0 || operand < 32 => {
                        accumulator.wrapping_shr(operand)
                    }
                    more::XOR => accumulator ^ operand,
                    _ => return None,
                };
            }
            bpf::JMP_JA => next = next.checked_add(k as usize)?,
            // `JMP | test | source`.
            code if code < 0x100 && code & 0x07 == more::JMP => {
                let taken = match code & 0xf0 {
                    more::JEQ => accumulator == operand,
                    more::JGT => accumulator > operand,
                    more::JGE => accumulator >= operand,
                    more::JSET => accumulator & operand != 0,
                    _ => return None,
                };
                next += branch(taken);
            }
            bpf::RET_K => return Some(k),
            bpf::RET_A => return Some(accumulator),
            _ => return None,
        }
    }
}

/// [`answer`], for a test that holds a program the kernel accepts: a
/// program it would refuse fails the test.
#[cfg(test)]
pub(crate) fn run(program: &[SockFilter], call: &Call) -> u32 {
    answer(program, call)
        .unwrap_or_else(|| panic!("the kernel's verifier would refuse the program"))
}
