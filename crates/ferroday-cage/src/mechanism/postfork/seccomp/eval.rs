use crate::mechanism::plan::SockFilter;
use crate::mechanism::seccomp::bpf::{self, more};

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
        let (words, _) = data[16..].as_chunks_mut::<8>();
        for (word, arg) in words.iter_mut().zip(&self.args) {
            *word = arg.to_ne_bytes();
        }
        data
    }
}

/// Runs `program` over `call` as the kernel does, returning the
/// `SECCOMP_RET_*` value it answers, or `None` for a program the kernel's
/// verifier would refuse, which [`accepted`] decides.
#[cfg(any(feature = "hardening", test))]
pub(crate) fn answer(program: &[SockFilter], call: &Call) -> Option<u32> {
    if !accepted(program) {
        return None;
    }
    execute(program, call)
}

/// What `program` answers `call` whatever the arguments numbered in `unstated`
/// hold, from the first as 0, and wherever the call is made from; `None` where
/// the answer rests on any of them, and for a program [`accepted`] refuses.
///
/// For a caller that knows some of a call's registers and not the rest. The
/// answer rests on one where a test on the way to it reads a value the register
/// went into, and where the value returned does. A test that would answer alike
/// for everything the register could hold counts all the same.
#[cfg(feature = "hardening")]
pub(crate) fn answer_whatever(
    program: &[SockFilter],
    call: &Call,
    unstated: &[u32],
) -> Option<u32> {
    if !accepted(program) {
        return None;
    }
    match execute_choosing(program, call, unstated_words(unstated), |_| None) {
        Ran::Answered(ret) => Some(ret),
        Ran::Rests(_) | Ran::Refused => None,
    }
}

/// The words of `seccomp_data` that hold what a caller who states every
/// argument but those numbered in `unstated`, from the first as 0, does not
/// know: those arguments, and the address the call is made from. The first
/// word is the low bit.
pub(crate) fn unstated_words(unstated: &[u32]) -> u16 {
    // Each is two of `seccomp_data`'s words: the address is the second pair,
    // and the arguments follow it.
    let pair = |at: u32| 0b11u16.checked_shl(at.saturating_mul(2)).unwrap_or(0);
    let mut words = pair(1);
    for &arg in unstated {
        words |= pair(arg.saturating_add(2));
    }
    words
}

/// The arguments, from the first as 0, that the words of `seccomp_data` set in
/// `words` belong to, each as a bit, and whether the address the call is made
/// from is among the words: [`unstated_words`] the other way.
pub(crate) fn words_arguments(words: u16) -> (u8, bool) {
    let mut arguments = 0u8;
    for argument in 0..6u32 {
        if words & unstated_words(&[argument]) & !unstated_words(&[]) != 0 {
            arguments |= 1 << argument;
        }
    }
    (arguments, words & unstated_words(&[]) != 0)
}

/// What a run of a program came to, over a call whose registers are not all
/// stated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ran {
    /// The program answered this `SECCOMP_RET_*` value.
    Answered(u32),
    /// The run stopped where what came next rests on the unstated words set
    /// here, the first at the low bit: a test that reads a value they went
    /// into, which the caller chose no branch of, or a value returned that
    /// they went into.
    Rests(u16),
    /// The call met something the kernel's verifier refuses the program for.
    Refused,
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
#[cfg(any(feature = "hardening", test))]
pub(in crate::mechanism) fn execute(program: &[SockFilter], call: &Call) -> Option<u32> {
    match execute_choosing(program, call, 0, |_| None) {
        Ran::Answered(ret) => Some(ret),
        Ran::Rests(_) | Ran::Refused => None,
    }
}

/// [`execute`], where the words of `seccomp_data` set in `unstated`, the first
/// at its low bit, hold what nothing here knows.
///
/// A test that reads a value an unstated word went into is `choose`'s to
/// decide: it is told the words, and answers the branch to take, or `None` to
/// stop the run there, as [`Ran::Rests`]. A division by an index register an
/// unstated word went into is such a test too, of whether the divisor is zero,
/// which ends the program with 0. A caller that asks every branch in turn
/// learns every answer the program can give the call, and a few it cannot,
/// since a test taken one way can rule out a later one.
///
/// Like [`execute`], this does not ask [`accepted`] first.
pub(crate) fn execute_choosing(
    program: &[SockFilter],
    call: &Call,
    unstated: u16,
    mut choose: impl FnMut(u16) -> Option<bool>,
) -> Ran {
    let data = call.data();
    let mut accumulator = 0u32;
    let mut index = 0u32;
    let mut scratch = [0u32; 16];
    // The unstated words that went into what each of them holds.
    let mut accumulator_unstated = 0u16;
    let mut index_unstated = 0u16;
    let mut scratch_unstated = [0u16; 16];
    let mut next = 0usize;
    loop {
        let Some(&insn) = program.get(next) else {
            return Ran::Refused;
        };
        next = next.saturating_add(1);
        let k = insn.k;
        let from_index = insn.code & more::X != 0;
        let operand = if from_index { index } else { k };
        let operand_unstated = if from_index { index_unstated } else { 0 };
        let branch = |taken: bool| usize::from(if taken { insn.jt } else { insn.jf });
        match insn.code {
            bpf::LD_W_ABS => {
                if k % 4 != 0 || k >= DATA_LEN {
                    return Ran::Refused;
                }
                let Some(word) = data.get(k as usize..).and_then(<[u8]>::first_chunk::<4>) else {
                    return Ran::Refused;
                };
                accumulator = u32::from_ne_bytes(*word);
                accumulator_unstated = unstated & 1u16.checked_shl(k / 4).unwrap_or(0);
            }
            more::LD_W_LEN => (accumulator, accumulator_unstated) = (DATA_LEN, 0),
            more::LDX_W_LEN => (index, index_unstated) = (DATA_LEN, 0),
            more::LD_IMM => (accumulator, accumulator_unstated) = (k, 0),
            more::LDX_IMM => (index, index_unstated) = (k, 0),
            more::LD_MEM | more::LDX_MEM => {
                let word = scratch.get(k as usize).copied();
                let word_unstated = scratch_unstated.get(k as usize).copied();
                let (Some(word), Some(word_unstated)) = (word, word_unstated) else {
                    return Ran::Refused;
                };
                if insn.code == more::LD_MEM {
                    (accumulator, accumulator_unstated) = (word, word_unstated);
                } else {
                    (index, index_unstated) = (word, word_unstated);
                }
            }
            more::ST | more::STX => {
                let (held, held_unstated) = if insn.code == more::ST {
                    (accumulator, accumulator_unstated)
                } else {
                    (index, index_unstated)
                };
                let word = scratch.get_mut(k as usize);
                let word_unstated = scratch_unstated.get_mut(k as usize);
                let (Some(word), Some(word_unstated)) = (word, word_unstated) else {
                    return Ran::Refused;
                };
                (*word, *word_unstated) = (held, held_unstated);
            }
            more::TAX => (index, index_unstated) = (accumulator, accumulator_unstated),
            more::TXA => (accumulator, accumulator_unstated) = (index, index_unstated),
            more::ALU_NEG => accumulator = accumulator.wrapping_neg(),
            // `ALU | op | source`, an opcode of one byte.
            code if code < 0x100 && code & 0x07 == more::ALU => {
                // A zero divisor ends the program, so the division tests it.
                if code & 0xf0 == more::DIV && operand_unstated != 0 {
                    match choose(operand_unstated) {
                        None => return Ran::Rests(operand_unstated),
                        Some(true) => return Ran::Answered(0),
                        // The quotient is as unknown as the divisor.
                        Some(false) => {
                            accumulator_unstated |= operand_unstated;
                            continue;
                        }
                    }
                }
                accumulator_unstated |= operand_unstated;
                accumulator = match code & 0xf0 {
                    more::ADD => accumulator.wrapping_add(operand),
                    more::SUB => accumulator.wrapping_sub(operand),
                    more::MUL => accumulator.wrapping_mul(operand),
                    more::DIV => match accumulator.checked_div(operand) {
                        Some(quotient) => quotient,
                        None if from_index => return Ran::Answered(0),
                        None => return Ran::Refused,
                    },
                    more::OR => accumulator | operand,
                    more::AND => accumulator & operand,
                    more::LSH if from_index || operand < 32 => accumulator.wrapping_shl(operand),
                    more::RSH if from_index || operand < 32 => accumulator.wrapping_shr(operand),
                    more::XOR => accumulator ^ operand,
                    _ => return Ran::Refused,
                };
            }
            bpf::JMP_JA => next = next.saturating_add(k as usize),
            // `JMP | test | source`.
            code if code < 0x100 && code & 0x07 == more::JMP => {
                let stated = match code & 0xf0 {
                    more::JEQ => accumulator == operand,
                    more::JGT => accumulator > operand,
                    more::JGE => accumulator >= operand,
                    more::JSET => accumulator & operand != 0,
                    _ => return Ran::Refused,
                };
                let read = accumulator_unstated | operand_unstated;
                let taken = if read == 0 {
                    stated
                } else {
                    match choose(read) {
                        Some(taken) => taken,
                        None => return Ran::Rests(read),
                    }
                };
                next = next.saturating_add(branch(taken));
            }
            bpf::RET_K => return Ran::Answered(k),
            bpf::RET_A if accumulator_unstated != 0 => return Ran::Rests(accumulator_unstated),
            bpf::RET_A => return Ran::Answered(accumulator),
            _ => return Ran::Refused,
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

#[cfg(test)]
mod tests {
    use super::super::install;
    use super::*;
    use crate::mechanism::seccomp::{RET_ALLOW, jump, stmt};
    use crate::mechanism::sys;

    // -- The evaluator: every instruction the kernel's verifier accepts -------

    /// A call of syscall 5 under audit architecture 7, made from an address
    /// whose halves differ, with arguments that tell each other apart.
    const CALL: Call = Call {
        arch: 7,
        nr: 5,
        instruction_pointer: 0x1122_3344_5566_7788,
        args: [10, 20, 30, 40, 50, 60],
    };

    /// What `program` answers [`CALL`].
    fn answered(program: &[SockFilter]) -> Option<u32> {
        answer(program, &CALL)
    }

    /// The accumulator after `a` meets `k` under `op`, or the program's
    /// refusal, for an operation with an immediate operand and then the same
    /// with the index register as the operand.
    fn arithmetic(op: u16, a: u32, k: u32) -> [Option<u32>; 2] {
        use bpf::more::{ALU, LD_IMM, LDX_IMM, X};
        [
            answered(&[stmt(LD_IMM, a), stmt(ALU | op, k), stmt(bpf::RET_A, 0)]),
            answered(&[
                stmt(LDX_IMM, k),
                stmt(LD_IMM, a),
                stmt(ALU | op | X, 0),
                stmt(bpf::RET_A, 0),
            ]),
        ]
    }

    #[test]
    fn the_evaluator_reads_every_load() {
        use bpf::more::{LD_IMM, LD_MEM, LD_W_LEN, LDX_IMM, LDX_MEM, LDX_W_LEN, ST, STX, TAX, TXA};
        let low_half = |offset: u32| {
            if cfg!(target_endian = "little") {
                offset
            } else {
                offset + 4
            }
        };
        let ret_a = stmt(bpf::RET_A, 0);
        assert_eq!(answered(&[stmt(bpf::LD_W_ABS, 0), ret_a]), Some(5));
        assert_eq!(answered(&[stmt(bpf::LD_W_ABS, 4), ret_a]), Some(7));
        assert_eq!(
            answered(&[stmt(bpf::LD_W_ABS, low_half(8)), ret_a]),
            Some(0x5566_7788)
        );
        assert_eq!(
            answered(&[stmt(bpf::LD_W_ABS, low_half(56)), ret_a]),
            Some(60)
        );
        assert_eq!(answered(&[stmt(LD_W_LEN, 0), ret_a]), Some(64));
        assert_eq!(
            answered(&[stmt(LDX_W_LEN, 0), stmt(TXA, 0), ret_a]),
            Some(64)
        );
        assert_eq!(
            answered(&[
                stmt(LD_IMM, 9),
                stmt(TAX, 0),
                stmt(LD_IMM, 1),
                stmt(TXA, 0),
                ret_a
            ]),
            Some(9)
        );
        // Scratch words, stored from either register and loaded into either.
        let program = [
            stmt(LD_IMM, 42),
            stmt(ST, 15),
            stmt(LDX_IMM, 7),
            stmt(STX, 0),
            stmt(LD_MEM, 15),
            stmt(LDX_MEM, 0),
            stmt(bpf::more::ALU | bpf::more::SUB | bpf::more::X, 0),
            ret_a,
        ];
        assert_eq!(answered(&program), Some(35));
        assert_eq!(answered(&[stmt(bpf::RET_K, 0x1234)]), Some(0x1234));
    }

    #[test]
    fn the_evaluator_does_the_verifiers_arithmetic() {
        use bpf::more::{ADD, AND, DIV, LSH, MUL, OR, RSH, SUB, XOR};
        assert_eq!(arithmetic(ADD, u32::MAX, 2), [Some(1); 2]);
        assert_eq!(arithmetic(SUB, 1, 2), [Some(u32::MAX); 2]);
        assert_eq!(arithmetic(MUL, 0x8000_0000, 3), [Some(0x8000_0000); 2]);
        assert_eq!(arithmetic(DIV, 7, 2), [Some(3); 2]);
        assert_eq!(arithmetic(OR, 0b1100, 0b1010), [Some(0b1110); 2]);
        assert_eq!(arithmetic(AND, 0b1100, 0b1010), [Some(0b1000); 2]);
        assert_eq!(arithmetic(XOR, 0b1100, 0b1010), [Some(0b0110); 2]);
        assert_eq!(arithmetic(LSH, 1, 31), [Some(0x8000_0000); 2]);
        assert_eq!(arithmetic(RSH, 0x8000_0000, 31), [Some(1); 2]);
        // A zero divisor the verifier sees is refused; one in the index
        // register ends the program with 0, as the kernel's does.
        assert_eq!(arithmetic(DIV, 7, 0), [None, Some(0)]);
        // A shift past the width is refused as a constant, and takes the low
        // five bits from the register.
        assert_eq!(arithmetic(LSH, 1, 33), [None, Some(2)]);
        assert_eq!(
            answered(&[
                stmt(bpf::more::LD_IMM, 1),
                stmt(bpf::more::ALU_NEG, 0),
                stmt(bpf::RET_A, 0)
            ]),
            Some(u32::MAX)
        );
    }

    #[test]
    fn the_evaluator_takes_every_jump() {
        use bpf::more::{JEQ, JGE, JGT, JMP, JSET, LD_IMM, LDX_IMM, X};
        // A program that answers 1 where the test holds and 2 where it does
        // not, comparing 6 with the operand, given as `k` or in the register.
        let tested = |test: u16, operand: u32| {
            let with_k = [
                stmt(LD_IMM, 6),
                jump(JMP | test, operand, 0, 1),
                stmt(bpf::RET_K, 1),
                stmt(bpf::RET_K, 2),
            ];
            let with_x = [
                stmt(LDX_IMM, operand),
                stmt(LD_IMM, 6),
                jump(JMP | test | X, 0, 0, 1),
                stmt(bpf::RET_K, 1),
                stmt(bpf::RET_K, 2),
            ];
            let (k, x) = (answered(&with_k), answered(&with_x));
            assert_eq!(k, x, "test {test:#x} against {operand}");
            k
        };
        assert_eq!(tested(JEQ, 6), Some(1));
        assert_eq!(tested(JEQ, 5), Some(2));
        assert_eq!(tested(JGT, 5), Some(1));
        assert_eq!(tested(JGT, 6), Some(2));
        assert_eq!(tested(JGE, 6), Some(1));
        assert_eq!(tested(JGE, 7), Some(2));
        assert_eq!(tested(JSET, 2), Some(1));
        assert_eq!(tested(JSET, 1), Some(2));
        let skipped = [
            stmt(bpf::JMP_JA, 1),
            stmt(bpf::RET_K, 1),
            stmt(bpf::RET_K, 2),
        ];
        assert_eq!(answered(&skipped), Some(2));
    }

    #[cfg(feature = "hardening")]
    #[test]
    fn an_answer_that_rests_on_an_unstated_word_is_none() {
        use bpf::more::{ADD, ALU, DIV, LD_IMM, LD_MEM, LDX_MEM, ST, TAX, TXA, X};
        let ret_a = stmt(bpf::RET_A, 0);
        let whatever = |program: &[SockFilter]| answer_whatever(program, &CALL, &[1, 5]);
        // The words of the second argument, the sixth and the address are
        // unstated; those of every other argument and the number are not.
        for (offset, stated) in [
            (0, true),
            (4, true),
            (8, false),
            (12, false),
            (16, true),
            (24, false),
            (28, false),
            (32, true),
            (40, true),
            (48, true),
            (56, false),
            (60, false),
        ] {
            let loaded = [stmt(bpf::LD_W_ABS, offset), ret_a];
            assert_eq!(whatever(&loaded).is_some(), stated, "offset {offset}");
        }
        // Loaded and dropped, it decides nothing.
        let unread = [
            stmt(bpf::LD_W_ABS, 24),
            stmt(LD_IMM, 3),
            stmt(bpf::RET_A, 0),
        ];
        assert_eq!(whatever(&unread), Some(3));
        // Through a register, a scratch word and a sum it still does.
        let carried = [
            stmt(bpf::LD_W_ABS, 24),
            stmt(ST, 2),
            stmt(LD_IMM, 1),
            stmt(LDX_MEM, 2),
            stmt(ALU | ADD | X, 0),
            stmt(TAX, 0),
            stmt(TXA, 0),
            jump(bpf::JMP_JEQ_K, 0, 0, 0),
            stmt(bpf::RET_K, 1),
        ];
        assert_eq!(whatever(&carried), None);
        assert_eq!(answered(&carried), Some(1));
        // A scratch word stored over holds what was stored last.
        let restored = [
            stmt(bpf::LD_W_ABS, 24),
            stmt(ST, 2),
            stmt(LD_IMM, 9),
            stmt(ST, 2),
            stmt(LD_MEM, 2),
            ret_a,
        ];
        assert_eq!(whatever(&restored), Some(9));
        // A division by one ends the program where it is zero.
        let divided = [
            stmt(bpf::LD_W_ABS, 24),
            stmt(TAX, 0),
            stmt(LD_IMM, 9),
            stmt(ALU | DIV | X, 0),
            stmt(bpf::RET_K, 1),
        ];
        assert_eq!(whatever(&divided), None);
    }

    #[test]
    fn a_test_of_an_unstated_word_is_the_caller_s_to_decide() {
        use bpf::more::{ALU, DIV, LD_IMM, TAX, X};
        // The words of the second argument, and of the address.
        let unstated = unstated_words(&[1]);
        assert_eq!(unstated, 0b1100_1100);
        assert_eq!(words_arguments(unstated), (0b10, true));
        assert_eq!(words_arguments(unstated_words(&[0, 5])), (0b10_0001, true));
        assert_eq!(words_arguments(0b11_0000), (0b1, false));
        assert_eq!(words_arguments(0), (0, false));
        // The number and the architecture are no argument's words.
        assert_eq!(words_arguments(0b11), (0, false));

        // The low half of the second argument, tested.
        let tested = [
            stmt(bpf::LD_W_ABS, 24),
            jump(bpf::JMP_JEQ_K, 20, 0, 1),
            stmt(bpf::RET_K, 1),
            stmt(bpf::RET_K, 2),
        ];
        let second_low = if cfg!(target_endian = "little") {
            1 << 6
        } else {
            1 << 7
        };
        let ran = |program: &[SockFilter], choice: Option<bool>| {
            let mut asked = Vec::new();
            let ran = execute_choosing(program, &CALL, unstated, |words| {
                asked.push(words);
                choice
            });
            (ran, asked)
        };
        // Either branch is taken as the caller says, whatever the call holds.
        assert_eq!(
            ran(&tested, Some(true)),
            (Ran::Answered(1), vec![second_low])
        );
        assert_eq!(
            ran(&tested, Some(false)),
            (Ran::Answered(2), vec![second_low])
        );
        assert_eq!(
            ran(&tested, None),
            (Ran::Rests(second_low), vec![second_low])
        );
        // A stated word's test is never the caller's.
        assert_eq!(
            execute_choosing(&tested, &CALL, 0, |_| panic!("nothing is unstated")),
            Ran::Answered(1)
        );
        // A value returned that an unstated word went into is no answer, and
        // no branch to choose.
        let returned = [stmt(bpf::LD_W_ABS, 24), stmt(bpf::RET_A, 0)];
        assert_eq!(ran(&returned, Some(true)), (Ran::Rests(second_low), vec![]));

        // A division by one: zero ends the program with 0, and anything else
        // leaves a quotient as unknown as the divisor.
        let divided = [
            stmt(bpf::LD_W_ABS, 24),
            stmt(TAX, 0),
            stmt(LD_IMM, 9),
            stmt(ALU | DIV | X, 0),
            jump(bpf::JMP_JEQ_K, 0, 0, 1),
            stmt(bpf::RET_K, 1),
            stmt(bpf::RET_K, 2),
        ];
        assert_eq!(
            ran(&divided, Some(true)),
            (Ran::Answered(0), vec![second_low])
        );
        let mut choices = [false, true].into_iter();
        let mut asked = 0;
        let quotient = execute_choosing(&divided, &CALL, unstated, |words| {
            assert_eq!(words, second_low);
            asked += 1;
            choices.next()
        });
        assert_eq!((quotient, asked), (Ran::Answered(1), 2));

        // What the verifier refuses is refused where the call meets it.
        let off_a_word = [stmt(bpf::LD_W_ABS, 2), stmt(bpf::RET_A, 0)];
        assert_eq!(ran(&off_a_word, Some(true)), (Ran::Refused, vec![]));
    }

    #[test]
    fn the_evaluator_refuses_what_the_verifier_refuses() {
        let ret_a = stmt(bpf::RET_A, 0);
        for refused in [
            // Off a word boundary, and beyond `seccomp_data`.
            vec![stmt(bpf::LD_W_ABS, 2), ret_a],
            vec![stmt(bpf::LD_W_ABS, 64), ret_a],
            // A half-word load, which classic BPF has and seccomp refuses.
            vec![stmt(0x28, 0), ret_a],
            // A scratch word past the sixteenth.
            vec![stmt(bpf::more::ST, 16), ret_a],
            // The remainder, which the verifier leaves out.
            vec![stmt(bpf::more::ALU | 0x90, 2), ret_a],
            // A jump past the end, and a program with no return.
            vec![stmt(bpf::JMP_JA, 5), ret_a],
            vec![stmt(bpf::more::LD_IMM, 1)],
            vec![],
        ] {
            assert_eq!(answered(&refused), None, "{refused:?}");
        }
    }

    #[test]
    fn the_evaluator_refuses_what_the_verifier_refuses_off_the_calls_path() {
        use bpf::more::{ALU, DIV, LD_IMM, LD_MEM, LSH, ST};
        let ret_a = stmt(bpf::RET_A, 0);
        let allow = stmt(bpf::RET_K, RET_ALLOW);
        // CALL's syscall number is 5, so a test for 5 takes the first branch
        // and the second is never run.
        let on_five = |rest: u8| jump(bpf::JMP_JEQ_K, 5, 0, rest);
        for refused in [
            // The branch the call does not take jumps past the end.
            vec![stmt(bpf::LD_W_ABS, 0), jump(bpf::JMP_JEQ_K, 5, 0, 9), allow],
            // An instruction outside the set, a division by a constant zero
            // and a shift past the width, none of them run.
            vec![
                stmt(bpf::LD_W_ABS, 0),
                on_five(1),
                allow,
                stmt(0x28, 0),
                allow,
            ],
            vec![
                stmt(bpf::LD_W_ABS, 0),
                on_five(1),
                allow,
                stmt(ALU | DIV, 0),
                allow,
            ],
            vec![
                stmt(bpf::LD_W_ABS, 0),
                on_five(1),
                allow,
                stmt(ALU | LSH, 32),
                allow,
            ],
            // A scratch word stored on the path the call takes and not on the
            // other, then loaded where the two meet.
            vec![
                stmt(bpf::LD_W_ABS, 0),
                on_five(1),
                stmt(ST, 3),
                stmt(LD_MEM, 3),
                ret_a,
            ],
            // A last instruction that is not a return, after the return the
            // call reaches.
            vec![stmt(bpf::LD_W_ABS, 0), on_five(1), allow, stmt(LD_IMM, 1)],
            // One instruction more than the kernel takes.
            std::iter::repeat_n(allow, 4097).collect(),
        ] {
            assert_eq!(answered(&refused), None, "{refused:?}");
        }
        // A word stored on every path to its load is the kernel's to take.
        let stored_on_both = [
            stmt(bpf::LD_W_ABS, 0),
            stmt(ST, 3),
            on_five(1),
            stmt(ST, 3),
            stmt(LD_MEM, 3),
            ret_a,
        ];
        assert_eq!(answered(&stored_on_both), Some(5));
        assert_eq!(answered(&[allow; 4096]), Some(RET_ALLOW));
    }

    #[test]
    fn the_evaluator_tracks_scratch_words_as_the_running_kernel_does() {
        use bpf::more::{LD_MEM, ST};
        if !ferroday_cage_testkit::require::seccomp() {
            return;
        }
        let allow = stmt(bpf::RET_K, RET_ALLOW);
        // Each program stores a scratch word on the branch that runs on and
        // jumps from there to a load of it, past one instruction, which the
        // other branch reaches with no word stored.
        let past = |other| {
            [
                stmt(bpf::LD_W_ABS, 0),
                jump(bpf::JMP_JEQ_K, u32::MAX, 2, 0),
                stmt(ST, 0),
                stmt(bpf::JMP_JA, 1),
                other,
                stmt(LD_MEM, 0),
                allow,
            ]
        };
        for (program, taken) in [
            // A return carries no word to the load.
            (past(allow), false),
            (past(stmt(bpf::RET_A, 0)), false),
            // A jump over the load reaches it with nothing.
            (past(stmt(bpf::JMP_JA, 1)), true),
            // A store beside the jump's.
            (past(stmt(ST, 0)), true),
            (past(stmt(ST, 1)), false),
        ] {
            assert_eq!(accepted(&program), taken, "{program:?}");
            // SAFETY: the child makes raw syscalls over a program allocated
            // before the fork, with no allocation, no lock, no libc and no
            // panic, and every program here that installs allows its exit.
            let installed = unsafe {
                sys::probe(|| {
                    let installed =
                        rustix::thread::set_no_new_privs(true).is_ok() && install(&program).is_ok();
                    i32::from(installed)
                })
            };
            assert_eq!(installed, Ok(Some(i32::from(taken))), "{program:?}");
        }
    }
}
