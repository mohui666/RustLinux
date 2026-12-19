//! Linux classic BPF restricted to seccomp_data. No packet operations,
//! indirect loads, user pointers, helpers or backward edges are allowed.
use super::{KILL_PROCESS, KILL_THREAD};
use shared::abi::{EINVAL, Result};

pub(super) const MAX: usize = 4096;
pub(super) const WORDS: usize = 16;
const SCRATCH: usize = 16;
const WIDTH: u32 = (WORDS * size_of::<u32>()) as u32;
const X: u16 = 0x08;

struct Instruction {
    op: u16,
    yes: usize,
    no: usize,
    k: u32,
}
impl Instruction {
    fn decode([lo, hi, jt, jf, a, b, c, d]: [u8; 8]) -> Self {
        Self {
            op: u16::from_le_bytes([lo, hi]),
            yes: jt.into(),
            no: jf.into(),
            k: u32::from_le_bytes([a, b, c, d]),
        }
    }
}

/// Each slot starts at the identity for intersection, except the entry
/// point where no scratch memory is initialized. All predecessors precede
/// their targets, so a single pass is sufficient even at branch joins.
pub(super) fn validate(code: &[[u8; 8]]) -> Result<()> {
    if code.len() > MAX
        || !matches!(
            code.last().map(|&i| Instruction::decode(i).op),
            Some(0x06 | 0x16)
        )
    {
        return Err(EINVAL);
    }
    let mut initialized = [u16::MAX; MAX];
    initialized[0] = 0;
    for (pc, &raw) in code.iter().enumerate() {
        let Instruction { op, yes, no, k } = Instruction::decode(raw);
        let next = pc + 1;
        let mut mem = initialized[pc];
        match op {
            // LD, LDX immediate/length and TAX, TXA.
            0x00 | 0x01 | 0x80 | 0x81 | 0x07 | 0x87 => {}
            0x20 if k < WIDTH && k & 3 == 0 => {}
            0x02 | 0x03 if k < SCRATCH as u32 => mem |= 1 << k,
            0x60 | 0x61 if k < SCRATCH as u32 && mem & (1 << k) != 0 => {}
            0x34 if k == 0 => return Err(EINVAL),
            0x64 | 0x74 if k >= 32 => return Err(EINVAL),
            0x04 | 0x0c | 0x14 | 0x1c | 0x24 | 0x2c | 0x34 | 0x3c | 0x44 | 0x4c | 0x54 | 0x5c
            | 0x64 | 0x6c | 0x74 | 0x7c | 0x84 | 0xa4 | 0xac => {}
            0x05 if next + (k as usize) < code.len() => {
                initialized[next + k as usize] &= mem;
                continue;
            }
            0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x45 | 0x4d
                if next + yes.max(no) < code.len() =>
            {
                initialized[next + yes] &= mem;
                initialized[next + no] &= mem;
                continue;
            }
            0x06 | 0x16 => continue,
            _ => return Err(EINVAL),
        }
        // A final RET was verified above.
        initialized[next] &= mem;
    }
    Ok(())
}

pub(super) fn run(code: &[[u8; 8]], data: &[u32; WORDS]) -> u32 {
    let mut scratch = [0u32; SCRATCH];
    let (mut a, mut x, mut pc) = (0u32, 0u32, 0);
    while let Some(&raw) = code.get(pc) {
        let Instruction { op, yes, no, k } = Instruction::decode(raw);
        pc += 1;
        let operand = if op & X != 0 { x } else { k };
        match op & !X {
            0x00 => a = k,
            0x01 => x = k,
            0x02 => scratch[k as usize] = a,
            0x03 => scratch[k as usize] = x,
            0x20 => a = data[k as usize / 4],
            0x60 => a = scratch[k as usize],
            0x61 => x = scratch[k as usize],
            0x80 => a = WIDTH,
            0x81 => x = WIDTH,
            0x07 => x = a,
            0x87 => a = x,
            0x04 => a = a.wrapping_add(operand),
            0x14 => a = a.wrapping_sub(operand),
            0x24 => a = a.wrapping_mul(operand),
            0x34 if operand == 0 => return KILL_THREAD,
            0x34 => a /= operand,
            0x44 => a |= operand,
            0x54 => a &= operand,
            0x64 => a = a.wrapping_shl(operand),
            0x74 => a = a.wrapping_shr(operand),
            0x84 => a = a.wrapping_neg(),
            0xa4 => a ^= operand,
            0x05 => pc += k as usize,
            0x15 => pc += if a == operand { yes } else { no },
            0x25 => pc += if a > operand { yes } else { no },
            0x35 => pc += if a >= operand { yes } else { no },
            0x45 => pc += if a & operand != 0 { yes } else { no },
            0x06 => return k,
            0x16 => return a,
            _ => return KILL_PROCESS,
        }
    }
    KILL_PROCESS
}
