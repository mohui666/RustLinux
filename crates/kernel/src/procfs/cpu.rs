//! Report processor identity and features actually usable by this kernel.
use super::Text;
use core::{
    arch::x86_64::{__cpuid, __cpuid_count},
    fmt::{self, Write},
};

pub(super) fn render(out: &mut Text) -> fmt::Result {
    let vendor = __cpuid(0);
    let vendor = [vendor.ebx, vendor.edx, vendor.ecx].map(u32::to_le_bytes);
    let standard = __cpuid(1);
    let more = __cpuid_count(7, 0);
    let family = (standard.eax >> 8) & 15;
    let model = (standard.eax >> 4) & 15
        | if matches!(family, 6 | 15) {
            (standard.eax >> 12) & 0xf0
        } else {
            0
        };
    let family = family
        + if family == 15 {
            (standard.eax >> 20) & 255
        } else {
            0
        };
    let mut brand = [0; 48];
    if __cpuid(0x8000_0000).eax >= 0x8000_0004 {
        for (i, chunk) in brand.as_chunks_mut::<16>().0.iter_mut().enumerate() {
            let r = __cpuid(0x8000_0002 + i as u32);
            chunk.copy_from_slice(
                [r.eax, r.ebx, r.ecx, r.edx]
                    .map(u32::to_le_bytes)
                    .as_flattened(),
            );
        }
    }
    let brand = core::str::from_utf8(&brand)
        .unwrap_or("")
        .trim_matches('\0')
        .trim();
    writeln!(
        out,
        "processor\t: 0\narchitecture\t: x86_64\nvendor_id\t: {}",
        core::str::from_utf8(vendor.as_flattened()).unwrap_or("unknown")
    )?;
    writeln!(
        out,
        "cpu family\t: {family}\nmodel\t\t: {model}\nmodel name\t: {brand}\nstepping\t: {}",
        standard.eax & 15
    )?;
    out.write_str("siblings\t: 1\ncpu cores\t: 1\nflags\t\t: fpu fxsr sse sse2 syscall lm")?;
    for (register, set) in [
        (
            standard.edx,
            &[(4, "tsc"), (8, "cx8"), (15, "cmov"), (23, "mmx")][..],
        ),
        (
            standard.ecx,
            &[
                (0, "pni"),
                (1, "pclmulqdq"),
                (9, "ssse3"),
                (12, "fma"),
                (13, "cx16"),
                (19, "sse4_1"),
                (20, "sse4_2"),
                (22, "movbe"),
                (23, "popcnt"),
                (25, "aes"),
                (26, "xsave"),
                (28, "avx"),
                (29, "f16c"),
                (30, "rdrand"),
                (31, "hypervisor"),
            ],
        ),
        (
            more.ebx,
            &[
                (0, "fsgsbase"),
                (3, "bmi1"),
                (5, "avx2"),
                (8, "bmi2"),
                (18, "rdseed"),
                (19, "adx"),
                (29, "sha_ni"),
            ],
        ),
        (__cpuid(0x8000_0001).edx, &[(20, "nx"), (27, "rdtscp")]),
        (__cpuid(0x8000_0001).ecx, &[(0, "lahf_lm"), (5, "abm")]),
    ] {
        for &(bit, name) in set {
            if register & (1u32 << bit) != 0 {
                write!(out, " {name}")?;
            }
        }
    }
    if crate::arch::pku_enabled() {
        out.write_str(" pku ospke")?;
    }
    out.write_str("\n")
}
