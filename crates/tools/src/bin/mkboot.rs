//! Make a reproducible FAT16 removable UEFI volume without a host mount.
use std::{env, fs, io};
const SECTOR: usize = 512;
const SECTORS: usize = 8192;
const FAT: usize = 32;
const ROOT: usize = 1 + 2 * FAT;
const DATA: usize = ROOT + 32;

fn entry(block: &mut [u8], name: &[u8; 11], directory: bool, cluster: u16, size: usize) {
    block[..11].copy_from_slice(name);
    block[11] = if directory { 16 } else { 32 };
    block[24..26].copy_from_slice(&0x21u16.to_le_bytes());
    block[26..28].copy_from_slice(&cluster.to_le_bytes());
    block[28..32].copy_from_slice(&(size as u32).to_le_bytes());
}
fn volume(app: &[u8]) -> io::Result<Vec<u8>> {
    let count = app.len().div_ceil(SECTOR);
    if count == 0 || count > SECTORS - DATA - 2 {
        return Err(io::Error::other("invalid EFI payload length"));
    }
    let mut disk = vec![0u8; SECTORS * SECTOR];
    disk[..11].copy_from_slice(b"\xeb\x3c\x90RUSTUEFI");
    for (off, val) in [
        (11, SECTOR),
        (14, 1),
        (17, 512),
        (19, SECTORS),
        (22, FAT),
        (24, 32),
        (26, 64),
    ] {
        disk[off..off + 2].copy_from_slice(&(val as u16).to_le_bytes());
    }
    disk[13] = 1;
    disk[16] = 2;
    disk[21] = 0xf8;
    disk[36] = 0x80;
    disk[38] = 0x29;
    disk[39..62].copy_from_slice(b"RUSTNO NAME    FAT16   ");
    disk[510..512].copy_from_slice(&[0x55, 0xaa]);
    for start in [1, 1 + FAT] {
        let table = &mut disk[start * SECTOR..(start + FAT) * SECTOR];
        for i in 0..count + 4 {
            let next = match i {
                0 => 0xfff8,
                i if i < 4 || i == count + 3 => 0xffff,
                _ => i + 1,
            };
            table[2 * i..2 * i + 2].copy_from_slice(&(next as u16).to_le_bytes());
        }
    }
    entry(&mut disk[ROOT * SECTOR..], b"EFI        ", true, 2, 0);
    for (i, parent) in [0, 2].into_iter().enumerate() {
        let block = &mut disk[(DATA + i) * SECTOR..];
        entry(block, b".          ", true, i as u16 + 2, 0);
        entry(&mut block[32..], b"..         ", true, parent, 0);
        if i == 0 {
            entry(&mut block[64..], b"BOOT       ", true, 3, 0);
        } else {
            entry(&mut block[64..], b"BOOTX64 EFI", false, 4, app.len());
        }
    }
    let start = (DATA + 2) * SECTOR;
    disk[start..start + app.len()].copy_from_slice(app);
    Ok(disk)
}
fn main() -> io::Result<()> {
    let args = env::args_os().collect::<Vec<_>>();
    if args.len() != 3 {
        return Err(io::Error::other("usage: mkboot <efi> <image>"));
    }
    fs::write(&args[2], volume(&fs::read(&args[1])?)?)
}
#[test]
fn esp_has_two_matching_tables_and_native_boot_path() {
    let fs = volume(&[9; 513]).unwrap();
    assert_eq!(
        &fs[SECTOR..(1 + FAT) * SECTOR],
        &fs[(1 + FAT) * SECTOR..ROOT * SECTOR]
    );
    let second = (DATA + 1) * SECTOR + 64;
    assert_eq!(&fs[second..second + 11], b"BOOTX64 EFI");
    assert_eq!(&fs[SECTOR + 8..SECTOR + 12], &[5, 0, 255, 255]);
    assert_eq!(&fs[(DATA + 2) * SECTOR..][..513], &[9; 513]);
}
