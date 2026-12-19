use std::{env, error::Error, path::PathBuf, process::Command};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn run(command: &mut Command) -> Result<()> {
    if !command.status()?.success() {
        return Err(format!("vDSO build failed: {command:?}").into());
    }
    Ok(())
}

// rust-lld ships with the pinned Rust toolchain on both macOS and Linux.
// Link a freestanding shared object without a host C compiler or sysroot.
fn build_vdso() -> Result<()> {
    println!("cargo:rerun-if-changed=src/vdso");
    println!("cargo:rerun-if-changed=../shared/src/abi.rs");
    let out = PathBuf::from(env::var("OUT_DIR")?);
    let rustc = env::var("RUSTC")?;
    let root = Command::new(&rustc).args(["--print", "sysroot"]).output()?;
    if !root.status.success() {
        return Err("rustc could not locate the toolchain".into());
    }
    let linker = PathBuf::from(std::str::from_utf8(&root.stdout)?.trim())
        .join("lib/rustlib")
        .join(env::var("HOST")?)
        .join("bin/rust-lld");
    let object = out.join("vdso.o");
    run(Command::new(rustc)
        .args([
            "--edition=2024",
            "--crate-name=vdso",
            "--crate-type=lib",
            "--emit=obj",
            "--target=x86_64-unknown-none",
            "-Dwarnings",
            "-Cpanic=abort",
            "-Crelocation-model=pic",
            "-Ccode-model=small",
            "-Copt-level=s",
            "src/vdso/lib.rs",
            "-o",
        ])
        .arg(&object))?;
    run(Command::new(linker)
        .args([
            "-flavor",
            "gnu",
            "-m",
            "elf_x86_64",
            "-shared",
            "-Bsymbolic",
            "--no-undefined",
            "--hash-style=both",
            "-soname",
            "linux-vdso.so.1",
            "--version-script",
            "src/vdso/version.map",
            "-T",
            "src/vdso/link.ld",
            "-z",
            "max-page-size=4096",
            "-s",
            "-o",
        ])
        .arg(out.join("vdso.so"))
        .arg(object))
}

fn main() -> Result<()> {
    let dir = env!("CARGO_MANIFEST_DIR");
    println!("cargo:rerun-if-changed=link.ld");
    println!("cargo:rustc-link-arg-bins=-T{dir}/link.ld");
    println!("cargo:rustc-link-arg-bins=--build-id=none");
    println!("cargo:rustc-link-arg-bins=-zmax-page-size=4096");
    build_vdso()
}
