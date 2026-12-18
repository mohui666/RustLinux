//! Login supervisor for the original Minix disk, mirroring init/main.c.
#![no_std]
#![no_main]
use user::*;
enum Stage {
    Startup,
    Login,
}
fn spawn(stage: Stage) -> Result<usize> {
    let rc = matches!(stage, Stage::Startup);
    let pid = fork()?;
    if pid == 0 {
        if rc {
            close(0)?;
            open("/etc/rc", RDONLY)?;
        } else {
            for fd in 0..3 {
                close(fd)?;
            }
            cvt(syscall(SETSID, 0, 0, 0))?;
            open(if V012 { "/dev/tty1" } else { "/dev/tty0" }, RDWR)?;
            cvt(syscall(DUP, 0, 0, 0))?;
            cvt(syscall(DUP, 0, 0, 0))?;
        }
        let arg = if rc { c"/bin/sh" } else { c"-/bin/sh" };
        let args = [arg.as_ptr() as usize, 0];
        let env = [
            if rc { c"HOME=/" } else { c"HOME=/usr/root" }.as_ptr() as usize,
            c"PATH=/bin:/usr/bin:/etc".as_ptr() as usize,
            c"TERM=console".as_ptr() as usize,
            0,
        ];
        let code = syscall(
            EXECVE,
            c"/bin/sh".as_ptr() as usize,
            args.as_ptr() as usize,
            env.as_ptr() as usize,
        );
        error!("exec sh: {code}\n");
        exit(127)
    }
    loop {
        let (id, status) = wait(usize::MAX, 0)?;
        if id == pid {
            return Ok(status as usize);
        }
    }
}
fn supervise() -> Result<()> {
    cvt(syscall(SETUP, 0, 0, 0))?;
    spawn(Stage::Startup)?;
    loop {
        let code = spawn(Stage::Login)?;
        cvt(syscall(SYNC, 0, 0, 0))?;
        if code == 99 << 8 || code == 127 << 8 {
            return Ok(());
        }
        print!("init: shell exited ({code:#06x}), restarting\n");
    }
}
#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    if let Err(e) = supervise() {
        error!("init: {}\n", reason(e));
        exit(1);
    }
    exit(0)
}
