//! Only installed on the temporary full-regression disk.
#![no_std]
#![no_main]

use user::*;

mod acctcheck;
mod advisecheck;
mod aio_check;
mod atcheck;
mod attrcheck;
mod cachecheck;
mod capcheck;
mod clockcheck;
mod eventcheck;
mod execatcheck;
mod fanotifycheck;
mod futexcheck;
mod handlecheck;
mod inotifycheck;
mod iopriocheck;
mod kcmpcheck;
mod kernelcheck;
mod keycheck;
mod landlockcheck;
mod lockcheck;
mod memfdcheck;
mod mountcheck;
mod mqcheck;
mod nativecheck;
mod netcheck;
mod numacheck;
mod pathcheck;
mod perfcheck;
mod pidfdcheck;
mod prctlcheck;
mod processvmcheck;
mod quotacheck;
mod resourcecheck;
mod rseqcheck;
mod schedcheck;
mod seccompcheck;
mod signalcheck;
mod signalfdcheck;
mod sparsecheck;
mod threadsignal;
mod timercheck;
mod transfercheck;
mod uffdcheck;
mod uringcheck;
mod vectorcheck;
mod verify;
mod vmcheck;
mod waitcheck;
mod xattrcheck;

user::commands!(run);

fn run(command: &str, args: &[&str]) -> Result<()> {
    match command {
        "kerneltest" if args == ["file-caps"] => capcheck::after_exec()?,
        "kerneltest" if args == ["landlock-exec"] => landlockcheck::after_exec()?,
        "kerneltest" if args == ["proc-startup"] => atcheck::proc_startup()?,
        "kerneltest" if args.first() == Some(&"mapped-exe") => {
            execatcheck::mapped(args.get(1).copied().ok_or(EINVAL)?)?
        }
        "kerneltest" if args == ["xattr-create"] => xattrcheck::run()?,
        "kerneltest" if args == ["xattr-verify"] => xattrcheck::verify()?,
        "kerneltest" => kernelcheck::run()?,
        "mediatest" => kernelcheck::media()?,
        "guitest" => kernelcheck::display()?,
        "nettest" => netcheck::verify()?,
        "systest" => verify::system_interfaces()?,
        "swaptest" => verify::swaptest()?,
        "abitest" => verify::process_and_files()?,
        _ => return Err(EINVAL),
    }
    Ok(())
}
