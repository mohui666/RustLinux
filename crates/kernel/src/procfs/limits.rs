//! /proc/<pid>/limits uses the same RLIMIT_* ordering and units as prlimit64.
use super::*;
use core::fmt;

const RESOURCES: [(&str, &str); 16] = [
    ("Max cpu time", "seconds"),
    ("Max file size", "bytes"),
    ("Max data size", "bytes"),
    ("Max stack size", "bytes"),
    ("Max core file size", "bytes"),
    ("Max resident set", "bytes"),
    ("Max processes", "processes"),
    ("Max open files", "files"),
    ("Max locked memory", "bytes"),
    ("Max address space", "bytes"),
    ("Max file locks", "locks"),
    ("Max pending signals", "signals"),
    ("Max msgqueue size", "bytes"),
    ("Max nice priority", ""),
    ("Max realtime priority", ""),
    ("Max realtime timeout", "us"),
];

pub(super) fn render(t: &Task, out: &mut Text) -> fmt::Result {
    writeln!(
        out,
        "{:<25} {:<20} {:<20} {:<10}",
        "Limit", "Soft Limit", "Hard Limit", "Units"
    )?;
    for ((name, unit), bounds) in RESOURCES.into_iter().zip(&t.limits) {
        write!(out, "{name:<25} ")?;
        for &value in bounds {
            if value == u64::MAX {
                write!(out, "{:<20} ", "unlimited")?;
            } else {
                write!(out, "{value:<20} ")?;
            }
        }
        if !unit.is_empty() {
            write!(out, "{unit:<10}")?;
        }
        out.write_char('\n')?;
    }
    Ok(())
}
