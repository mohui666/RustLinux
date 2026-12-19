//! Allocation-free shell grammar. Words borrow a caller-owned, unquoted line.
use crate::abi::*;
pub fn columns(c: char) -> usize {
    if matches!(c as u32,0x3000..=0x9fff | 0xff00..=0xffff) {
        2
    } else {
        1
    }
}

pub const LINE: usize = 512;
pub const STAGES: usize = 8;

#[derive(Clone, Copy, Default)]
pub struct Command<'a> {
    pub args: [&'a str; MAX_ARGS],
    pub count: usize,
    pub input: Option<&'a str>,
    pub output: Option<&'a str>,
    pub append: bool,
}
pub struct Pipeline<'a> {
    pub stages: [Command<'a>; STAGES],
    pub count: usize,
    pub background: bool,
}
enum Token<'a> {
    Word(&'a str),
    Pipe,
    Background,
    Input,
    Output(bool),
}
fn token<'a>(raw: &mut &[u8], scratch: &mut &'a mut [u8]) -> Result<Option<Token<'a>>> {
    *raw = raw.trim_ascii_start();
    let Some((&b, rest)) = raw.split_first() else {
        return Ok(None);
    };
    let special = match b {
        b'|' => Some(Token::Pipe),
        b'&' => Some(Token::Background),
        b'<' => Some(Token::Input),
        b'>' => Some(Token::Output(rest.starts_with(b">"))),
        _ => None,
    };
    if let Some(t) = special {
        *raw = if matches!(t, Token::Output(true)) {
            &rest[1..]
        } else {
            rest
        };
        return Ok(Some(t));
    }
    let mut len = 0;
    let mut quote = None;
    while let Some((&mut_b, suffix)) = raw.split_first() {
        let mut ch = mut_b;
        if quote.is_none() && (ch.is_ascii_whitespace() || b"|&<>".contains(&ch)) {
            break;
        }
        *raw = suffix;
        if quote == Some(ch) {
            quote = None;
            continue;
        }
        if quote.is_none() && matches!(ch, b'\'' | b'"') {
            quote = Some(ch);
            continue;
        }
        if ch == b'\\' && quote != Some(b'\'') {
            let (&escaped, tail) = raw.split_first().ok_or(EINVAL)?;
            ch = escaped;
            *raw = tail;
        }
        if ch == 0 {
            return Err(EINVAL);
        }
        *scratch.get_mut(len).ok_or(E2BIG)? = ch;
        len += 1;
    }
    if quote.is_some() {
        return Err(EINVAL);
    }
    if len >= MAX_PATH {
        return Err(ENAMETOOLONG);
    }
    let (word, remaining) = core::mem::take(scratch).split_at_mut(len);
    *scratch = remaining;
    Ok(Some(Token::Word(
        core::str::from_utf8(word).map_err(|_| EINVAL)?,
    )))
}
pub fn parse<'a>(mut raw: &[u8], mut scratch: &'a mut [u8]) -> Result<Pipeline<'a>> {
    let mut p = Pipeline {
        stages: [Command::default(); STAGES],
        count: 1,
        background: false,
    };
    while let Some(t) = token(&mut raw, &mut scratch)? {
        let cmd = &mut p.stages[p.count - 1];
        match t {
            Token::Word(s) => {
                if cmd.count == MAX_ARGS {
                    return Err(E2BIG);
                }
                cmd.args[cmd.count] = s;
                cmd.count += 1;
            }
            Token::Pipe => {
                if cmd.count == 0 {
                    return Err(EINVAL);
                }
                if p.count == STAGES {
                    return Err(E2BIG);
                }
                p.count += 1;
            }
            Token::Background => {
                if !raw.trim_ascii().is_empty() {
                    return Err(EINVAL);
                }
                p.background = true;
            }
            op => {
                let Some(Token::Word(path)) = token(&mut raw, &mut scratch)? else {
                    return Err(EINVAL);
                };
                if let Token::Output(append) = op {
                    cmd.output = Some(path);
                    cmd.append = append;
                } else {
                    cmd.input = Some(path);
                }
            }
        }
    }
    if p.stages[p.count - 1].count == 0 {
        return Err(EINVAL);
    }
    Ok(p)
}
