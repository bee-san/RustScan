//! Go's regexes, as Rust reads them.

use ::regex::bytes::{Regex, RegexBuilder};
use itertools::Itertools;

pub(super) fn compile(patterns: &[String]) -> Result<Vec<Regex>, String> {
    // It would match everything, so nuclei refuses it.
    if patterns.iter().any(String::is_empty) {
        return Err("a valid HTTP template".to_owned());
    }
    let patterns: Option<Vec<_>> = patterns.iter().map(|p| from_go_regex(p)).collect();
    compile_rust(patterns.ok_or(UNREADABLE)?.into_iter())
}

/// Without Unicode, `\d`, `\w`, `\s` and `\b` are about ASCII, as in Go.
pub(super) fn compile_rust(patterns: impl Iterator<Item = String>) -> Result<Vec<Regex>, String> {
    patterns
        .map(|pattern| RegexBuilder::new(&pattern).unicode(false).build())
        .collect::<Result<_, _>>()
        .map_err(|_| UNREADABLE.to_owned())
}

/// One pattern for the `regex` DSL function, with a limit on its size.
pub(super) fn compile_one(pattern: &str) -> Option<Regex> {
    let pattern = from_go_regex(pattern)?;
    RegexBuilder::new(&pattern)
        .unicode(false)
        .size_limit(1 << 20)
        .build()
        .ok()
}

const UNREADABLE: &str = "a regex that Rust can't read";

/// Escapes what is an ordinary character in Go's regexes, but not in Rust's:
/// `\<` and `\>`, and `[`, `&` and `~` in a class. There is no result for what
/// Rust would accept with another meaning: `--` in a class, which subtracts, and
/// `\x80` to `\xff`, which are bytes and not characters.
fn from_go_regex(pattern: &str) -> Option<String> {
    let mut out = String::new();
    let mut in_class = false;
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(c @ ('<' | '>')) => out.push(c),
                Some('x') if matches!(chars.peek(), Some('8' | '9' | 'a'..='f' | 'A'..='F')) => {
                    return None
                }
                c => {
                    out.push('\\');
                    out.extend(c);
                }
            },
            '[' if in_class && chars.peek() == Some(&':') => {
                out.push('[');
                out.extend(chars.by_ref().peeking_take_while(|c| *c != ']'));
                out.extend(chars.next());
            }
            '[' if !in_class => {
                in_class = true;
                out.push('[');
                out.extend(chars.next_if_eq(&'^'));
                if chars.next_if_eq(&']').is_some() {
                    out.push_str("\\]");
                }
            }
            '-' if in_class && chars.peek() == Some(&'-') => return None,
            '[' | '&' | '~' if in_class => {
                out.push('\\');
                out.push(c);
            }
            _ => {
                in_class &= c != ']';
                out.push(c);
            }
        }
    }
    Some(out)
}
