//! Go's regexes, as Rust reads them.

use ::regex::bytes::{Regex, RegexBuilder};

pub(super) fn compile(patterns: &[String]) -> Result<Vec<Regex>, String> {
    // It would match everything, so nuclei refuses it.
    if patterns.iter().any(String::is_empty) {
        return Err("a valid HTTP template".to_owned());
    }
    if patterns.iter().any(|pattern| reads_differently(pattern)) {
        return Err(READS_DIFFERENTLY.to_owned());
    }
    compile_rust(patterns.iter().cloned())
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
    if reads_differently(pattern) {
        return None;
    }
    RegexBuilder::new(pattern)
        .unicode(false)
        .size_limit(1 << 20)
        .build()
        .ok()
}

const READS_DIFFERENTLY: &str = "a regex that Rust reads in another way";
const UNREADABLE: &str = "a regex that Rust can't read";

/// True when Go and Rust both read the pattern without an error, but with
/// different meanings: `\<` and `\>`, `\x80` to `\xff`, and in a character
/// class `[` (but not `[:name:]`), `&&`, `~~` and `--`.
fn reads_differently(pattern: &str) -> bool {
    let mut chars = pattern.chars().peekable();
    let mut in_class = false;
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('<' | '>') => return true,
                Some('x') if matches!(chars.peek(), Some('8' | '9' | 'a'..='f' | 'A'..='F')) => {
                    return true
                }
                _ => {}
            }
        } else if c == '[' && !in_class {
            in_class = true;
            chars.next_if_eq(&'^');
            chars.next_if_eq(&']');
        } else if c == '[' && chars.peek() != Some(&':') {
            return true;
        } else if c == '[' {
            chars.find(|&c| c == ']');
        } else if c == ']' {
            in_class = false;
        } else if in_class && matches!(c, '&' | '~' | '-') && chars.peek() == Some(&c) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::reads_differently;

    #[test]
    fn patterns_rust_reads_in_another_way_are_known() {
        let different = [
            r"\<",
            r"\>",
            r"a\<b",
            r"\x80",
            r"\x9F",
            r"\xa0",
            r"\xff",
            r"[\x80]",
            r"[\w--.]1",
            r"[\w&&\d]1",
            r"[\w~~\d]1",
            r"[a[b]",
            r"[[]",
            r"[]&~[]1",
            r"[a&&b]",
            r"[a~~b]",
            r"[a--b]",
        ];
        for pattern in different {
            assert!(reads_differently(pattern), "{:?}", pattern);
        }
    }

    #[test]
    fn patterns_rust_reads_the_same_are_left_alone() {
        let same = [
            "",
            "abc",
            r"(?i)ABC",
            r"\d+\w\s\b",
            r"a<b>c",
            r"a&&b",
            r"a~~b",
            r"a--b",
            r"\x7f",
            r"\x{ff}",
            r"\\<",
            r"v[]a]1",
            r"[a&~b]",
            r"[\-]",
            r"[a\&b]",
            r"[a-z]",
            r"[^\]]",
            r"[[:alpha:]]",
            r"[[:^alpha:]]",
            r"[]]",
            r"a]b",
            r"a[b]c",
            r"[a[:digit:]]",
        ];
        for pattern in same {
            assert!(!reads_differently(pattern), "{:?}", pattern);
        }
    }
}
