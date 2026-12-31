//! nuclei's expression language for `dsl` matchers and extractors: a subset of
//! govaluate. Parsing is bounded in length, tokens and nesting depth.

use super::regex::compile_one;
use super::{Response, Target};
use ::regex::bytes::Regex;
use once_cell::sync::Lazy;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::Mutex;

/// An expression longer than this is skipped.
const MAX_EXPR: usize = 8 * 1024;
const MAX_TOKENS: usize = 4096;
const MAX_DEPTH: usize = 64;
const BAD: &str = "a dsl expression";
/// Patterns kept for `regex`; the cache is cleared when it is full.
const MAX_PATTERNS: usize = 256;

static PATTERNS: Lazy<Mutex<HashMap<String, Option<Regex>>>> = Lazy::new(Default::default);

/// What an expression works out to.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Value {
    Str(String),
    Num(f64),
    Bool(bool),
}

/// A parsed expression.
#[derive(Debug, Clone)]
pub(super) enum Expr {
    Lit(Value),
    Var(String),
    Call(String, Vec<Expr>),
    Not(Box<Expr>),
    Neg(Box<Expr>),
    Bin(&'static str, Box<Expr>, Box<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(f64),
    Str(String),
    Ident(String),
    Op(&'static str),
    LParen,
    RParen,
    Comma,
}

/// Reads an expression. The error is what it needs that is not supported.
pub(super) fn parse(text: &str) -> Result<Expr, String> {
    if text.len() > MAX_EXPR {
        return Err(BAD.to_owned());
    }
    let toks = lex(text)?;
    let mut parser = Parser {
        toks,
        at: 0,
        depth: 0,
    };
    let expr = parser.expression(0)?;
    if parser.at != parser.toks.len() {
        return Err(BAD.to_owned());
    }
    Ok(expr)
}

fn lex(text: &str) -> Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        let c = rest.as_bytes()[0];
        if c.is_ascii_whitespace() {
            at += 1;
            continue;
        }
        if out.len() >= MAX_TOKENS {
            return Err(BAD.to_owned());
        }
        let tok = match c {
            b'(' => Tok::LParen,
            b')' => Tok::RParen,
            b',' => Tok::Comma,
            b'\'' | b'"' => {
                let (value, len) = lex_string(rest, c)?;
                at += len - 1;
                Tok::Str(value)
            }
            b'0'..=b'9' => {
                let len = rest
                    .find(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
                    .unwrap_or(rest.len());
                let number = rest[..len].parse().map_err(|_| BAD.to_owned())?;
                at += len - 1;
                Tok::Num(number)
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let len = rest
                    .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
                    .unwrap_or(rest.len());
                at += len - 1;
                Tok::Ident(rest[..len].to_owned())
            }
            _ => {
                let ops = [
                    "&&", "||", "==", "!=", "<=", ">=", "<", ">", "!", "+", "-", "*", "/", "%",
                ];
                let op = ops.iter().find(|op| rest.starts_with(*op));
                let op = op.ok_or_else(|| BAD.to_owned())?;
                at += op.len() - 1;
                Tok::Op(op)
            }
        };
        out.push(tok);
        at += 1;
    }
    Ok(out)
}

/// Reads a string with `\n`, `\r`, `\t`, `\0`, `\\`, `\'` and `\"`.
fn lex_string(rest: &str, quote: u8) -> Result<(String, usize), String> {
    let mut out = String::new();
    let mut chars = rest.char_indices().skip(1);
    while let Some((at, c)) = chars.next() {
        if c as u32 == u32::from(quote) {
            return Ok((out, at + 1));
        }
        if c != '\\' {
            out.push(c);
            continue;
        }
        let (_, escaped) = chars.next().ok_or_else(|| BAD.to_owned())?;
        match escaped {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '0' => out.push('\0'),
            '\\' | '\'' | '"' => out.push(escaped),
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    Err(BAD.to_owned())
}

struct Parser {
    toks: Vec<Tok>,
    at: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.at)
    }

    fn next(&mut self) -> Option<Tok> {
        let tok = self.toks.get(self.at).cloned();
        self.at += usize::from(tok.is_some());
        tok
    }

    /// An expression, with operators of at least the given precedence.
    fn expression(&mut self, min: u8) -> Result<Expr, String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(BAD.to_owned());
        }
        let mut left = self.unary()?;
        while let Some(Tok::Op(op)) = self.peek() {
            let prec = precedence(op);
            if prec == 0 || prec < min {
                break;
            }
            let op = *op;
            self.at += 1;
            let right = self.expression(prec + 1)?;
            left = Expr::Bin(op, Box::new(left), Box::new(right));
        }
        self.depth -= 1;
        Ok(left)
    }

    fn unary(&mut self) -> Result<Expr, String> {
        let mut ops = Vec::new();
        while let Some(Tok::Op(op @ ("!" | "-"))) = self.peek() {
            ops.push(*op);
            self.at += 1;
            if ops.len() > MAX_DEPTH {
                return Err(BAD.to_owned());
            }
        }
        let mut expr = self.primary()?;
        for op in ops.into_iter().rev() {
            expr = if op == "!" {
                Expr::Not(Box::new(expr))
            } else {
                Expr::Neg(Box::new(expr))
            };
        }
        Ok(expr)
    }

    fn primary(&mut self) -> Result<Expr, String> {
        match self.next() {
            Some(Tok::Num(number)) => Ok(Expr::Lit(Value::Num(number))),
            Some(Tok::Str(text)) => Ok(Expr::Lit(Value::Str(text))),
            Some(Tok::Ident(name)) => {
                if self.peek() == Some(&Tok::LParen) {
                    self.at += 1;
                    let mut args = Vec::new();
                    if self.peek() == Some(&Tok::RParen) {
                        self.at += 1;
                    } else {
                        loop {
                            args.push(self.expression(0)?);
                            match self.next() {
                                Some(Tok::Comma) => continue,
                                Some(Tok::RParen) => break,
                                _ => return Err(BAD.to_owned()),
                            }
                        }
                    }
                    Ok(Expr::Call(name, args))
                } else {
                    match name.as_str() {
                        "true" => Ok(Expr::Lit(Value::Bool(true))),
                        "false" => Ok(Expr::Lit(Value::Bool(false))),
                        _ => Ok(Expr::Var(name)),
                    }
                }
            }
            Some(Tok::LParen) => {
                let expr = self.expression(0)?;
                if self.next() != Some(Tok::RParen) {
                    return Err(BAD.to_owned());
                }
                Ok(expr)
            }
            _ => Err(BAD.to_owned()),
        }
    }
}

fn precedence(op: &str) -> u8 {
    match op {
        "||" => 1,
        "&&" => 2,
        "==" | "!=" => 3,
        "<" | "<=" | ">" | ">=" => 4,
        "+" | "-" => 5,
        "*" | "/" | "%" => 6,
        _ => 0,
    }
}

impl Value {
    /// The value as text, for extractors.
    pub(super) fn text(&self) -> String {
        match self {
            Self::Str(text) => text.clone(),
            Self::Num(number) if *number == number.trunc() && number.abs() < 1e15 => {
                format!("{}", *number as i64)
            }
            Self::Num(number) => format!("{number}"),
            Self::Bool(value) => value.to_string(),
        }
    }

    fn truth(&self) -> Result<bool, String> {
        match self {
            Self::Bool(value) => Ok(*value),
            _ => Err("not true or false".to_owned()),
        }
    }
}

/// What an expression can read.
pub(super) struct Vars<'a> {
    pub response: &'a Response,
    pub target: &'a Target<'a>,
    pub template_id: &'a str,
    pub template_name: &'a str,
    pub severity: &'a str,
    pub tags: &'a str,
    pub path: &'a str,
    pub method: &'a str,
}

impl Vars<'_> {
    fn get(&self, name: &str) -> Option<Value> {
        let text = |bytes: &[u8]| Value::Str(String::from_utf8_lossy(bytes).into_owned());
        Some(match name {
            "body" => text(&self.response.body),
            "header" | "all_headers" => text(&self.response.head),
            "response" | "raw" => text(&[&self.response.head[..], &self.response.body].concat()),
            "status_code" => Value::Num(self.response.status.into()),
            "content_length" => Value::Num(self.response.body.len() as f64),
            "content_type" => Value::Str(self.response.content_type.clone()),
            "duration" => Value::Num(self.response.duration),
            "host" => Value::Str(self.target.host.clone()),
            "hostname" => Value::Str(self.target.authority.clone()),
            "port" => Value::Num(self.target.address.port().into()),
            "scheme" => Value::Str(self.target.scheme.to_owned()),
            "ip" => Value::Str(self.target.address.ip().to_string()),
            "path" => Value::Str(self.path.to_owned()),
            "method" => Value::Str(self.method.to_owned()),
            "template_id" => Value::Str(self.template_id.to_owned()),
            "template_name" => Value::Str(self.template_name.to_owned()),
            "severity" => Value::Str(self.severity.to_owned()),
            "tags" => Value::Str(self.tags.to_owned()),
            _ => return None,
        })
    }
}

/// Works out an expression. A missing variable or a wrong type is an error,
/// which makes the expression false.
pub(super) fn eval(expr: &Expr, vars: &Vars<'_>) -> Result<Value, String> {
    match expr {
        Expr::Lit(value) => Ok(value.clone()),
        Expr::Var(name) => vars.get(name).ok_or_else(|| format!("no variable {name}")),
        Expr::Call(name, args) => {
            let args = args
                .iter()
                .map(|arg| eval(arg, vars))
                .collect::<Result<Vec<_>, _>>()?;
            call(name, &args)
        }
        Expr::Not(inner) => Ok(Value::Bool(!eval(inner, vars)?.truth()?)),
        Expr::Neg(inner) => match eval(inner, vars)? {
            Value::Num(number) => Ok(Value::Num(-number)),
            _ => Err("not a number".to_owned()),
        },
        Expr::Bin("&&", left, right) => {
            if !eval(left, vars)?.truth()? {
                return Ok(Value::Bool(false));
            }
            Ok(Value::Bool(eval(right, vars)?.truth()?))
        }
        Expr::Bin("||", left, right) => {
            if eval(left, vars)?.truth()? {
                return Ok(Value::Bool(true));
            }
            Ok(Value::Bool(eval(right, vars)?.truth()?))
        }
        Expr::Bin(op, left, right) => {
            let left = eval(left, vars)?;
            let right = eval(right, vars)?;
            binary(op, &left, &right)
        }
    }
}

/// The value of an expression as true or false; anything else is false.
pub(super) fn eval_bool(expr: &Expr, vars: &Vars<'_>) -> bool {
    matches!(eval(expr, vars), Ok(Value::Bool(true)))
}

/// The value of an expression as text, for extractors.
pub(super) fn eval_text(expr: &Expr, vars: &Vars<'_>) -> Option<String> {
    eval(expr, vars).ok().map(|value| value.text())
}

fn binary(op: &str, left: &Value, right: &Value) -> Result<Value, String> {
    match (op, left, right) {
        ("==", _, _) => Ok(Value::Bool(same(left, right))),
        ("!=", _, _) => Ok(Value::Bool(!same(left, right))),
        ("+", Value::Str(a), Value::Str(b)) => Ok(Value::Str(format!("{a}{b}"))),
        (_, Value::Num(a), Value::Num(b)) => match op {
            "+" => Ok(Value::Num(a + b)),
            "-" => Ok(Value::Num(a - b)),
            "*" => Ok(Value::Num(a * b)),
            "/" if *b != 0.0 => Ok(Value::Num(a / b)),
            "%" if *b != 0.0 => Ok(Value::Num(a % b)),
            "/" | "%" => Err("division by zero".to_owned()),
            _ => Ok(Value::Bool(compare(op, a, b)?)),
        },
        (_, Value::Str(a), Value::Str(b)) if matches!(op, "<" | "<=" | ">" | ">=") => {
            Ok(Value::Bool(compare(op, a, b)?))
        }
        _ => Err("not numbers or strings".to_owned()),
    }
}

fn compare<T: PartialOrd>(op: &str, a: &T, b: &T) -> Result<bool, String> {
    Ok(match op {
        "<" => a < b,
        "<=" => a <= b,
        ">" => a > b,
        ">=" => a >= b,
        _ => return Err("an operator".to_owned()),
    })
}

fn same(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Str(a), Value::Str(b)) => a == b,
        (Value::Num(a), Value::Num(b)) => a == b,
        (Value::Bool(a), Value::Bool(b)) => a == b,
        _ => false,
    }
}

/// If RustScan knows the function.
pub(super) fn has_function(name: &str) -> bool {
    matches!(
        name,
        "contains"
            | "contains_all"
            | "contains_any"
            | "to_lower"
            | "tolower"
            | "regex"
            | "len"
            | "compare_versions"
    )
}

fn call(name: &str, args: &[Value]) -> Result<Value, String> {
    match name {
        "contains" => {
            let (text, part) = two_strings(name, args)?;
            Ok(Value::Bool(text.contains(part)))
        }
        "contains_all" | "contains_any" => {
            let Some(Value::Str(text)) = args.first() else {
                return Err(format!("{name} takes a string"));
            };
            let parts = args[1..]
                .iter()
                .map(|arg| match arg {
                    Value::Str(part) => Ok(part.as_str()),
                    _ => Err(format!("{name} takes strings")),
                })
                .collect::<Result<Vec<_>, _>>()?;
            if parts.is_empty() {
                return Err(format!("{name} takes a string and more"));
            }
            let mut found = parts.iter().map(|part| text.contains(part));
            Ok(Value::Bool(if name == "contains_all" {
                found.all(|found| found)
            } else {
                found.any(|found| found)
            }))
        }
        "to_lower" | "tolower" => Ok(Value::Str(one_string(name, args)?.to_lowercase())),
        "regex" => {
            let (pattern, text) = two_strings(name, args)?;
            Ok(Value::Bool(regex_matches(pattern, text)))
        }
        "len" => Ok(Value::Num(one_string(name, args)?.len() as f64)),
        "compare_versions" => {
            let Some(Value::Str(version)) = args.first() else {
                return Err(format!("{name} takes a version"));
            };
            if args.len() < 2 {
                return Err(format!("{name} takes a version and a constraint"));
            }
            let mut all = true;
            for constraint in &args[1..] {
                let Value::Str(constraint) = constraint else {
                    return Err(format!("{name} takes strings"));
                };
                all &= version_matches(version, constraint)?;
            }
            Ok(Value::Bool(all))
        }
        _ => Err(format!("the dsl function {name}")),
    }
}

/// If `version` meets a constraint such as `>= 1.2.0` or `1.2.3`.
fn version_matches(version: &str, constraint: &str) -> Result<bool, String> {
    let constraint = constraint.trim();
    let (op, wanted) = if let Some(rest) = constraint.strip_prefix(">=") {
        (">=", rest)
    } else if let Some(rest) = constraint.strip_prefix("<=") {
        ("<=", rest)
    } else if let Some(rest) = constraint.strip_prefix("==") {
        ("==", rest)
    } else if let Some(rest) = constraint.strip_prefix("!=") {
        ("!=", rest)
    } else if let Some(rest) = constraint.strip_prefix('>') {
        (">", rest)
    } else if let Some(rest) = constraint.strip_prefix('<') {
        ("<", rest)
    } else if let Some(rest) = constraint.strip_prefix('=') {
        ("==", rest)
    } else {
        ("==", constraint)
    };
    let order = compare_parts(&version_parts(version), &version_parts(wanted));
    Ok(match op {
        ">=" => order != Ordering::Less,
        "<=" => order != Ordering::Greater,
        ">" => order == Ordering::Greater,
        "<" => order == Ordering::Less,
        "==" => order == Ordering::Equal,
        _ => order != Ordering::Equal,
    })
}

/// The numbers in a version: `1.2.3-beta` is `[1, 2, 3]`.
fn version_parts(text: &str) -> Vec<u64> {
    text.trim()
        .trim_start_matches(['v', 'V'])
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .map(|part| part.parse().unwrap_or(u64::MAX))
        .collect()
}

/// Compares versions part by part; a missing part is zero.
fn compare_parts(a: &[u64], b: &[u64]) -> Ordering {
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x.cmp(&y);
        }
    }
    Ordering::Equal
}

fn regex_matches(pattern: &str, text: &str) -> bool {
    let mut cache = PATTERNS.lock().unwrap_or_else(|error| error.into_inner());
    if cache.len() >= MAX_PATTERNS {
        cache.clear();
    }
    let compiled = cache
        .entry(pattern.to_owned())
        .or_insert_with(|| compile_one(pattern));
    compiled
        .as_ref()
        .is_some_and(|regex| regex.is_match(text.as_bytes()))
}

fn one_string<'a>(name: &str, args: &'a [Value]) -> Result<&'a str, String> {
    match args {
        [Value::Str(text)] => Ok(text),
        _ => Err(format!("{name} takes a string")),
    }
}

fn two_strings<'a>(name: &str, args: &'a [Value]) -> Result<(&'a str, &'a str), String> {
    match args {
        [Value::Str(a), Value::Str(b)] => Ok((a, b)),
        _ => Err(format!("{name} takes two strings")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::TryInto;

    fn call(expr: &Expr) -> Option<&str> {
        match expr {
            Expr::Call(name, _) => Some(name),
            _ => None,
        }
    }

    #[test]
    fn parses_operators_in_order() {
        let expr = parse("1 + 2 * 3 == 7 && !false || true").unwrap();
        match expr {
            Expr::Bin("||", _, _) => {}
            other => panic!("{:?}", other),
        }
        let expr = parse("a < b + 1").unwrap();
        match expr {
            Expr::Bin("<", _, right) => assert!(matches!(*right, Expr::Bin("+", _, _))),
            other => panic!("{:?}", other),
        }
    }

    #[test]
    fn parses_calls_strings_and_numbers() {
        let expr = parse("contains(body, 'a\\'b\\n')").unwrap();
        assert_eq!(call(&expr), Some("contains"));
        let expr = parse("to_number(\"1.5\") == 1.5").unwrap();
        assert!(matches!(expr, Expr::Bin("==", _, _)));
        let expr = parse("len(split(body, \",\")) - 1").unwrap();
        assert!(matches!(expr, Expr::Bin("-", _, _)));
    }

    #[test]
    fn refuses_what_is_too_big_or_broken() {
        assert!(parse("").is_err());
        assert!(parse("contains(body)").is_ok());
        assert!(parse("contains(body,").is_err());
        assert!(parse("a b").is_err());
        assert!(parse("'open").is_err());
        assert!(parse("a = b").is_err());
        let nested = |n: usize| format!("{}1{}", "(".repeat(n), ")".repeat(n));
        assert!(parse(&nested(64)).is_err());
        assert!(parse(&nested(63)).is_ok());
        assert!(parse(&format!("{}true", "!".repeat(65))).is_err());
        assert!(parse(&format!("{}true", "!".repeat(64))).is_ok());
        assert!(parse(&format!("{}1", "1+".repeat(3000))).is_err());
        assert!(parse(&"a".repeat(MAX_EXPR + 1)).is_err());
    }

    fn vars<'a>(response: &'a Response, target: &'a Target<'a>) -> Vars<'a> {
        Vars {
            response,
            target,
            template_id: "id",
            template_name: "name",
            severity: "low",
            tags: "a,b",
            path: "/x",
            method: "GET",
        }
    }

    #[test]
    fn evaluates_operators_and_types() {
        let response = Response {
            status: 200,
            head: b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".to_vec(),
            body: b"hello world".to_vec(),
            is_compressed: false,
            content_type: "text/html".to_owned(),
            duration: 0.5,
        };
        let target = Target {
            address: "127.0.0.1:80".parse().unwrap(),
            host: "127.0.0.1".to_owned(),
            scheme: "http",
            authority: "127.0.0.1".to_owned(),
            base: "http://127.0.0.1".to_owned(),
            server_name: "127.0.0.1".to_owned().try_into().unwrap(),
            tls: None,
            failures: Default::default(),
            failures_in_a_row: Default::default(),
        };
        let vars = vars(&response, &target);
        let yes = |text: &str| eval_bool(&parse(text).unwrap(), &vars);
        assert!(yes("contains(body, 'world')"));
        assert!(!yes("contains(body, 'World')"));
        assert!(yes("status_code == 200 && content_type == 'text/html'"));
        assert!(yes("status_code >= 200 && status_code < 300"));
        assert!(yes("1 + 2 * 3 == 7"));
        assert!(yes("'a' + 'b' == 'ab'"));
        assert!(yes("!(status_code == 404)"));
        assert!(yes("duration > 0.4"));
        assert!(yes("port == 80 && scheme == 'http' && host == '127.0.0.1'"));
        assert!(yes(
            "path == '/x' && method == 'GET' && template_id == 'id'"
        ));
        // A missing variable or a wrong type is false, not an error.
        assert!(!yes("no_such_variable == 'x'"));
        assert!(!yes("body"));
        assert!(!yes("status_code == '200'"));
        assert!(!yes("1 / 0 == 1"));
        assert!(!yes("contains(body)"));
        assert!(yes("contains_all(body, 'hello', 'world')"));
        assert!(!yes("contains_all(body, 'hello', 'nope')"));
        assert!(yes("contains_any(body, 'nope', 'world')"));
        assert!(!yes("contains_any(body, 'nope', 'nada')"));
        assert!(!yes("contains_all(body)"));
        assert!(!yes("contains_any(body)"));
        assert!(yes("to_lower('AbC') == 'abc'"));
        assert!(yes("tolower('HELLO') == 'hello'"));
        assert!(!yes("to_lower(body)"));
        assert!(yes("regex('^hello', body)"));
        assert!(!yes("regex('^world', body)"));
        assert!(yes("regex('(?i)WORLD$', body)"));
        assert!(!yes("regex('(', body)"));
        // Rust would read this pattern in another way than Go.
        assert!(!yes("regex('[a[b]', body)"));
        assert!(!yes("regex('^hello')"));
        assert!(yes("len('abc') == 3"));
        assert!(yes("len(body) == 11"));
        assert!(yes("compare_versions('1.2.3', '>= 1.2.0')"));
        assert!(yes("compare_versions('1.2.3', '>= 1.2.0', '< 2.0')"));
        assert!(!yes("compare_versions('1.2.3', '>= 2.0')"));
        assert!(yes("compare_versions('8.0.318', '8.0.318')"));
        assert!(yes("compare_versions('1.2', '== 1.2.0')"));
        assert!(!yes("compare_versions('1.2.3', '!= 1.2.3')"));
        assert!(yes("compare_versions('v1.2.3-beta', '>= 1.2.3')"));
        assert!(!yes("compare_versions('1.2.3')"));
        // `&&` and `||` stop at the first answer that decides it.
        assert!(yes("true || no_such_variable == 'x'"));
        assert!(!yes("false && no_such_variable == 'x'"));
        assert_eq!(
            eval_text(&parse("status_code").unwrap(), &vars),
            Some("200".to_owned())
        );
        assert_eq!(
            eval_text(&parse("body").unwrap(), &vars),
            Some("hello world".to_owned())
        );
        assert_eq!(eval_text(&parse("1 / 0").unwrap(), &vars), None);
    }
}
