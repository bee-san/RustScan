//! nuclei's expression language for `dsl` matchers and extractors: a subset of
//! govaluate. Parsing is bounded in length, tokens and nesting depth.

/// An expression longer than this is skipped.
const MAX_EXPR: usize = 8 * 1024;
const MAX_TOKENS: usize = 4096;
const MAX_DEPTH: usize = 64;
const BAD: &str = "a dsl expression";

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

#[cfg(test)]
mod tests {
    use super::*;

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
}
