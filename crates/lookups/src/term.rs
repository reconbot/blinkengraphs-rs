use crate::host_name;
use serde::Serialize;
use std::net::Ipv6Addr;

/// What becomes of a sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Sign {
    Pass,
    Fail,
    SoftFail,
    Neutral,
}

/// One term of an SPF record, held to the grammar of RFC 7208 section 12.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Term {
    All(Sign),
    Include(String),
    /// These three stand for the record's own domain where they name none.
    A(Option<String>, Lengths),
    Mx(Option<String>, Lengths),
    Ptr(Option<String>),
    /// An address, or a block of them.
    Ip(String),
    Exists(String),
    Redirect(String),
    Explanation,
    /// Allowed, and ignored (section 6).
    UnknownModifier,
}

/// How much of each kind of address has to match; `None` for all of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lengths {
    pub four: Option<String>,
    pub six: Option<String>,
}

fn sign(term: &str) -> Option<Sign> {
    Some(match term.as_bytes().first()? {
        b'+' => Sign::Pass,
        b'-' => Sign::Fail,
        b'~' => Sign::SoftFail,
        b'?' => Sign::Neutral,
        _ => return None,
    })
}

impl Term {
    /// What a sender that matches the term gets; a term without a sign lets it pass (section
    /// 4.6.2).
    pub fn sign(term: &str) -> Sign {
        sign(term).unwrap_or(Sign::Pass)
    }

    /// `None` for a term that breaks the grammar, which voids the whole record (section 4.6).
    pub fn read(term: &str) -> Option<Term> {
        // A qualifier can't lead a modifier, so an `=` after the name decides which it is.
        let end = term
            .find(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c)))
            .unwrap_or(term.len());
        if term.starts_with(|c: char| c.is_ascii_alphabetic())
            && let Some(value) = term[end..].strip_prefix('=')
        {
            return match term[..end].to_ascii_lowercase().as_str() {
                "redirect" => is_domain(value).then(|| Term::Redirect(host_name(value))),
                "exp" => is_domain(value).then_some(Term::Explanation),
                _ => macro_string(value).map(|_| Term::UnknownModifier),
            };
        }
        let sign = sign(term);
        let body = if sign.is_some() { &term[1..] } else { term };
        let (name, rest) = body.split_at(body.find([':', '/']).unwrap_or(body.len()));
        // What follows the colon, where there is one.
        let argument = rest.strip_prefix(':');
        let domain = || argument.filter(|a| is_domain(a)).map(host_name);
        match name.to_ascii_lowercase().as_str() {
            "all" => rest
                .is_empty()
                .then_some(Term::All(sign.unwrap_or(Sign::Pass))),
            "include" => domain().map(Term::Include),
            "exists" => domain().map(Term::Exists),
            "ptr" if rest.is_empty() => Some(Term::Ptr(None)),
            "ptr" => domain().map(|d| Term::Ptr(Some(d))),
            name @ ("a" | "mx") => {
                let (bare, lengths) = cut_dual_cidr(rest)?;
                let host = match bare.strip_prefix(':') {
                    Some(d) if is_domain(d) => Some(host_name(d)),
                    None if bare.is_empty() => None,
                    _ => return None,
                };
                Some(match name {
                    "a" => Term::A(host, lengths),
                    _ => Term::Mx(host, lengths),
                })
            }
            "ip4" => argument
                .filter(|a| is_network(a, 32, is_ipv4))
                .map(|a| Term::Ip(a.into())),
            "ip6" => argument
                .filter(|a| is_network(a, 128, |s| s.parse::<Ipv6Addr>().is_ok()))
                .map(|a| Term::Ip(a.into())),
            _ => None,
        }
    }
}

/// domain-spec: a macro-string that ends in a macro, or in a dot and a top label.
fn is_domain(s: &str) -> bool {
    let Some(ends_in_macro) = macro_string(s) else {
        return false;
    };
    if s.is_empty() || ends_in_macro {
        return !s.is_empty();
    }
    let Some((_, top)) = s.strip_suffix('.').unwrap_or(s).rsplit_once('.') else {
        return false;
    };
    // An all-digit label would make it an IP address.
    !top.is_empty()
        && !top.starts_with('-')
        && !top.ends_with('-')
        && top.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        && !top.bytes().all(|c| c.is_ascii_digit())
}

/// `None` when `s` isn't a macro-string; otherwise whether a macro ends it.
fn macro_string(s: &str) -> Option<bool> {
    let (mut rest, mut ends_in_macro) = (s, false);
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        ends_in_macro = c == '%';
        if !ends_in_macro {
            if !c.is_ascii_graphic() {
                return None;
            }
            continue;
        }
        rest = match rest.as_bytes().first()? {
            b'%' | b'_' | b'-' => &rest[1..],
            b'{' => {
                let (inside, after) = rest[1..].split_once('}')?;
                if !is_macro(inside) {
                    return None;
                }
                after
            }
            _ => return None,
        };
    }
    Some(ends_in_macro)
}

/// `c`, `r` and `t` belong to explanations alone (section 7.2).
fn is_macro(s: &str) -> bool {
    let Some(rest) = s.strip_prefix(|c: char| "slodiphvSLODIPHV".contains(c)) else {
        return false;
    };
    let after = rest.trim_start_matches(|c: char| c.is_ascii_digit());
    let digits = &rest[..rest.len() - after.len()];
    // "The DIGIT transformer [...] MUST be nonzero" (section 7.1).
    if !digits.is_empty() && digits.bytes().all(|d| d == b'0') {
        return false;
    }
    after
        .strip_prefix(['r', 'R'])
        .unwrap_or(after)
        .chars()
        .all(|c| ".-+,/_=".contains(c))
}

fn length(s: &str, most: u16) -> bool {
    (1..=3).contains(&s.len())
        && s.bytes().all(|c| c.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'))
        && s.parse::<u16>().is_ok_and(|n| n <= most)
}

/// `/24`, `//64` and `/24//64` taken off the end; `None` when one is out of range. Any other
/// slash belongs to the domain, whose grammar allows it.
fn cut_dual_cidr(s: &str) -> Option<(&str, Lengths)> {
    fn cut<'a>(s: &'a str, mark: &str) -> Option<(&'a str, &'a str)> {
        let left = s.trim_end_matches(|c: char| c.is_ascii_digit());
        let digits = &s[left.len()..];
        let left = left.strip_suffix(mark)?;
        (!digits.is_empty()).then_some((left, digits))
    }
    let (mut left, mut lengths) = (s, Lengths::default());
    if let Some((l, six)) = cut(left, "//") {
        if !length(six, 128) {
            return None;
        }
        (left, lengths.six) = (l, Some(six.into()));
    }
    if let Some((l, four)) = cut(left, "/") {
        if !length(four, 32) {
            return None;
        }
        (left, lengths.four) = (l, Some(four.into()));
    }
    Some((left, lengths))
}

fn is_network(s: &str, most: u16, is_address: impl Fn(&str) -> bool) -> bool {
    match s.split_once('/') {
        Some((address, bits)) => is_address(address) && length(bits, most),
        None => is_address(s),
    }
}

fn is_ipv4(s: &str) -> bool {
    s.split('.').count() == 4 && s.split('.').all(|p| length(p, 255))
}
