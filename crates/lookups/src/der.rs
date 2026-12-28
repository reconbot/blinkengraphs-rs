//! One element of a certificate's encoding (X.690 DER). Only definite lengths, as DER demands, and
//! nothing read past the end, since the bytes come from whoever runs the web server.

use crate::{Day, Time};

#[derive(Clone, Copy)]
pub(crate) struct Der<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    /// With its tag and length, which is what a signature covers.
    pub whole: &'a [u8],
}

pub(crate) const BITS: u8 = 0x03;
const OID: u8 = 0x06;
pub(crate) const ASCII: u8 = 0x16;
pub(crate) const SEQUENCE: u8 = 0x30;

impl<'a> Der<'a> {
    pub fn new(bytes: &'a [u8]) -> Option<Der<'a>> {
        let (&tag, &short) = (bytes.first()?, bytes.get(1)?);
        let (mut at, mut length) = (2, short as usize);
        if short >= 0x80 {
            let size = (short & 0x7F) as usize;
            if !(1..=4).contains(&size) {
                return None;
            }
            let long = bytes.get(at..at + size)?.iter();
            length = long.fold(0u32, |n, b| n << 8 | u32::from(*b)) as usize;
            at += size;
        }
        let end = at.checked_add(length)?;
        Some(Der {
            tag,
            content: bytes.get(at..end)?,
            whole: &bytes[..end],
        })
    }

    /// What a constructed element holds, up to the first thing that isn't an element.
    pub fn children(&self) -> Vec<Der<'a>> {
        let (mut rest, mut found) = (self.content, vec![]);
        if self.tag & 0x20 != 0 {
            while let Some(next) = Der::new(rest) {
                rest = &rest[next.whole.len()..];
                found.push(next);
            }
        }
        found
    }

    /// Every element of a kind, however deep.
    pub fn all(&self, tag: u8) -> Vec<Der<'a>> {
        self.within(tag, 0)
    }

    fn within(&self, tag: u8, depth: usize) -> Vec<Der<'a>> {
        if self.tag == tag {
            return vec![*self];
        }
        if depth == 12 {
            return vec![];
        }
        let inside = self.children().into_iter();
        inside.flat_map(|c| c.within(tag, depth + 1)).collect()
    }

    pub fn is_oid(&self, oid: &[u8]) -> bool {
        self.tag == OID && self.content == oid
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(self.content).into_owned()
    }

    /// UTCTime or GeneralizedTime, in the forms RFC 5280 section 4.1.2.5 allows.
    pub fn time(&self) -> Option<Time> {
        let digits = self.content.strip_suffix(b"Z")?;
        let long = match (self.tag, digits.len()) {
            (0x17, 12) => false,
            (0x18, 14) => true,
            _ => return None,
        };
        if !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let pairs: Vec<i64> = digits
            .chunks(2)
            .map(|p| i64::from(p[0] - b'0') * 10 + i64::from(p[1] - b'0'))
            .collect();
        let (year, rest) = if long {
            (pairs[0] * 100 + pairs[1], &pairs[2..])
        } else {
            (
                pairs[0] + if pairs[0] < 50 { 2000 } else { 1900 },
                &pairs[1..],
            )
        };
        let day = Day::new(year, rest[0], rest[1])?;
        Some(day.time() + rest[2] * 3600 + rest[3] * 60 + rest[4])
    }
}

/// An object identifier's numbers, as they are encoded.
pub(crate) fn oid(arcs: &[u32]) -> Vec<u8> {
    let first = arcs[0] * 40 + arcs[1];
    let mut out = vec![];
    for mut arc in std::iter::once(first).chain(arcs[2..].iter().copied()) {
        let start = out.len();
        out.push((arc & 0x7F) as u8);
        while arc > 0x7F {
            arc >>= 7;
            out.insert(start, (arc & 0x7F) as u8 | 0x80);
        }
    }
    out
}

/// A signature, and exactly the bytes it covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signed<'a> {
    pub algorithm: Algorithm,
    pub body: &'a [u8],
    pub signature: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Rsa256,
    Rsa384,
    Rsa512,
    Ecdsa256,
    Ecdsa384,
    Ecdsa512,
}

impl Algorithm {
    fn of(id: &Der) -> Option<Algorithm> {
        use Algorithm::*;
        [
            (Rsa256, &[1, 2, 840, 113_549, 1, 1, 11][..]),
            (Rsa384, &[1, 2, 840, 113_549, 1, 1, 12]),
            (Rsa512, &[1, 2, 840, 113_549, 1, 1, 13]),
            (Ecdsa256, &[1, 2, 840, 10_045, 4, 3, 2]),
            (Ecdsa384, &[1, 2, 840, 10_045, 4, 3, 3]),
            (Ecdsa512, &[1, 2, 840, 10_045, 4, 3, 4]),
        ]
        .into_iter()
        .find_map(|(a, arcs)| id.is_oid(&oid(arcs)).then_some(a))
    }
}

impl<'a> Signed<'a> {
    /// The shape certificates and revocation lists share: a body, an algorithm, a signature.
    pub(crate) fn new(parts: &[Der<'a>]) -> Option<Signed<'a>> {
        let [body, algorithm, signature] = parts else {
            return None;
        };
        if signature.tag != BITS || signature.content.first() != Some(&0) {
            return None;
        }
        Some(Signed {
            algorithm: Algorithm::of(algorithm.children().first()?)?,
            body: body.whole,
            signature: &signature.content[1..],
        })
    }
}

/// Characters outside the alphabet, such as line ends, are passed over.
pub(crate) fn base64(text: &str) -> Vec<u8> {
    let (mut out, mut bits, mut held) = (vec![], 0u32, 0);
    for c in text.bytes().take_while(|c| *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        bits = bits << 6 | u32::from(v);
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
        }
    }
    out
}
