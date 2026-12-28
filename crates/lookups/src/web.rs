use std::collections::HashMap;

/// An HTTP/1.1 reply as it arrives (RFC 9112), from any web server a stranger runs. Nothing in it
/// is trusted: not its lengths, and not that it ever ends.
#[derive(Clone, Debug, Default)]
pub struct WebReply {
    pub status: u16,
    /// Names in lower case; one sent twice has both values, as RFC 9110 section 5.3 joins them.
    pub headers: HashMap<String, String>,
    /// The names of the cookies it set.
    pub cookies: Vec<String>,
    pub body: Vec<u8>,
    /// Whether the headers are all in.
    pub has_headers: bool,
    pub is_complete: bool,
    /// The body is longer than the limit, and is kept up to there.
    pub is_cut: bool,
    next: Next,
    line: Vec<u8>,
    lines: Vec<String>,
    overhead: usize,
    limit: usize,
    bodiless: bool,
}

/// Not HTTP, headers without end, or a body cut short.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

#[derive(Clone, Copy, Debug, Default)]
enum Next {
    #[default]
    Headers,
    Size,
    Data(usize),
    DataEnd,
    Trailer,
    UntilClosed,
}

impl WebReply {
    /// `bodiless`: the request was a HEAD, so a length says nothing about what follows.
    pub fn new(limit: usize, bodiless: bool) -> WebReply {
        WebReply {
            limit,
            bodiless,
            ..Default::default()
        }
    }

    pub fn append(&mut self, bytes: &[u8]) -> Result<(), Malformed> {
        let mut rest = bytes;
        while !self.is_complete && !rest.is_empty() {
            match self.next {
                Next::Data(left) => {
                    let (taken, after) = rest.split_at(left.min(rest.len()));
                    self.keep(taken);
                    rest = after;
                    if left > taken.len() {
                        self.next = Next::Data(left - taken.len());
                    } else if self.chunked() {
                        self.next = Next::DataEnd;
                    } else {
                        self.is_complete = true;
                    }
                }
                Next::UntilClosed => {
                    self.keep(rest);
                    rest = &[];
                }
                _ => {
                    let end = rest.iter().position(|b| *b == b'\n');
                    let piece = &rest[..end.unwrap_or(rest.len())];
                    self.overhead += piece.len() + 1;
                    if self.overhead > crate::Checks::get().limits.http_overhead_bytes {
                        return Err(Malformed);
                    }
                    self.line.extend(piece);
                    let Some(end) = end else {
                        return Ok(());
                    };
                    rest = &rest[end + 1..];
                    let line = std::mem::take(&mut self.line);
                    let line = line.strip_suffix(b"\r").unwrap_or(&line);
                    self.read(&String::from_utf8_lossy(line))?;
                }
            }
        }
        Ok(())
    }

    /// The server closed the connection, which is how a body without a length ends.
    pub fn close(&mut self) -> Result<(), Malformed> {
        self.is_complete |= matches!(self.next, Next::UntilClosed);
        if self.is_complete {
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    fn chunked(&self) -> bool {
        let encoding = self.headers.get("transfer-encoding");
        encoding.is_some_and(|e| e.to_lowercase().contains("chunked"))
    }

    fn keep(&mut self, bytes: &[u8]) {
        let room = self.limit - self.body.len();
        self.body.extend(&bytes[..bytes.len().min(room)]);
        if self.body.len() == self.limit {
            (self.is_cut, self.is_complete) = (true, true);
        }
    }

    fn read(&mut self, line: &str) -> Result<(), Malformed> {
        match self.next {
            Next::Headers if line.is_empty() => return self.read_headers(),
            Next::Headers => self.lines.push(line.into()),
            Next::Size => {
                let digits = line.split(';').next().unwrap_or("").trim();
                // Signed, so a size no server could mean is refused.
                self.next = match i64::from_str_radix(digits, 16) {
                    Ok(0) => Next::Trailer,
                    Ok(size @ 1..) => Next::Data(size as usize),
                    _ => return Err(Malformed),
                };
            }
            Next::DataEnd if line.is_empty() => self.next = Next::Size,
            Next::DataEnd => return Err(Malformed),
            Next::Trailer => self.is_complete = line.is_empty(),
            Next::Data(_) | Next::UntilClosed => {}
        }
        Ok(())
    }

    fn read_headers(&mut self) -> Result<(), Malformed> {
        let lines = std::mem::take(&mut self.lines);
        let mut start = lines.first().ok_or(Malformed)?.split(' ');
        let is_http = start.next().is_some_and(|v| v.starts_with("HTTP/1."));
        let status = start.find(|w| !w.is_empty()).and_then(|s| s.parse().ok());
        let status: u16 = match status {
            Some(s @ 100..=999) if is_http => s,
            _ => return Err(Malformed),
        };
        // An interim reply; the real one follows.
        if status < 200 {
            return Ok(());
        }
        for (name, value) in lines[1..].iter().filter_map(|l| l.split_once(':')) {
            let (name, value) = (name.to_lowercase(), value.trim());
            if name == "set-cookie" {
                let cookie = value.split(['=', ';']).next().unwrap_or("");
                self.cookies.push(cookie.into());
            }
            self.headers
                .entry(name)
                .and_modify(|v| *v += &format!(", {value}"))
                .or_insert_with(|| value.into());
        }
        self.status = status;
        self.has_headers = true;
        if self.bodiless || status == 204 || status == 304 {
            self.is_complete = true;
        } else if self.chunked() {
            self.next = Next::Size;
        } else if let Some(length) = self.headers.get("content-length") {
            let length = length.parse().map_err(|_| Malformed)?;
            self.next = Next::Data(length);
            self.is_complete = length == 0;
        } else {
            self.next = Next::UntilClosed;
        }
        Ok(())
    }
}
