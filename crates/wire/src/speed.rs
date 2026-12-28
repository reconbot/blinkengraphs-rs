//! The speed test (spec `rules/speed-test.md`): a download from Cloudflare, then an upload to it,
//! run only when asked for.

use crate::{
    ms, tcp,
    tls::{self, Secured, Trust},
};
use serde::Deserialize;
use std::{
    io::{Read, Write},
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Spec `check-up.json` `speed_test`.
#[derive(Debug, Deserialize)]
struct Terms {
    down_url: String,
    up_url: String,
    seconds: f64,
    down_bytes: u64,
    up_bytes: u64,
    ramp_s: f64,
    hd_mbps: f64,
    uhd_mbps: f64,
}

static TERMS: LazyLock<Terms> = LazyLock::new(|| {
    #[derive(Deserialize)]
    struct CheckUp {
        speed_test: Terms,
    }
    let text = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/check-up.json"
    ));
    let file: CheckUp = serde_json::from_str(text).expect("spec/check-up.json has speed_test");
    file.speed_test
});

/// The most a whole test moves, in bytes.
pub fn most_bytes() -> u64 {
    TERMS.down_bytes + TERMS.up_bytes
}

/// From samples of seconds since the start and bytes so far. `None` when nothing moved.
pub fn rate(samples: &[(f64, f64)]) -> Option<f64> {
    let last = samples.last()?;
    let ramp = TERMS.ramp_s.min(last.0 / 3.0);
    let before = samples.iter().rfind(|s| s.0 <= ramp);
    let from = before.copied().unwrap_or((0.0, 0.0));
    let (seconds, bytes) = (last.0 - from.0, last.1 - from.1);
    (seconds > 0.0 && bytes > 0.0).then(|| bytes * 8.0 / seconds / 1e6)
}

/// "7.9 Mbps", or "94 Mbps" from 10.
pub fn shown(mbps: f64) -> String {
    if mbps < 10.0 {
        format!("{mbps:.1} Mbps")
    } else {
        format!("{mbps:.0} Mbps")
    }
}

pub fn is_slow(down_mbps: f64) -> bool {
    down_mbps < TERMS.hd_mbps
}

pub fn grade(down_mbps: f64) -> &'static str {
    if is_slow(down_mbps) {
        "Too slow for HD video"
    } else if down_mbps < TERMS.uhd_mbps {
        "Enough for HD video, not for 4K"
    } else {
        "Enough for 4K video"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Down,
    Up,
}

/// Requests at once.
const AT_ONCE: usize = 4;
/// Of one upload; the next follows it.
const UPLOAD: usize = 10_000_000;
const SAMPLE: Duration = Duration::from_millis(250);

/// One direction's rate in Mbps, or why there is none. `progress` hears the rate so far.
pub fn measure(direction: Direction, progress: impl FnMut(Option<f64>)) -> Result<f64, String> {
    let (url, limit) = match direction {
        Direction::Down => (&TERMS.down_url, TERMS.down_bytes),
        Direction::Up => (&TERMS.up_url, TERMS.up_bytes),
    };
    let rest = url.strip_prefix("https://").expect("an https address");
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let test = Transfer {
        direction,
        host,
        path,
        moved: AtomicU64::new(0),
        refusal: Mutex::new(None),
        stop: AtomicBool::new(false),
        ends: Instant::now() + Duration::from_secs_f64(TERMS.seconds),
    };
    thread::scope(|s| {
        for _ in 0..AT_ONCE {
            s.spawn(|| test.run());
        }
        test.watch(limit, progress)
    })
}

struct Transfer<'a> {
    direction: Direction,
    host: &'a str,
    path: &'a str,
    moved: AtomicU64,
    refusal: Mutex<Option<String>>,
    stop: AtomicBool,
    ends: Instant,
}

impl Transfer<'_> {
    fn watch(&self, limit: u64, mut progress: impl FnMut(Option<f64>)) -> Result<f64, String> {
        let (start, mut samples) = (Instant::now(), vec![]);
        loop {
            thread::sleep(SAMPLE.min(tcp::left(self.ends)));
            let moved = self.moved.load(Ordering::Relaxed);
            samples.push((start.elapsed().as_secs_f64(), moved as f64));
            let over = tcp::left(self.ends).is_zero() || moved >= limit;
            let refusal = self.refusal.lock().unwrap().clone();
            if over || refusal.is_some() {
                self.stop.store(true, Ordering::Relaxed);
                return match refusal {
                    Some(why) => Err(why),
                    None => rate(&samples).ok_or_else(|| "Nothing arrived".into()),
                };
            }
            progress(rate(&samples));
        }
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed) || tcp::left(self.ends).is_zero()
    }

    fn refuse(&self, why: String) {
        self.refusal.lock().unwrap().get_or_insert(why);
    }

    /// One request after another, on one connection for as long as it lasts.
    fn run(&self) {
        let mut line = None;
        while !self.stopped() && self.refusal.lock().unwrap().is_none() {
            let open = match line.take().map_or_else(|| self.connect(), Ok) {
                Ok(open) => open,
                Err(why) => {
                    if self.moved.load(Ordering::Relaxed) == 0 {
                        self.refuse(why);
                        return;
                    }
                    thread::sleep(ms(200));
                    continue;
                }
            };
            line = self.request(open);
        }
    }

    fn connect(&self) -> Result<Secured, String> {
        let host = self.host;
        let line = tcp::connect(host, 443, self.ends);
        let line = line.map_err(|_| format!("{host} can't be reached"))?;
        tls::secure(line, host, Trust::Checked).map_err(|e| match e {
            tls::Fault::BadCertificate => format!("{host}'s certificate isn't trusted"),
            _ => format!("{host} can't be reached"),
        })
    }

    /// `None` when the connection can't be used again.
    fn request(&self, mut line: Secured) -> Option<Secured> {
        let (verb, length) = match self.direction {
            Direction::Down => ("GET", String::new()),
            Direction::Up => (
                "POST",
                format!("Content-Type: application/octet-stream\r\nContent-Length: {UPLOAD}\r\n"),
            ),
        };
        let head = format!(
            "{verb} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: blinkengraphs\r\nAccept: */*\r\n\
             {length}\r\n",
            self.path, self.host
        );
        line.write_all(head.as_bytes()).ok()?;
        let mut buffer = vec![0; 65_536];
        if self.direction == Direction::Up {
            // All zeros: nothing of the person's is sent.
            let mut left = UPLOAD;
            while left > 0 {
                if self.stopped() {
                    return None;
                }
                let n = left.min(buffer.len());
                line.write_all(&buffer[..n]).ok()?;
                self.moved.fetch_add(n as u64, Ordering::Relaxed);
                left -= n;
            }
        }
        line.flush().ok()?;
        let (reply, early) = headers(&mut line, &mut buffer)?;
        if reply.status != 200 {
            self.refuse(match reply.status {
                429 => "Cloudflare asks to wait before another test".into(),
                n => format!("Cloudflare refused the test ({n})"),
            });
            return None;
        }
        let count = |n: usize| {
            if self.direction == Direction::Down {
                self.moved.fetch_add(n as u64, Ordering::Relaxed);
            }
        };
        count(early);
        let mut left = reply.length.map(|l| l.saturating_sub(early as u64));
        while left != Some(0) && !self.stopped() {
            let n = line.read(&mut buffer).ok().filter(|n| *n > 0)?;
            count(n);
            left = left.map(|l| l.saturating_sub(n as u64));
        }
        (left == Some(0)).then_some(line)
    }
}

struct Head {
    status: u16,
    length: Option<u64>,
}

/// The reply's headers, and how much of its body came with them.
fn headers(line: &mut impl Read, buffer: &mut [u8]) -> Option<(Head, usize)> {
    let mut filled = 0;
    loop {
        let n = line.read(&mut buffer[filled..]).ok().filter(|n| *n > 0)?;
        filled += n;
        let end = buffer[..filled].windows(4).position(|w| w == b"\r\n\r\n");
        let Some(end) = end else { continue };
        let text = String::from_utf8_lossy(&buffer[..end]).to_lowercase();
        let mut lines = text.lines();
        let status = lines.next()?.split(' ').nth(1)?.parse().ok()?;
        let length = lines.find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok());
        return Some((Head { status, length }, filled - end - 4));
    }
}
