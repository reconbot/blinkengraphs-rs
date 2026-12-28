//! `speed`: whether the connection is fast enough (spec `rules/speed-test.md`).

use crate::{
    mode::{self, Outcome, progress},
    page::Page,
};
use lookups::headline::{Headline, Level};
use model::{Family, Target};
use probe::{SystemTransport, Transport};
use serde_json::Map;
use std::{
    net::IpAddr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use wire::speed::{Direction, grade, is_slow, measure, shown};

/// Of the router, before the test.
const PINGS: usize = 5;
const BETWEEN: Duration = Duration::from_millis(300);

struct Speed {
    down: f64,
    /// `None` when that half gave no result.
    up: Option<f64>,
    /// The router's median ping, before the test and during it.
    router: Option<f64>,
    router_busy: Option<f64>,
}

struct Router {
    transport: SystemTransport,
    address: Option<IpAddr>,
}

impl Router {
    fn new() -> Router {
        let transport = SystemTransport::default();
        let address = transport.lookup(&Target::Gateway, Family::V4);
        Router { transport, address }
    }

    fn ping(&self) -> Option<f64> {
        let to = (self.address?, 64);
        let sent = self
            .transport
            .echo(None, &[to], Duration::from_millis(1000))?;
        let echo = sent.into_iter().next()?.reply()?;
        echo.reached.then_some(echo.rtt.as_secs_f64() * 1000.0)
    }

    /// The median of pings sent until `enough` says so.
    fn median(&self, enough: impl Fn(usize) -> bool) -> Option<f64> {
        self.address?;
        let (mut sent, mut all) = (0, vec![]);
        while !enough(sent) {
            all.extend(self.ping());
            sent += 1;
            // One that ignores pings is not asked all through the test.
            if sent == PINGS && all.is_empty() {
                return None;
            }
            std::thread::sleep(BETWEEN);
        }
        all.sort_by(f64::total_cmp);
        all.get(all.len() / 2).copied()
    }
}

/// An error says why there is no result.
fn test() -> Result<Speed, String> {
    let link = || probe::links().into_iter().find(|l| l.default_route);
    let began = link().map(|l| l.id);
    let megabytes = wire::speed::most_bytes() / 1_000_000;
    progress(&format!("Testing, with up to {megabytes} MB…"));
    let pings = Router::new();
    let router = pings.median(|sent| sent >= PINGS);
    let done = AtomicBool::new(false);
    let run = |direction, name: &str| {
        measure(direction, |rate| {
            let rate = rate.map_or("…".into(), shown);
            progress(&format!("{name} {rate}"));
        })
    };
    let (down, up, router_busy) = std::thread::scope(|s| {
        let busy = s.spawn(|| pings.median(|_| done.load(Ordering::Relaxed)));
        let down = run(Direction::Down, "Download");
        // Its failure leaves the download's result standing.
        let up = down.is_ok().then(|| run(Direction::Up, "Upload"));
        done.store(true, Ordering::Relaxed);
        (down, up.and_then(Result::ok), busy.join().unwrap())
    });
    progress("");
    if link().map(|l| l.id) != began {
        return Err("the network changed during the test".into());
    }
    Ok(Speed {
        down: down?,
        up,
        router,
        router_busy,
    })
}

impl Speed {
    fn outcome(&self) -> Outcome {
        let mut parts = Map::new();
        let mut add = |name: &str, v: Option<f64>| {
            let rounded = v.map(|v| records::num((v * 100.0).round() / 100.0));
            parts.extend(rounded.map(|v| (name.to_string(), v)));
        };
        add("down_mbps", Some(self.down));
        add("up_mbps", self.up);
        add("router_ms", self.router);
        add("router_busy_ms", self.router_busy);
        parts.insert("grade".into(), grade(self.down).into());
        let level = if is_slow(self.down) {
            Level::Warn
        } else {
            Level::Fine
        };
        let mut page = Page::new(mode::color());
        page.headline(&Headline {
            level,
            title: grade(self.down).into(),
            note: String::new(),
        });
        page.fact("Download", &[shown(self.down)]);
        let up = self.up.map_or("No result".into(), shown);
        page.fact("Upload", &[up]);
        if let (Some(before), Some(during)) = (self.router, self.router_busy) {
            let ms = model::rtt_text;
            let said = format!("{} before, {} during the test", ms(before), ms(during));
            page.fact("Router ping", &[said]);
        }
        Outcome {
            level,
            record: mode::record("speed", None, None, parts),
            text: page.text(),
        }
    }
}

pub fn run() -> Result<Outcome, String> {
    Ok(test()?.outcome())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_failed_upload_leaves_the_download_standing() {
        let found = Speed {
            down: 7.9,
            up: None,
            router: Some(4.0),
            router_busy: Some(61.0),
        }
        .outcome();
        let mut record = found.record;
        record["at"] = json!("");
        // `records.json`'s own case.
        let expected = json!({"at": "", "record": "speed", "down_mbps": 7.9, "router_ms": 4,
            "router_busy_ms": 61, "grade": "Too slow for HD video"});
        assert_eq!(record, expected);
        assert!(found.text.contains("  Upload         No result\n"));
        assert!(
            found
                .text
                .contains("Router ping    4 ms before, 61 ms during the test\n")
        );
    }
}
