//! The spec's `vectors/speed-test/` against `wire`'s speed test.

use serde_json::{Value as Json, json};
use wire::speed;

fn cases(name: &str) -> Vec<Json> {
    let root = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/vectors/speed-test/"
    );
    let text = std::fs::read_to_string(format!("{root}{name}.json")).unwrap();
    let mut file: Json = serde_json::from_str(&text).unwrap();
    serde_json::from_value(file["cases"].take()).unwrap()
}

#[test]
fn rate() {
    for case in cases("rate") {
        let samples: Vec<(f64, f64)> = serde_json::from_value(case["samples"].clone()).unwrap();
        let (rate, expected) = (speed::rate(&samples), case["expected"].as_f64());
        let near = match (rate, expected) {
            (Some(r), Some(e)) => (r - e).abs() < 0.01,
            (r, e) => r == e,
        };
        assert!(near, "{}: {rate:?}, not {expected:?}", case["description"]);
    }
}

#[test]
fn grade() {
    for case in cases("grade") {
        let mbps = case["down_mbps"].as_f64().unwrap();
        let read = json!({
            "grade": speed::grade(mbps),
            "slow": speed::is_slow(mbps),
            "text": speed::shown(mbps),
        });
        assert_eq!(read, case["expected"], "{mbps}");
    }
}
