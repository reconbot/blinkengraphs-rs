//! The spec's `vectors/cli/` against the `cli` crate.

use cli::{args::Args, probing::View};
use serde_json::{Map, Value as Json, json};

fn cases(name: &str) -> Vec<Json> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors/cli/");
    let text = std::fs::read_to_string(format!("{root}{name}.json")).unwrap();
    let mut file: Json = serde_json::from_str(&text).unwrap();
    serde_json::from_value(file["cases"].take()).unwrap()
}

fn shown(args: Args) -> Json {
    let o = args.options;
    let mut options = Map::new();
    let mut add = |key: &str, value: Option<Json>| {
        options.extend(value.map(|v| (key.to_string(), v)));
    };
    add("json", o.json.then_some(json!(true)));
    add("plain", o.plain.then_some(json!(true)));
    let version = |f| if f == model::Family::V4 { "ip4" } else { "ip6" };
    add("ip_version", o.ip_version.map(|f| json!(version(f))));
    add("via", o.via.map(Json::from));
    add("every_s", o.every_s.map(Json::from));
    add("count", o.count.map(Json::from));
    add(
        "view",
        o.view.map(|v| match v {
            View::Graph => json!("graph"),
            View::Hops => json!("hops"),
            View::Both => json!("both"),
        }),
    );
    add("log", o.log.map(|l| json!(l)));
    add("selector", o.selector.map(Json::from));
    add("fail_on", o.fail_on.map(|l| json!(l)));
    add("command", o.command.map(|c| json!(c.word())));
    let mut out = json!({ "mode": args.mode.word(), "options": options });
    if let Some(t) = args.target {
        out["target"] = json!(t.text());
    }
    if args.mode == cli::args::Mode::Probe {
        let urls = args.probes.iter().map(|p| p.to_string());
        out["probes"] = urls.collect();
    }
    out
}

#[test]
fn arguments() {
    for name in ["args", "commands"] {
        let cases = cases(name);
        assert!(!cases.is_empty());
        for c in cases {
            let words: Vec<String> = serde_json::from_value(c["args"].clone()).unwrap();
            let read = Args::read(&words).map_or(Json::Null, shown);
            // 5 and 5.0 are one number in the vectors.
            let same = |v: &Json| records::normalized(v);
            assert_eq!(same(&read), same(&c["expected"]), "{words:?}");
        }
    }
}
