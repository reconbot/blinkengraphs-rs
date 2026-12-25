//! Finds the app's `defaults.override.json` (ADR 0002). An app names it in its
//! `.cargo/config.toml`; without one, the spec's defaults stand.
use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-env-changed=BLINKENGRAPHS_DEFAULTS_OVERRIDE");
    let out = Path::new(&env::var("OUT_DIR").unwrap()).join("defaults.override.json");
    let text = match env::var("BLINKENGRAPHS_DEFAULTS_OVERRIDE") {
        Ok(path) => {
            println!("cargo:rerun-if-changed={path}");
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
        }
        Err(_) => "{}".into(),
    };
    fs::write(out, text).unwrap();
}
