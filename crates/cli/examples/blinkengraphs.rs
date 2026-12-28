//! The command line as the apps ship it, to try a change here: `cargo run --example blinkengraphs -- check`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(cli::run(&words))
}
