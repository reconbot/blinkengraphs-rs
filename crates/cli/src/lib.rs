//! The command line (spec `rules/cli.md`). [`run`] is all of it: a program's `main` hands it the
//! words it was given.

pub mod args;
mod check;
mod domain;
mod email;
mod live;
mod mode;
mod page;
pub mod probing;
mod run;
mod services;
mod speed;

#[cfg(test)]
mod vectors;

pub use run::run;
