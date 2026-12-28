//! Without the feature `disk` there is no database, and History is in memory only: the command
//! line keeps none, and SQLite is 0.9 MB of a program (ADR 0008). No `Disk` can exist, so
//! the compiler drops every call to one.

use crate::archive::Row;
use crate::pause::Pause;
use crate::store::RawWrite;
use std::collections::BTreeMap;
use std::path::Path;

pub(crate) enum Disk {}

impl Disk {
    pub fn open(_: &Path) -> Option<Disk> {
        None
    }

    pub fn clear(&mut self) {
        match *self {}
    }

    pub fn load_raw(&self, _: u64, _: u64) -> Vec<(String, u64, Option<f32>)> {
        match *self {}
    }

    pub fn load_pauses(&self, _: f64, _: f64) -> Vec<Pause> {
        match *self {}
    }

    pub fn write_raw(&mut self, _: &RawWrite) {
        match *self {}
    }

    pub fn load_episodes(&self) -> Vec<String> {
        match *self {}
    }

    pub fn load_hops(&self, _: u64, _: u64) -> Vec<(String, model::HopResult)> {
        match *self {}
    }

    pub fn load_link_changes(&self, _: u64) -> Vec<(u64, Option<model::LinkId>)> {
        match *self {}
    }

    pub fn alive(&self) -> Option<u64> {
        match *self {}
    }

    pub fn cursor(&self, _: usize) -> Option<u64> {
        match *self {}
    }

    pub fn write_step(&mut self, _: usize, _: u64, _: &[(String, Row)], _: f64, _: u64) {
        match *self {}
    }

    pub fn rows_in(&self, _: usize, _: u64, _: u64) -> BTreeMap<String, Vec<(u64, Row)>> {
        match *self {}
    }

    pub fn rows(&self, _: usize, _: &str, _: u64) -> Vec<(u64, Row)> {
        match *self {}
    }

    pub fn names_since(&self, _: usize, _: u64) -> Vec<String> {
        match *self {}
    }

    pub fn paused(&self, _: usize, _: u64) -> Vec<(u64, f64)> {
        match *self {}
    }

    pub fn next_step(&self, _: usize, _: u64) -> Option<u64> {
        match *self {}
    }

    pub fn retain(&mut self, _: usize, _: u64) {
        match *self {}
    }

    pub fn oldest(&self, _: usize) -> Option<u64> {
        match *self {}
    }

    pub fn measure(&self) -> Option<(u64, u64)> {
        match *self {}
    }
}
