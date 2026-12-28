# Changelog

## [4.1.0](https://github.com/reconbot/blinkengraphs-rs/compare/v4.0.3...v4.1.0) (2026-12-28)


### Features

* the Style carries the Theme's text glow ([#20](https://github.com/reconbot/blinkengraphs-rs/issues/20)) ([482bfdc](https://github.com/reconbot/blinkengraphs-rs/commit/482bfdc7de350d99873a893895a38d8c94519ba1))

## [4.0.3](https://github.com/reconbot/blinkengraphs-rs/compare/v4.0.2...v4.0.3) (2026-12-27)


### Bug Fixes

* History goes on after damage to its file or a wrong clock ([#18](https://github.com/reconbot/blinkengraphs-rs/issues/18)) ([4fa69b2](https://github.com/reconbot/blinkengraphs-rs/commit/4fa69b2aa60ae5d75209f9583877d8e40485c00f))

## [4.0.2](https://github.com/reconbot/blinkengraphs-rs/compare/v4.0.1...v4.0.2) (2026-12-27)


### Bug Fixes

* a slow or malformed reply can't hold a Probe or reach the terminal ([#16](https://github.com/reconbot/blinkengraphs-rs/issues/16)) ([0a2c4ca](https://github.com/reconbot/blinkengraphs-rs/commit/0a2c4cadec98b3a7e7d3675e457d1989d4c6dc0f))

## [4.0.1](https://github.com/reconbot/blinkengraphs-rs/compare/v4.0.0...v4.0.1) (2026-12-26)


### Bug Fixes

* loss on the local network is not blamed on the ISP ([#14](https://github.com/reconbot/blinkengraphs-rs/issues/14)) ([ad0b588](https://github.com/reconbot/blinkengraphs-rs/commit/ad0b588614f11f2618f3a0ee9c8b010e306b98f8))

## [4.0.0](https://github.com/reconbot/blinkengraphs-rs/compare/v3.0.1...v4.0.0) (2026-12-26)


### ⚠ BREAKING CHANGES

* a Probe has one reading, so nothing measured is never 0% loss ([#11](https://github.com/reconbot/blinkengraphs-rs/issues/11))

### Features

* a Probe has one reading, so nothing measured is never 0% loss ([#11](https://github.com/reconbot/blinkengraphs-rs/issues/11)) ([ccf6ff9](https://github.com/reconbot/blinkengraphs-rs/commit/ccf6ff961ace81eb92ca8fc30243b428220329c6))

## [3.0.1](https://github.com/reconbot/blinkengraphs-rs/compare/v3.0.0...v3.0.1) (2026-12-26)


### Bug Fixes

* the Latency readout dates its latency, not its loss ([#9](https://github.com/reconbot/blinkengraphs-rs/issues/9)) ([6086ccb](https://github.com/reconbot/blinkengraphs-rs/commit/6086ccb864b4f2ff88398841cc0889b0a6dd2ec2))

## [3.0.0](https://github.com/reconbot/blinkengraphs-rs/compare/v2.0.0...v3.0.0) (2026-12-26)


### ⚠ BREAKING CHANGES

* history::probe_stats takes the latency window, history::Limits gains hop_latency_window and latency_window_s, and verdict::path::Hop reads p95_ms in place of avg_ms.

### Features

* latency is p95 of the last 10 s ([#7](https://github.com/reconbot/blinkengraphs-rs/issues/7)) ([ee70f34](https://github.com/reconbot/blinkengraphs-rs/commit/ee70f34bf47193913be226bf85f85feed6230309))

## [2.0.0](https://github.com/reconbot/blinkengraphs-rs/compare/v1.1.0...v2.0.0) (2026-12-26)


### ⚠ BREAKING CHANGES

* verdict::path::stops, verdict::path::isp_hop and

### Features

* the Path picks its own inputs from the Diagnostics members ([#5](https://github.com/reconbot/blinkengraphs-rs/issues/5)) ([03e78a1](https://github.com/reconbot/blinkengraphs-rs/commit/03e78a1e7514fef3ceab6323e864c216f3382237))

## [1.1.0](https://github.com/reconbot/blinkengraphs-rs/compare/v1.0.0...v1.1.0) (2026-12-25)


### Features

* follow spec 14.1.0 ([#3](https://github.com/reconbot/blinkengraphs-rs/issues/3)) ([8bb8272](https://github.com/reconbot/blinkengraphs-rs/commit/8bb8272283142617c40ada4663d828d1d6e51f06))

## [1.0.0](https://github.com/reconbot/blinkengraphs-rs/compare/v0.1.0...v1.0.0) (2026-12-25)


### Features

* the crates the Windows and Linux programs share ([856938a](https://github.com/reconbot/blinkengraphs-rs/commit/856938a866a4a56660835f623f71184b3d225d28))
