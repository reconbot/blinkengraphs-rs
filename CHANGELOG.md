# Changelog

## [8.0.1](https://github.com/reconbot/blinkengraphs-rs/compare/v8.0.0...v8.0.1) (2026-12-29)


### Bug Fixes

* public resolvers don't call one address pool different ([#50](https://github.com/reconbot/blinkengraphs-rs/issues/50)) ([4e4f11b](https://github.com/reconbot/blinkengraphs-rs/commit/4e4f11b5855af9dd61da1bd89c35955d4a7cfb1e))

## [8.0.0](https://github.com/reconbot/blinkengraphs-rs/compare/v7.0.0...v8.0.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* an app that records History turns on the feature `disk` of `history`.
* `version` prints `blinken X.Y.Z`, and errors start with `blinken:`.

### Features

* History's database is a feature, and the command line leaves it out ([#49](https://github.com/reconbot/blinkengraphs-rs/issues/49)) ([eb57d02](https://github.com/reconbot/blinkengraphs-rs/commit/eb57d0229e15c3a3d7ec56f6353ef4624e338eab))
* the command line calls itself blinken ([#48](https://github.com/reconbot/blinkengraphs-rs/issues/48)) ([cb66129](https://github.com/reconbot/blinkengraphs-rs/commit/cb66129e55579d8e3cb120874baa4fcd005d06ea))


### Bug Fixes

* `check` tells the headline's loss in its "Internet works" step ([#46](https://github.com/reconbot/blinkengraphs-rs/issues/46)) ([77dc482](https://github.com/reconbot/blinkengraphs-rs/commit/77dc4822e58baa5469e75d429a9b70390eb0a99d))

## [7.0.0](https://github.com/reconbot/blinkengraphs-rs/compare/v6.0.0...v7.0.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* provider loss is counted in pings, and blamed on nobody while the Gateway is unseen ([#45](https://github.com/reconbot/blinkengraphs-rs/issues/45))

### Features

* `domain` shows public contacts, and when a name was only seen ([#43](https://github.com/reconbot/blinkengraphs-rs/issues/43)) ([73ed7f1](https://github.com/reconbot/blinkengraphs-rs/commit/73ed7f18e6fc0547717fba6e180a3cba1c9a402c))
* provider loss is counted in pings, and blamed on nobody while the Gateway is unseen ([#45](https://github.com/reconbot/blinkengraphs-rs/issues/45)) ([e132720](https://github.com/reconbot/blinkengraphs-rs/commit/e1327202d5f32a2e8a7486d23a6c00be05f4da4c))

## [6.0.0](https://github.com/reconbot/blinkengraphs-rs/compare/v5.1.0...v6.0.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* `cli` is `run` alone. `Cmd`, `data` and `text`, the `ipc` crate, `meters::status` and `[cli.probe]` in the config served the commands that asked a desktop app.

### Features

* `domain` lists the hostnames that public certificates name ([#42](https://github.com/reconbot/blinkengraphs-rs/issues/42)) ([e4bffac](https://github.com/reconbot/blinkengraphs-rs/commit/e4bffacc30f967bb8cb2e721a26ff27bfe5fe6d9))


### Bug Fixes

* `--log` takes any file name, and the older commands are gone ([#38](https://github.com/reconbot/blinkengraphs-rs/issues/38)) ([9c926dd](https://github.com/reconbot/blinkengraphs-rs/commit/9c926dd6812080cb1b314d6294f19d95bada67de))

## [5.1.0](https://github.com/reconbot/blinkengraphs-rs/compare/v5.0.0...v5.1.0) (2026-12-28)


### Features

* the command line's network code on macOS ([#36](https://github.com/reconbot/blinkengraphs-rs/issues/36)) ([0b7fc20](https://github.com/reconbot/blinkengraphs-rs/commit/0b7fc20019661494452c3c69905d43a9d4d90a66))
* the command line's words and help, by the spec's vectors ([#32](https://github.com/reconbot/blinkengraphs-rs/issues/32)) ([6832b98](https://github.com/reconbot/blinkengraphs-rs/commit/6832b9869222e21eb36d361e359f1ce9e63fb377))
* the connections behind the lookups, and the speed test ([#33](https://github.com/reconbot/blinkengraphs-rs/issues/33)) ([b12cf7f](https://github.com/reconbot/blinkengraphs-rs/commit/b12cf7f04df1947453e8c590b77ede8899648ea7))
* the ten commands of the command line ([#35](https://github.com/reconbot/blinkengraphs-rs/issues/35)) ([7f77a8c](https://github.com/reconbot/blinkengraphs-rs/commit/7f77a8cd368accb7c52fda085f984c40a60b8b46))
* what a website was made with, brand logos and the email headline, tested against the spec's vectors ([#30](https://github.com/reconbot/blinkengraphs-rs/issues/30)) ([ea46f57](https://github.com/reconbot/blinkengraphs-rs/commit/ea46f5794705cd74c5ba69f3041a6639c102a0c1))

## [5.0.0](https://github.com/reconbot/blinkengraphs-rs/compare/v4.1.0...v5.0.0) (2026-12-28)


### ⚠ BREAKING CHANGES

* Verdict headlines are reworded, `Config::scheduled` lists each Internet role twice, and `verdict::path::Stat::loss` is optional.

### Features

* All draws as the shortest range that reaches the oldest data ([#22](https://github.com/reconbot/blinkengraphs-rs/issues/22)) ([1ac0c6a](https://github.com/reconbot/blinkengraphs-rs/commit/1ac0c6a78c7da5c90358f3997cfac752102148e9))
* spec 16, one plain Verdict judged by two hosts ([#23](https://github.com/reconbot/blinkengraphs-rs/issues/23)) ([4a05ae1](https://github.com/reconbot/blinkengraphs-rs/commit/4a05ae102d92944f6e068de46ebe4ee99f8c3a41))
* the domain and services lookups, tested against the spec's vectors ([#28](https://github.com/reconbot/blinkengraphs-rs/issues/28)) ([9e6a521](https://github.com/reconbot/blinkengraphs-rs/commit/9e6a521f47e37cd25aa52fcc60b7101b0dae0b9b))
* the email and name server lookups, tested against the spec's vectors ([#27](https://github.com/reconbot/blinkengraphs-rs/issues/27)) ([9820f13](https://github.com/reconbot/blinkengraphs-rs/commit/9820f13398399100ded18b79284586b06f99ff2d))
* the target rules, tested against the spec's vectors ([#26](https://github.com/reconbot/blinkengraphs-rs/issues/26)) ([93c4253](https://github.com/reconbot/blinkengraphs-rs/commit/93c42531fa3d0981f674feefcf26a09ae397c07a))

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
