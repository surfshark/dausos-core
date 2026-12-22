# Changelog

All notable changes to this repository are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.1.1] - 2026-12-22

### Added

- `Device.UpdateTun` replaces the tunnel under a running device.

### Fixed

- `Frame.flowKey` now bounds reads to `f.b[:f.n]` instead of reading past the received packet length into reused pool buffer bytes.

## [1.1.0] - 2026-12-16

### Versioning

First public release. Versions 0.x.y were pre-release builds and 1.0.x the
internal stable releases; 1.1.0 is everything collected together for the
open-source release. Tags before 1.1.0 are not published.

### Added

- First public release.
