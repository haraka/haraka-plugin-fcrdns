# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/).

### Unreleased

### [2.0.1] - 2026-12-11

- fix: static rDNS check skips the org domain
- fix: static rDNS check sees every subdomain label
- fix: add iprev permerror/temperror on PTR errors
- fix: no IPv4 network match for IPv6 clients
- fix(handle_ptr_error): tolerate a null err
- chore: add .DS_Store to .gitignore

### [2.0.0] - 2026-12-11

- change: convert to ESM, require Node 24+
- change: exports map; no deep imports
- feat: .d.ts generated from JSDoc
- dep: use the @haraka/* libraries
- refactor: use net-utils.getHostIPs

### [1.2.1] - 2026-05-29

- fix: populate `invalid_tlds` with the offending PTR name (was always empty)
- fix: set `ptr_name_has_ips` only when the PTR resolves to ≥1 forward address
- fix: log_summary `generic_rdns` reflects the actual is_generic_rdns decision
- test: refactored against test-fixtures 1.7.0 #44

### [1.2.0] - 2026-03-18

- deps: bump all versions to latest
- style: refactored most callbacks to async
- test: refactored tests into tables
- test: added a lot of them
- test: working test coverage
- ci: updated shared workflows

### [1.1.2] - 2025-11-24

- add_message_headers: removed unused code
- add_message_headers: added tests

### [1.1.1] - 2025-01-21

- style: automated code formatting with prettier
- dep(eslint): upgrade to v9
- populate [files] in package.json.
- doc(CHANGELOG): mv Changes.md CHANGELOG.md
- doc(CONTRIBUTORS): added

### [1.1.0] - 2022-07-20

- fix: timeout DNS 1 second before plugin timeout
- resolve_ptr_names: simplify with async/await & Promise.all

### [1.0.6] - 2022-06-05

- ci: update GHA shared workflows
- ci: add submodule .release
- doc(changes): add Unreleased marker

### 1.0.5 - 2022-04-07

- fix: reduce log noise from same_ipv4_network #35
- style: use dns promises, backtick strings, for..of
- style: ecmaVersion=2020 (node 14+)
- require haraka-net-utils > 1.3.4
- ci: more updates
- ci: replace opendns test IP with 1.1.1.1

### 1.0.4 - 2022-04-07

- ci: restore to working order

### 1.0.3 - 2018-11-20

- Fix data hook #12
- Replace string concatenations with template literals #8

### 1.0.2 - 2017-09-19

- domains with fcrdns were being rejected #7
- eslint no-var #5

### 1.0.1 - 2017-09-14

- update name of fcrdns.ini (drop connect prefix) #2
- es6: replace var with const/let
- style: remove ending semicolons

### 1.0.0 - 2017-02-05

- initial release

[1.0.6]: https://github.com/haraka/haraka-plugin-fcrdns/releases/tag/1.0.6
[1.1.0]: https://github.com/haraka/haraka-plugin-fcrdns/releases/tag/1.1.0
[1.1.1]: https://github.com/haraka/haraka-plugin-fcrdns/releases/tag/v1.1.1
[1.0.5]: https://github.com/haraka/haraka-plugin-fcrdns/releases/tag/v1.0.5
[1.1.2]: https://github.com/haraka/haraka-plugin-fcrdns/releases/tag/v1.1.2
[1.2.0]: https://github.com/haraka/haraka-plugin-fcrdns/releases/tag/v1.2.0
[1.2.1]: https://github.com/haraka/haraka-plugin-fcrdns/releases/tag/v1.2.1
[2.0.0]: https://github.com/haraka/haraka-plugin-fcrdns/releases/tag/v2.0.0
[2.0.1]: https://github.com/haraka/haraka-plugin-fcrdns/releases/tag/v2.0.1
