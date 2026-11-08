# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0] - 2026-11-08
### Added
- Extended unit and end-to-end tests for DNS parsing, response construction, blocklists, local zones, query logging, and upstream forwarding.
- Additional edge-case tests for malformed DNS messages, DNS records, and network communication.
- Doxygen documentation and inline comments for the reviewed project modules.
### Changed
- Optimized blocklist loading by sorting reversed domain keys before trie insertion.
- Improved project synchronization and build verification on the reference ISA virtual machine.
- Refactored CLI help handling and renamed `message.c/.h` to `help.c/.h`.
- Reviewed DNS parsing, DNS response construction, and query logging.
### Fixed
- Resolved slow start-up with 200,000 blocklist entries.
- Fixed CLI test timing issues.
- Fixed minor issues discovered during blocklist and zone testing.

## [0.9.0] - 2026-11-07
### Added
- Unit and integration tests for zone file parsing and local DNS responses.
- Initial automated tests for blocklist parsing and lookup.
- Signal handling for server termination.
### Changed
- Refactored zone parsers, zone lookup, and blocklist processing.
- Improved error handling and cleanup in local DNS modules.
- Reorganized several source files into separate modules.
### Fixed
- Corrected issues in zone and blocklist handling.
- Fixed signal handler initialization in the server.

## [0.8.0] - 2026-10-24
### Added
- TCP DNS connection management with length-prefixed message framing.
- Support for multiple DNS queries over one TCP connection.
- Shared non-blocking I/O helper functions.
### Changed
- Separated DNS message processing, request handling, and UDP transport.
- Integrated TCP communication into the existing server.
- Improved non-blocking socket handling.

## [0.7.0] - 2026-10-22
### Added
- Asynchronous DNS forwarding using child processes, pipes, and `epoll`.
- Management of concurrent upstream requests.
- DNS query logger with timestamps, client addresses, query details, verdicts, and response codes.
- Server signal handlers.
### Changed
- Integrated DoH forwarding into the DNS server.
- Extended DNS reply handling and UDP response truncation.
- Updated the Makefile and reorganized server modules.

## [0.6.0] - 2026-10-19
### Added
- Initial DNS-over-HTTPS client using `libcurl`.
- HTTP POST transport for binary DNS messages.
- Upstream response validation and DNS transaction ID handling.
- TLS certificate verification and configurable upstream timeout.
### Changed
- Integrated the initial DoH forwarder with the server.
- Separated local DNS answer generation from response framing.
- Extracted DNS writer and response construction into dedicated modules.

## [0.5.0] - 2026-10-18
### Added
- Local DNS lookup for blocklists and loaded zones.
- Authoritative DNS responses for SOA, NS, A, AAAA, CNAME, MX, and ANY queries.
- Local NXDOMAIN and NODATA responses with SOA records.
- CNAME chain handling for local zone answers.
### Changed
- Refactored zone lookup and resource record writing.
- Simplified local DNS response construction.
- Integrated local lookup results into the server.

## [0.4.0] - 2026-10-17
### Added
- DNS query parsing and validation.
- DNS response builder and basic DNS message handling.
- IPv4 and IPv6 UDP/TCP listening sockets.
- Initial UDP DNS server and event loop.
### Changed
- Renamed the original DNS module to `dns_parsing.c/.h`.
- Integrated blocklist lookup into the initial server.
- Updated the Makefile for the growing source structure.

## [0.3.0] - 2026-10-16
### Added
- Zone file parsing with support for SOA, NS, A, AAAA, CNAME, and MX records.
- Zone origin and owner validation.
- TTL and resource record validation.
- Handling of registered but unsupported DNS record types.
- Additional helper functions shared by zone and blocklist parsers.
### Changed
- Refactored zone parsing into separate record and RDATA modules.
- Introduced `ZoneParseContext` to manage zone parsing state.
- Extended `ZoneData` and trie cleanup for DNS resource records.
### Fixed
- Corrected SOA validation and zone context handling.
- Fixed numeric conversion and resource record parsing issues.

## [0.2.0] - 2026-09-23
### Added
- Shared DNS trie data structure for blocklists and local zones.
- Trie node allocation, insertion, lookup, and recursive cleanup.
- Binary search over sorted child nodes.
- Blocklist loader supporting domain entries and hosts-style files.
- Domain name validation and normalization.
- Support for multiple blocklist and zone files.
### Changed
- Optimized trie insertion and child lookup.
- Integrated blocklist and zone file loading into `main.c`.
- Extended trie structures for local DNS data.
### Fixed
- Corrected memory allocation handling with `realloc()`.

## [0.1.0] - 2026-09-19
### Added
- Initial project structure and Makefile adapted from previous IPK projects.
- Basic configuration structure covering command-line options.
- CLI parser adapted from the previous IPK2 project.
- Help message and command-line argument validation.
- Support for upstream URL, listening port, address, timeout, zone files, blocklists, and insecure mode.
- Initial reference VM testing and build setup.
### Changed
- Reorganized the repository into separate source directories.
- Updated Makefile rules for compilation and cleanup.
- Improved CLI error handling and help message priority.