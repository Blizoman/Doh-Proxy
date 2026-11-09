# ISA Project - Filtering DNS-to-DoH Proxy (`isa-dnsproxy`)

**Author:** Andrej Bližnák (xblizna00)
**Date:** November 2026


## 1. Project Overview
`isa-dnsproxy` is a DNS proxy for a home network. LAN devices keep sending plain DNS (Do53, UDP and TCP) and the
proxy

- answers names that belong to loaded **zone files** itself, authoritatively (`local`),
- answers names that match a **blocklist** with `NXDOMAIN` (`blocked`), and never forwards them,
- forwards everything else, encrypted, to a **DNS-over-HTTPS** resolver (RFC 8484 `POST`) (`forwarded`).

Every received message produces exactly one line in the query log on `stdout`. The program is written in C17
and uses `libcurl` [19] (with OpenSSL [20]) for the DoH transport. It implements the ISA assignment [27].

## 2. Build and Run

### 2.1 Required Environment
The project is built and run in the reference `x86_64-linux` environment: the course devShell `isa` chained with
the language devShell `c`.

```bash
make NixDevShellName
```

Expected output:

```text
c
```

Build and run inside the devShell:

```bash
nix develop dev-envs#isa -c nix develop dev-envs#c -c make
```

The `isa` devShell provides `dig`, `kdig`, `curl`, `openssl`, `tcpdump` and the CA bundle (`SSL_CERT_FILE`), the
`c` devShell provides `libcurl` and OpenSSL.

### 2.2 Build

```bash
make clean
make
```

This produces the executable `isa-dnsproxy` in the project root (`-std=c17 -Wall -Wextra -Werror`, no warnings).

### 2.3 Running the Program

```bash
./isa-dnsproxy -u https://cloudflare-dns.com/dns-query -p 5300 -z home.lan.zone -b ads.txt
```

The proxy prints one `listening on <address>:<port>` line per socket on `stderr` (UDP and TCP, IPv4 and IPv6)
and then serves queries. Try it with `dig`:

```bash
dig @127.0.0.1 -p 5300 router.home.lan A          # local, authoritative (aa)
dig @127.0.0.1 -p 5300 www.ads.example.com AAAA   # blocked, NXDOMAIN
dig @127.0.0.1 -p 5300 www.fit.vut.cz A +tcp      # forwarded over TCP
```

Stop it with `SIGINT` or `SIGTERM` (`Ctrl+C`): in-flight queries are answered `SERVFAIL`, logged, and the
process exits with 0.

## 3. Program Usage

```bash
./isa-dnsproxy -u DOH_URL [-p PORT] [-a ADDRESS] [-z ZONEFILE]... [-b BLOCKLIST]... [-w TIMEOUT] [--insecure]
./isa-dnsproxy -h | --help
```

### 3.1 Arguments
- `-u DOH_URL`: `https://` (or `http://` for local testing) URL of the upstream DoH resolver. Mandatory.
- `-p PORT`: UDP and TCP port, 1..65535, default `53`.
- `-a ADDRESS`: literal IPv4 or IPv6 address to bind (no brackets, zone index or hostname). Default: all local
  addresses, IPv4 and IPv6. With `-a` only that address (and its family) is served.
- `-z ZONEFILE`: zone file, repeatable.
- `-b BLOCKLIST`: blocklist file, repeatable.
- `-w TIMEOUT`: upstream timeout in whole seconds, 1..3600, default `3`.
- `--insecure`: disable TLS certificate and hostname verification of the upstream.
- `-h`, `--help`: usage text on `stdout`, exit code 0 (wins over all validation).

Options may be given in any order.

### 3.2 Exit Codes

| Code | Meaning |
|---|---|
| 0 | normal exit (`-h`, or a clean shutdown by `SIGINT`/`SIGTERM`) |
| 64 (`EX_USAGE`) | invalid command line: repeated option, value out of range, bad URL or address, missing `-u` |
| 69 (`EX_UNAVAILABLE`) | a UDP or TCP socket could not be bound |
| 78 (`EX_CONFIG`) | zone file or blocklist error or unreadable file; reported as `<file>:<line>: <message>` on `stderr` |
| 71 (`EX_OSERR`) | memory allocation failed |

### 3.3 Streams
- `stdout`: only the query log (and the `-h` usage text).
- `stderr`: `listening on ...` lines, warnings (for example a skipped record of an unsupported type), errors.

## 4. Behaviour (Summary)

### 4.1 Message Processing
Every message is checked in this order, the first failing check decides:

| Step | Check | Result |
|---|---|---|
| 1 | shorter than 12 octets | `dropped` |
| 2 | `QR` = 1 | `dropped` |
| 3 | `OPCODE` is not `QUERY` | `invalid`, `NOTIMP` |
| 4 | `QDCOUNT` is not 1 | `invalid`, `FORMERR` |
| 5 | the question does not parse | `invalid`, `FORMERR` |
| 6 | the other sections cannot be skipped, more than one `OPT`, `OPT` outside the additional section or with a non-root owner | `invalid`, `FORMERR` |
| 7 | `QCLASS` is not `IN` | `invalid`, `NOTIMP` |
| 8 | `QTYPE` is `AXFR` or `IXFR` | `invalid`, `REFUSED` |
| 9 | otherwise | `local`, `blocked` or `forwarded` |

Order of the verdicts for a valid query: a name in a loaded zone is **always** `local` (even if a blocklist entry
covers it), then a blocklist match gives `blocked`, everything else is `forwarded`.

### 4.2 Query Log
One line per message on `stdout`, written with a single `write()`:

```text
<timestamp> <client> <qname> <qtype> <verdict> <rcode>
2026-09-15T09:57:29Z 127.0.0.1:50417 router.home.lan. A local NOERROR
```

### 4.3 Architecture and Concurrency
The source is split into modules, one directory each under `src/`:

| Directory | Responsibility |
|---|---|
| `cli/` | command line: `parser.c` (`getopt_long`, fills the `Config` structure from `config.h`), `validator.c` (ranges of the port and timeout, URL and address format, repeated options), `help.c` (usage text for `-h`) |
| `trie/` | the data structure that stores both zones and blocklists: a trie of DNS labels in reversed order |
| `parsers/` | loading of zone files (`zone_list.c`, `zone_record.c`, `zone_rdata.c`, `zone_name.c`) and blocklists (`block_list.c`) into the trie, with `<file>:<line>: <message>` errors |
| `dns/` | DNS messages: parsing and validation of queries (`dns_parsing.c`), building of responses (`dns_response.c`), a bounded buffer writer (`dns_writer.c`) and name conversion (`dns_name.c`) |
| `local/` | answers from zones (`zone_lookup.c`, `zone_answer.c`) and the blocklist match (`block_lookup.c`) |
| `upstream/` | DoH transport with `libcurl` (`doh.c`) and the management of forwarded queries (`forwarding.c`) |
| `logger/` | the six-field query log line |
| `server/` | creation of the UDP and TCP sockets, the event loop, UDP and TCP handling, the decision for each message (`process.c`, `message.c`), sending and truncating replies (`reply.c`), signals |

**Event loop.** The proxy is a single process with one `epoll` instance (Linux-specific) [15]. It watches the UDP
sockets, the TCP listening sockets, every accepted TCP connection and the pipes of forwarded queries. Each
registered descriptor carries a small tag, which `server_run()` (`server/server.c`) uses to call the right
handler (`udp_on_readable`, `tcp_on_accept`, `tcp_on_event`, `forwarder_on_event`). `epoll_wait` has a timeout of
100 ms, so the stop flag and the idle TCP connections are checked regularly. Messages that are answered locally
(`local`, `blocked`, `invalid`) are processed directly in this loop, so they never wait
for the network.

**Forwarded queries.** `libcurl` performs a blocking exchange, so every forwarded query runs in its own child
process. `forwarder_start()` copies the query into a free slot (there are 128 slots, the cap is printed on
`stderr` at start-up), creates a pipe and calls `fork()`. The child runs `doh_query()` and writes
`[2-octet length][DNS message]` into the pipe, then ends with `_exit()`. The parent adds the read end of the pipe
to `epoll`, reads the result without blocking, and when it is complete (or the pipe ends without a result)
`forward_finish()` sends the answer, or `SERVFAIL`, to the client that is remembered in the slot (UDP: socket and
client address, TCP: the connection), writes the log line, and terminates and collects the child with `waitpid()`. Because the
slots are independent, a slow upstream delays only its own query. A query that arrives when all 128 slots are used
is answered `SERVFAIL` at once.

**TCP.** Each connection has its own buffers. The input is read without blocking and split into messages by the
two-octet length prefix, so several messages per connection and messages split across segments work. A response
that the socket cannot take at once stays in an output buffer and is written when `epoll` reports the socket
writable, so a slow client does not block the others. A connection idle for 10 s is closed, and so is a
connection after a `dropped` message. `SIGPIPE` is ignored and `send()` uses `MSG_NOSIGNAL`.

**Start-up and shutdown.** `main()` parses and validates the command line (exit 64 on error), loads blocklists and
zones into the tries (exit 78 on error), binds the sockets (exit 69 on error), initialises `libcurl` and enters
`server_run()`. `SIGINT` and `SIGTERM` only set a flag (`sigaction`); the loop then ends, every in-flight forwarded
query is answered `SERVFAIL` and logged, pending TCP output is flushed, all descriptors are closed and the process
exits with 0.

### 4.4 DNS Message Parsing and Building, Truncation
**Parsing.** `dns_validate_query()` (`dns/dns_parsing.c`) follows the steps of the assignment in order: the
12-octet header [2] is read first, then `QR`, `OPCODE` and `QDCOUNT` are checked, then the question is parsed
(uncompressed labels of at most 63 octets, a name of at most 255 octets, `QTYPE` and `QCLASS` inside the message).
The remaining sections are skipped record by record: the owner name (backward compression pointers allowed), the
10-octet record header and `RDLENGTH`. A single `OPT` record [9] in the additional section with a root owner sets
`has_opt` and `udp_size`; more than one `OPT`, an `OPT` elsewhere or with another owner is `FORMERR`. Octets that
remain after the last record are also `FORMERR`. Finally `QCLASS` and `QTYPE` give `NOTIMP` and `REFUSED`. The
result is a `DNSQuery` structure (header, question, `question_parsed`, `has_opt`, `udp_size`).

**Building.** Responses are written by `dns_writer.c`, a small writer over a bounded buffer: it never writes past
the capacity, keeps a sticky error flag, encodes names and reserves and fills the `RDLENGTH` of each record.
`dns_response.c` writes the 12-octet header (client's ID; `QR`, `OPCODE`, `RD`, `CD` copied; `RA` = 1; `AA` only
for zones; the `RCODE`), copies the question byte for byte from the request when it was parsed (otherwise
`QDCOUNT` is 0), and appends a bare `OPT` (root owner, type 41, payload size 1232, no options) if the query had
one. Records from zones are added between the question and the `OPT`.

**Truncation.** The UDP limit is 512 octets, or the size advertised in the `OPT` clamped to 512..1232
(`server/message.c`, RFC 6891 section 6.2.3 [9]). If a response is longer, `reply_send()` (`server/reply.c`) does not cut it: it builds a new
message from the header of the response with `TC` = 1, `ANCOUNT` = `NSCOUNT` = 0, the question and a bare `OPT` if
the query had one. TCP responses carry a two-octet length prefix and are never truncated.

### 4.5 Zones and Blocklists
**Trie.** Zones and blocklists share one data structure [23][24][25]: a trie whose nodes are DNS labels in reverse order, so
`www.example.com` is the path `com` → `example` → `www`. The children of a node are kept sorted in an array and
searched with binary search. A node can carry `ZoneData` (the `SOA`, the `NS`, `A` and `AAAA` sets, a `CNAME`,
the `MX` records, and the flags `is_apex` and `has_unsupported_rr`) and a flag `is_blocked`. There is one trie for
zones and one for blocklists.

**Zones.** The loader (`parsers/zone_list.c`) reads a file line by line: it handles `$ORIGIN` and `$TTL`, the
repetition of the owner on a line that starts with white space, `@` and relative names, and the record types.
It checks the rules of the assignment (exactly one `SOA` owned by the origin, equal TTLs inside one record set, a
`CNAME` that is alone at its owner, number ranges, malformed `rdata`) and reports an error as
`<file>:<line>: <message>` with exit status 78. Records of IANA-registered types [14] that are not supported are
skipped with a warning on `stderr`, but their owner is created, so the name exists. A lookup
(`local/zone_lookup.c`) walks the labels of the question; the deepest node on the path with `is_apex` is the apex of
the zone, so among nested zones the longest apex wins. The name is *local* if it has an apex, and its owner is the
node reached by the whole path, if there is one. A name exists if its node exists, that is, it owns a record or is an
ancestor of one.

**Answers.** `local/zone_answer.c` writes the record sets of the queried type (all of them for `ANY`). If the owner
has a `CNAME` and the type is not `CNAME` or `ANY`, the `CNAME` is written and the chain is followed for up to 8
hops [1] while the target is in a loaded zone, adding the queried records of the last name (a loop or a target outside
the zones ends the chain without `SOA`). A name that exists without the type gets `NOERROR` and a name that does
not exist `NXDOMAIN`; both carry the `SOA` of the zone with the TTL `min(SOA TTL, SOA MINIMUM)` [4]. Zone TTLs are
returned unchanged and `AA` is set.

**Blocklists.** `parsers/block_list.c` checks every token of a line (white space, `#` comments, an IPv6 address in
the first position and names of digits and dots are skipped, the hosts(5) header names are ignored, anything else
must be a valid name). The names are collected, sorted by their reversed labels and only then inserted into the
trie, which keeps the insertion fast (200 000 names are loaded well within the 5 s start-up limit). A name is blocked if any node
on its path has `is_blocked` (`local/block_lookup.c`), which gives the match of the whole subtree on a label
boundary [11]. Zones are checked first, so a name of a zone is never blocked.

### 4.6 Forwarding to the Upstream
`upstream/doh.c` prepares one `libcurl` easy handle per query, inside the child process: an HTTP `POST` of the
DNS message [12] to the `-u` URL with `Content-Type` and `Accept` set to `application/dns-message`, HTTP/1.1 forced,
redirects not followed, and the whole exchange limited by `-w` (`CURLOPT_TIMEOUT`, which covers name resolution,
connection, handshake, request and response). The certificate chain and host name of the upstream are verified
against the file named by `SSL_CERT_FILE` if it is set, otherwise against the system trust store; `--insecure`
turns both checks off. The query is sent with ID 0 and otherwise unchanged. The answer must have a `2xx` status and
pass `dns_validate_response()` (12..65535 octets, `QR` = 1, `OPCODE` = `QUERY`, `QDCOUNT` = 1 and the same question,
the name compared case-insensitively). It is then relayed unchanged except for the ID, which is replaced by the
client's ID, whatever its `RCODE` (UDP truncation is applied when it is sent). The client gets `SERVFAIL` when the
host name does not resolve, the connection or the TLS handshake fails, the status is not `2xx`, the body is
invalid, all 128 slots are busy, the proxy is shutting down, or the timeout elapses. The log line of a forwarded
query has the `RCODE` that was really sent to the client.

## 5. Libraries

| Library | Project URL | Version tested | License | Responsibility |
|---|---|---|---|---|
| libcurl | https://curl.se/libcurl/ | 8.21.0 | curl license (MIT-like) | DoH transport: HTTP/1.1 `POST`, timeout, TLS handshake and verification, name resolution of the upstream |
| OpenSSL | https://www.openssl.org/ | 3.6.3 | Apache-2.0 | TLS used by libcurl (the program calls it indirectly) |

Everything else (DNS message parsing and building, zones, blocklist, decision logic, query log, TCP framing,
signal handling, error handling) is the author's own code. No DNS library is used.

`libcurl` was chosen because the DoH transport (HTTP/1.1 over TLS with certificate and host name verification,
the use of `SSL_CERT_FILE`, a timeout for the whole exchange and name resolution by the system resolver) is
exactly what the assignment leaves to a library, and writing a TLS client by hand would be long and error-prone. The
DNS side (parsing, building, zones, decisions) is written without any DNS library.

## 6. DoH Resolver Used for Testing
The public DoH resolver used for testing was Cloudflare (`https://cloudflare-dns.com/dns-query`). Successful DNS
queries were forwarded to this resolver over HTTPS. The HTTP `POST`, the `application/dns-message` headers and the
verification of the TLS certificate and host name were also tested with a local mock upstream
(`build/mock_upstream`) and automated end-to-end tests (`tests/test_e2e_forwarding.c`, `tests/test_e2e_tls.c`),
because a successful answer from a public resolver alone does not prove the details of the HTTP exchange.

### 6.1 Packet Capture Excerpt
The following packets were captured using `tcpdump` on WSL2 while querying `www.fit.vut.cz` through the local DNS
proxy on port 5300.

```text
15:53:18.929935 lo    In  IP 127.0.0.1.47970 > 127.0.0.1.5300: UDP, length 55
15:53:18.952475 eth0  Out IP 172.27.66.228.54274 > 104.16.249.249.443: Flags [S], length 0
15:53:18.970922 eth0  In  IP 104.16.249.249.443 > 172.27.66.228.54274: Flags [S.], length 0
15:53:18.972889 eth0  Out IP 172.27.66.228.54274 > 104.16.249.249.443: Flags [P.], length 517
15:53:19.014336 eth0  In  IP 104.16.249.249.443 > 172.27.66.228.54274: Flags [P.], length 560
15:53:19.019754 lo    In  IP 127.0.0.1.5300 > 127.0.0.1.47970: UDP, length 65
```

The capture shows a DNS query sent to the local proxy over UDP (Do53), followed by a TCP/TLS exchange with the
Cloudflare DoH resolver on port 443. After receiving the upstream response, the proxy sends the DNS answer back to
the client. The DNS message inside the HTTPS connection is encrypted and therefore not visible in the packet
capture.

## 7. Testing

```bash
make test
```

builds the program and runs every test module (`make unit` runs only the modules). Each module is one program
built with the greatest framework [21] (`tests/greatest.h`); the output is split into one block per module and the
exit status is non-zero if any test fails. Set `NO_COLOR=1` to disable colours.

### 7.1 What Is Tested
- **Unit modules** (linked with the sources, built with AddressSanitizer and UndefinedBehaviorSanitizer): DNS
  parsing and validation, response building, the message writer, the trie, zones (format, types, CNAME,
  negative answers), blocklists (semantics, order of entries), the logger, UDP truncation, message processing.
- **End-to-end modules** (start the real `./isa-dnsproxy`): command line and exit codes, zone and blocklist
  errors, start-up time with 10 zones and 200 000 blocklist entries, the query log, forwarding with a mock DoH
  upstream (`build/mock_upstream`), TLS verification.

| Module (`tests/`) | Type | What it checks (sentence of the assignment) | Inputs and expected result |
|---|---|---|---|
| `test_dns_parsing`, `test_dns_validation` | unit | steps 1-8 of Message processing, order of the checks, question and record limits, `OPT`, the validity of an upstream response | hand-made messages (63/64-octet labels, 254/255/256-octet names, pointers, truncations); expected `DROP`, `NOTIMP`, `FORMERR`, `REFUSED` or valid |
| `test_dns_writer`, `test_dns_response` | unit | bounds of the response writer, exact bytes of responses: flags, question copy, bare `OPT`, counts | every flag combination; expected bytes computed from the assignment |
| `test_process`, `test_process_limits` | unit | verdict and response of `process_message()`; a very large local answer (known limitation, `SKIP`) | queries against small zones and a blocklist |
| `test_zone`, `test_zone_format`, `test_zone_types`, `test_cname`, `test_negative`, `test_local_first` | unit | zone format, all IANA types accepted with a warning, `CNAME` chains (8 and 9 hops), `NXDOMAIN`/`NODATA` with `SOA`, TTL rules, zone before blocklist | zone text in the test; expected sections, `RCODE`, TTLs |
| `test_blocklist`, `test_blocklist_order` | unit | blocklist syntax, subtrees, case, the order of entries does not change the result | names and lines of the assignment; compared with a reference matcher |
| `test_trie` | unit | insertion, search, sorted children, clean-up | generated labels; expected order and no leak |
| `test_logger`, `test_reply` | unit | six fields of the log line, IANA names of types and codes; UDP truncation | regular expression of the assignment; expected `TC` response |
| `test_e2e_cli` | E2E | `-h`, exit codes 64 and 69, `-a`, signals | real `./isa-dnsproxy` with valid and invalid arguments |
| `test_e2e_zone`, `test_e2e_zone_errors`, `test_e2e_blocklist_errors`, `test_e2e_startup_limits` | E2E | start-up errors `<file>:<line>:`, exit 78, start-up within 5 s with 10 zones and 200 000 names | 33 invalid zone texts, invalid blocklists, generated large inputs |
| `test_e2e_query_log` | E2E | one log line per message and format for every verdict over UDP and TCP, stdout contains only the log | real queries; lines compared as a multiset |
| `test_e2e_forwarding`, `test_e2e_tls` | E2E | RFC 8484 request, ID 0, unchanged relay, `SERVFAIL` cases, timeout, 10 slow forwards plus one local query, the cap of 128, `SIGTERM` with queries in flight, TLS verification | `build/mock_upstream` (HTTP and HTTPS) that logs every request and can misbehave |
| `test_e2e_tcp`, `test_e2e_ipv6`, `test_e2e_limits` | E2E | several queries per TCP connection, split frames, 10 s idle timeout, slow and vanishing clients, shutdown with open connections, IPv6 and `-a`, UDP size limits for zone answers, 200 ms answers | raw sockets in the test; expected answers, closing times and log lines |
| `test_e2e_never_forwarded` | E2E | local and blocked names never reach the upstream | the mock counts its requests; expected 0 |

All tests were prepared from sentences of `assignment.md`; the files written with AI assistance are marked
`AI-ASSISTED` in their first lines (see section 11).


#### 7.1.1 All Tests by Module

The modules run by `make test` are listed with all of their tests (363 tests in 29 modules). The name of a test says what it checks; the comment above each test in the source names the sentence of the assignment. The unit modules come first, the end-to-end (`e2e_*`) modules last.

- **`blocklist`** (14): assignment_table_for_one_entry, entry_written_with_dot_and_capitals,
  blocked_query_is_nxdomain_without_records, line_with_address_names_and_comment, comments_are_cut_at_the_first_hash,
  spaces_tabs_and_line_ends, empty_and_blank_blocklists_block_nothing, first_token_with_colon_is_skipped,
  digits_and_dots_tokens_are_ignored, names_that_start_with_digits_are_blocked, hosts_header_names_are_ignored,
  names_next_to_header_names_are_not_ignored, allowed_characters, longest_valid_names

- **`blocklist_order`** (4): fixed_entries_give_the_same_result_in_every_order,
  entries_split_over_several_files_give_the_same_result, many_generated_entries_give_the_same_result_in_every_order,
  duplicate_entries_do_not_change_the_result

- **`cname`** (12): cname_is_followed_to_the_target_address, cname_chain_follows_the_queried_type,
  cname_to_cname_to_address, qtype_cname_returns_only_the_first_cname, qtype_any_returns_only_the_records_of_the_name,
  target_without_the_queried_type_is_noerror_with_soa, missing_target_in_zone_is_nxdomain_with_soa,
  chain_into_nested_zone_uses_its_soa, target_outside_all_zones_ends_the_chain, cname_loop_returns_each_cname_once,
  chain_of_8_hops_is_followed_to_the_address, chain_of_9_hops_stops_after_the_eighth

- **`dns_parsing`** (26): short_message_is_dropped, response_flag_is_dropped, non_query_opcode_is_notimp,
  qdcount_other_than_one_is_formerr, opcode_is_checked_before_qdcount, question_not_parsed_for_header_errors,
  label_63_is_valid_64_is_not, reserved_label_lengths_are_formerr, compression_pointer_in_question_is_formerr,
  name_255_is_valid_256_is_not, truncated_question_is_formerr, single_opt_is_accepted_and_size_recorded,
  two_opt_records_are_formerr, opt_with_non_root_owner_is_formerr, opt_in_answer_section_is_formerr,
  other_records_are_skipped, section_count_beyond_message_is_formerr, unusual_header_flags_are_not_errors,
  trailing_octets_are_currently_formerr, class_other_than_in_is_notimp, zone_transfer_types_are_refused,
  class_is_checked_before_type, ordinary_types_are_valid, valid_query_is_parsed, question_equality_ignores_case_only,
  upstream_response_validation

- **`dns_response`** (14): flags_follow_the_assignment_for_every_combination, opcode_is_copied_into_the_response,
  header_and_question_are_exact, question_with_unusual_class_and_type_is_copied, unparsed_question_is_not_echoed,
  longest_question_is_copied, no_opt_in_the_query_means_no_opt_in_the_response, opt_in_the_query_gives_one_bare_opt,
  opt_payload_size_is_at_least_1232_for_every_advertised_size, rejected_step_6_query_gets_no_opt,
  header_counts_follow_the_committed_records, capacity_limits, inconsistent_question_end_is_refused,
  each_error_response_has_the_required_header

- **`dns_validation`** (25): first_failing_check_decides, short_message_is_dropped_whatever_it_contains,
  wire_name_of_254_is_valid, root_name_is_a_valid_question, name_without_terminator_or_with_overlong_label_is_formerr,
  records_with_rdata_are_skipped_by_rdlength, rdlength_beyond_the_message_is_formerr,
  truncated_record_header_is_formerr, malformed_record_owner_is_formerr, compression_pointers_in_record_owners,
  every_section_count_larger_than_its_records_is_formerr, records_beyond_the_counts_are_currently_formerr,
  opt_in_authority_section_is_formerr, step_6_failures_do_not_record_an_opt, udp_size_is_recorded_exactly,
  opt_version_flags_and_options_are_not_checked, opt_after_other_additional_records,
  opt_is_kept_when_step_7_or_8_rejects, every_class_except_in_is_notimp, edge_qtypes_are_valid,
  response_length_limits, response_question_must_equal_the_forwarded_one, response_rcode_and_flags_do_not_matter,
  response_record_sections_are_not_checked, response_header_requirements_each_decide

- **`dns_writer`** (21): write_up_to_capacity_then_one_more_fails, oversized_write_is_not_partial, zero_capacity,
  failure_is_sticky, integers_are_written_in_network_byte_order, integer_that_does_not_fit_writes_nothing,
  names_are_encoded_to_exact_bytes, invalid_names_are_rejected, label_of_63_is_accepted_and_64_is_rejected,
  wire_length_254_and_255_pass_256_fails, many_short_labels, name_needs_exactly_its_wire_length,
  owner_from_text_or_wire, rr_begin_writes_the_header_and_reserves_rdlength,
  commit_sets_rdlength_and_counts_the_right_section, several_records_increase_the_count, rdlength_limit,
  record_that_did_not_fit_is_not_counted, section_counter_does_not_overflow, commit_with_a_bad_position_fails,
  commit_on_a_failed_writer_does_nothing

- **`local_first`** (5): names_in_a_zone_are_local_even_if_the_blocklist_covers_them,
  names_in_a_nested_zone_are_local, blocklist_above_the_apex_blocks_only_outside_the_zone, zone_lookup_ignores_case,
  blocklist_lookup_ignores_case

- **`logger`** (13): every_verdict_matches_the_assignment_regex, line_has_expected_fields, ipv6_client_is_in_brackets,
  ipv4_mapped_client_is_printed_as_ipv4, qname_is_lowercase_with_trailing_dot, root_name_is_a_single_dot,
  qname_special_octets_are_escaped, qtype_and_rcode_names, every_registered_qtype_is_logged_with_its_mnemonic,
  every_assigned_rcode_is_logged_with_its_mnemonic, unknown_qtype_and_rcode_use_numeric_names,
  dropped_message_logs_dashes, invalid_message_without_question_logs_dashes

- **`negative`** (7): existing_name_without_the_type_is_noerror_with_soa, missing_name_is_nxdomain_with_soa,
  positive_answer_has_no_soa, negative_ttl_is_minimum_when_minimum_is_smaller,
  negative_ttl_is_soa_ttl_when_soa_ttl_is_smaller, negative_ttl_can_be_zero, min_rule_does_not_change_other_ttls

- **`process`** (12): zone_name_is_local_and_authoritative, missing_name_in_zone_is_local_nxdomain,
  zone_wins_over_blocklist, blocked_name_is_nxdomain_for_every_type, blocked_subtree_and_case,
  blocking_respects_label_boundary, other_names_are_forwarded, invalid_messages_get_error_responses,
  error_response_header_rules, unparsed_question_gives_qdcount_zero,
  opt_is_echoed_only_for_queries_that_passed_step_6, dropped_messages_have_no_response

- **`process_limits`** (2): large_local_answer_is_not_dropped (SKIP), ordinary_local_answer_is_unaffected

- **`reply`** (6): response_within_limit_is_sent_unchanged, limit_is_inclusive,
  oversized_response_is_replaced_by_tc_header_and_question, truncation_keeps_id_flags_rcode_and_question,
  truncation_with_opt_appends_bare_opt, limit_with_opt_is_1232

- **`trie`** (5): insert_and_search, children_are_sorted_in_any_insertion_order,
  find_child_index_reports_match_and_insertion_point, deep_names_and_many_siblings,
  free_handles_null_and_nodes_with_data

- **`zone`** (12): supported_record_types_are_answered, unsupported_type_is_skipped_but_owner_exists,
  names_in_zone_are_local_others_are_not, name_in_zone_without_records_is_nxdomain,
  nested_zone_answers_from_longest_apex, nested_zone_nxdomain_carries_its_own_soa,
  empty_non_terminal_is_noerror_nodata, unknown_name_below_ancestor_is_nxdomain, ns_below_apex_does_not_delegate,
  all_records_of_the_queried_type_are_returned, only_the_queried_type_is_returned,
  any_returns_every_record_set_of_the_name

- **`zone_format`** (13): origin_makes_relative_names_absolute, soa_first_with_absolute_owner_becomes_the_origin,
  default_ttl_applies_only_to_following_records, zone_ttls_are_returned_unchanged, optional_fields_and_repeated_owner,
  type_mnemonics_are_case_insensitive, relative_and_absolute_names_in_owners_and_rdata,
  numeric_range_limits_are_accepted, comments_blank_lines_and_crlf_are_ignored,
  tabs_and_runs_of_blanks_separate_fields, indented_lines_repeat_the_owner,
  comment_may_touch_the_record_and_contains_anything, crlf_file_with_continuation_and_no_final_newline

- **`zone_types`** (3): every_iana_type_is_accepted_with_one_warning, owners_of_skipped_records_still_exist,
  supported_types_give_no_warning

- **`e2e_blocklist_errors`** (26): empty_label_in_the_middle, leading_dot, forbidden_character,
  space_inside_is_two_tokens, slash_in_name, wildcard_is_not_supported, two_trailing_dots, non_ascii_character,
  error_reports_its_line, valid_names_before_the_bad_one, bad_name_after_an_address, ipv6_as_second_token,
  ipv6_after_an_ipv4_address, ipv6_as_first_token, garbage_with_colon_as_first_token, label_of_64_is_rejected,
  label_of_63_is_accepted, name_of_254_is_rejected, name_of_253_is_accepted,
  name_of_253_with_trailing_dot_is_accepted, name_of_127_labels_is_accepted, name_of_128_labels_is_rejected,
  tabs_and_spaces_between_tokens, token_of_only_dots_is_skipped, crlf_line_ends,
  vertical_tab_and_form_feed_separate_tokens

- **`e2e_cli`** (48): help_short_option, help_long_option, help_wins_over_validation, no_arguments_at_all,
  missing_upstream_url, repeated_u, repeated_p, repeated_a, repeated_w, repeated_insecure, unknown_option,
  unknown_short_option, positional_argument, option_without_value_z, option_without_value_w, port_zero, port_65536,
  port_negative, port_not_a_number, port_with_trailing_text, port_empty, timeout_zero, timeout_3601,
  timeout_not_a_number, timeout_negative, url_with_ftp_scheme, url_without_scheme, url_empty, address_is_a_hostname,
  address_in_brackets, address_with_zone_index, address_out_of_range, address_empty, valid_boundaries_are_accepted,
  default_address_serves_ipv4_and_ipv6, address_0_0_0_0_is_ipv4_only, address_double_colon_is_ipv6_only,
  specific_ipv4_address, specific_ipv6_address, udp_port_in_use_ipv4, tcp_port_in_use_ipv4, udp_port_in_use_ipv6,
  tcp_port_in_use_ipv6, udp_port_in_use_with_a, tcp_port_in_use_with_a,
  sigterm_after_startup_exits_zero_within_2_seconds, sigint_after_startup_exits_zero_within_2_seconds,
  signal_before_listening_exits_non_zero

- **`e2e_forwarding`** (13): request_is_a_post_with_dns_message_headers_over_http_1_1,
  upstream_sees_id_zero_and_the_client_gets_its_id_back, two_clients_with_the_same_id_get_their_own_answers,
  upstream_answer_is_relayed_unchanged_except_the_id, large_forwarded_answer_is_truncated_on_udp_only,
  http_errors_and_redirects_give_servfail_without_following, invalid_upstream_bodies_give_servfail,
  slow_upstream_gets_servfail_at_the_timeout, refused_connection_is_servfail_without_waiting_for_the_timeout,
  unresolvable_hostname_is_servfail_within_the_timeout, ten_slow_forwards_do_not_delay_a_local_query,
  requests_above_the_cap_get_servfail_without_an_upstream_request,
  sigterm_with_queries_in_flight_answers_servfail_and_exits_zero

- **`e2e_ipv6`** (7): default_binding_answers_on_ipv4_and_ipv6, dash_a_ipv6_loopback_serves_only_ipv6,
  dash_a_0_0_0_0_serves_only_ipv4, dash_a_double_colon_serves_only_ipv6, dash_a_ipv4_loopback_serves_only_ipv4,
  answer_comes_from_the_address_that_was_asked_when_bound_to_it,
  optional_wildcard_socket_answers_from_the_address_the_query_was_sent_to (SKIP)

- **`e2e_limits`** (2): udp_limit_follows_the_advertised_size_for_a_zone_answer,
  local_blocked_and_invalid_answers_arrive_within_200_ms

- **`e2e_never_forwarded`** (1): local_and_blocked_names_do_not_reach_the_upstream

- **`e2e_query_log`** (6): one_line_per_message_for_every_verdict_over_udp_and_tcp,
  diagnostics_stay_on_stderr_and_stdout_holds_only_log_lines, client_closing_mid_message_produces_no_log_line,
  concurrent_slow_and_fast_messages_are_all_logged_once, forwarded_answers_are_logged_with_real_qtype_and_rcode,
  failed_forward_is_logged_as_forwarded_servfail

- **`e2e_startup_limits`** (7): ten_zones_and_200k_blocklist_start_within_5_seconds,
  worst_case_insertion_order_starts_within_5_seconds, missing_blocklist_file_is_an_error,
  directory_as_blocklist_is_an_error, missing_zone_file_is_an_error, directory_as_zone_file_is_an_error,
  allocation_failure_while_loading_stops_the_proxy

- **`e2e_tcp`** (10): several_queries_on_one_connection_are_answered_in_turn, pipelined_queries_are_all_answered,
  frames_split_into_segments_are_reassembled, client_closing_after_one_prefix_byte_produces_no_log_line,
  client_sending_a_frame_slowly_does_not_delay_others, client_that_does_not_read_large_answers_does_not_delay_others,
  client_leaving_during_forwarding_does_not_hurt_the_proxy, abrupt_disconnects_do_not_kill_the_proxy,
  idle_connection_is_closed_after_about_ten_seconds, shutdown_with_open_tcp_connections_and_pending_answers

- **`e2e_tls`** (5): trusted_certificate_via_ssl_cert_file_is_accepted,
  untrusted_certificate_is_refused_with_servfail, without_ssl_cert_file_the_system_store_is_used,
  certificate_for_another_host_is_refused, insecure_accepts_untrusted_and_mismatched_certificates

- **`e2e_zone`** (11): valid_zone_is_accepted, unsupported_type_is_skipped_with_warning, nested_zones_are_accepted,
  ttl_out_of_range_is_rejected, soa_with_invalid_name_is_rejected, soa_counter_overflow_is_rejected,
  mx_preference_out_of_range_is_rejected, cname_with_other_record_is_rejected,
  cname_conflicts_with_unsupported_record, duplicate_apex_is_rejected, unreadable_zone_file_is_rejected

- **`e2e_zone_errors`** (33): zone_without_soa, zone_with_two_soa, soa_owner_is_not_the_origin,
  soa_without_origin_needs_an_absolute_owner, soa_with_parentheses, soa_with_missing_fields, owner_outside_the_zone,
  fields_in_the_wrong_order, unregistered_record_type, unregistered_type_in_lowercase,
  generic_type_notation_is_not_a_mnemonic, first_record_without_owner, record_without_ttl_and_without_default_ttl,
  ttl_with_unit_suffix, vertical_tab_and_form_feed_are_not_field_separators_currently, origin_appears_twice,
  origin_after_the_first_record, origin_is_not_absolute, a_with_invalid_address, a_with_too_few_octets,
  aaaa_with_invalid_address, mx_without_exchange, ns_without_name, cname_without_target, ttl_above_2147483647,
  mx_preference_above_65535, soa_serial_above_4294967295, soa_expire_above_4294967295, soa_minimum_above_2147483647,
  negative_number, different_ttls_in_one_rrset, cname_after_another_type, another_type_after_cname


### 7.2 Test Environment
- Reference environment: `x86_64-linux`, devShell `isa` + `c` (`gcc` 15.2.0, `libcurl` 8.21.0, OpenSSL 3.6.3,
  `dig` 9.20.26, `valgrind` 3.26.0).
- `dev-envs` commit tested against: `9aff6a51c50002d880b189657f37eff14a880413` (main at the time of writing;
  record it again with `git -C dev-envs rev-parse HEAD` before the final submission).
- Development machine: WSL2 on Windows 11.
- Tests were also run on the reference virtual machine.

### 7.3 Results
All test modules passed on the reference ISA virtual machine using `make test`.

Some optional tests were skipped due to documented limitations or environment-dependent conditions.

The tests cover DNS parsing, local responses, blocklists, DoH forwarding, TCP/UDP communication, IPv4/IPv6,
concurrency, shutdown and query logging.

### 7.4 Memory Check
`make valgrind` runs the proxy under `valgrind` [22] with a zone and a blocklist, sends seven queries (local, blocked
and forwarded, over UDP and TCP) and stops it with `SIGTERM`. On the reference VM it ends with

```text
==18038== LEAK SUMMARY:
==18038==    definitely lost: 0 bytes in 0 blocks
==18038==    indirectly lost: 0 bytes in 0 blocks
==18038==      possibly lost: 0 bytes in 0 blocks
==18038==    still reachable: 3,434 bytes in 30 blocks
==18038== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
valgrind: no errors, no definite, indirect or possible leaks
```

The 3 434 octets that are still reachable at exit are global state that `libcurl` (`Curl_vquic_init`) and OpenSSL
allocate when they start and keep until the process ends; no allocation of the program is among them. The check
fails on any memory error and on any definite, indirect or possible leak.

## 8. Requirements Coverage (Summary)
- Do53 over UDP and TCP, IPv4 and IPv6, `-a` selects the family: yes
- Message processing steps 1-9 and the response rules (flags, `OPT`): yes
- Zone files (`SOA`, `NS`, `A`, `AAAA`, `CNAME`, `MX`, other registered types skipped with a warning): yes
- Blocklists (hosts format, subtrees, case-insensitive): yes
- DoH forwarding (RFC 8484 `POST`, ID 0, relay unchanged, `SERVFAIL` cases, TLS verification): yes
- UDP truncation (`TC`), TCP never truncated: yes
- Query log format: yes
- Start-up within 5 s for 10 zones and 200 000 blocklist entries: yes (measured)
- `SIGINT`/`SIGTERM` handling, exit codes `64`, `69`, `78`: yes

## 9. Known Limitations

   A local answer that does not fit into the 65 535-octet response buffer (a single name with thousands of
   records, for example about 2 300 `A` records) is **not** answered: the query is dropped without any response,
   it is logged as `dropped` instead of `local`, over UDP the client gets no reply and over TCP the connection is
   closed. Ordinary zones are not affected. This is a known defect that was not fixed; the regression test
   `large_local_answer_is_not_dropped` (`tests/test_process_limits.c`) is reported as `SKIP` while it persists.

## 10. References
The numbers in square brackets in the text refer to this list. Web pages were accessed on 2026-11-09.

**Standards**

1. MOCKAPETRIS, Paul. *RFC 1034: Domain Names - Concepts and Facilities*, 1987. Available at: https://www.rfc-editor.org/rfc/rfc1034
2. MOCKAPETRIS, Paul. *RFC 1035: Domain Names - Implementation and Specification*, 1987. Available at: https://www.rfc-editor.org/rfc/rfc1035
3. ELZ, Robert and BUSH, Randy. *RFC 2181: Clarifications to the DNS Specification*, 1997. Available at: https://www.rfc-editor.org/rfc/rfc2181
4. ANDREWS, Mark. *RFC 2308: Negative Caching of DNS Queries (DNS NCACHE)*, 1998. Available at: https://www.rfc-editor.org/rfc/rfc2308
5. THOMSON, Susan et al. *RFC 3596: DNS Extensions to Support IP Version 6*, 2003. Available at: https://www.rfc-editor.org/rfc/rfc3596
6. GUSTAFSSON, Andreas. *RFC 3597: Handling of Unknown DNS Resource Record (RR) Types*, 2003. Available at: https://www.rfc-editor.org/rfc/rfc3597
7. EASTLAKE, Donald. *RFC 4343: DNS Case Insensitivity Clarification*, 2006. Available at: https://www.rfc-editor.org/rfc/rfc4343
8. KAWAMURA, Seiichi and KAWASHIMA, Masanobu. *RFC 5952: A Recommendation for IPv6 Address Text Representation*, 2010. Available at: https://www.rfc-editor.org/rfc/rfc5952
9. DAMAS, Joao, GRAFF, Michael and VIXIE, Paul. *RFC 6891: Extension Mechanisms for DNS (EDNS(0))*, 2013. Available at: https://www.rfc-editor.org/rfc/rfc6891
10. DICKINSON, John et al. *RFC 7766: DNS Transport over TCP - Implementation Requirements*, 2016. Available at: https://www.rfc-editor.org/rfc/rfc7766
11. BORTZMEYER, Stéphane and HUQUE, Shumon. *RFC 8020: NXDOMAIN: There Really Is Nothing Underneath*, 2016. Available at: https://www.rfc-editor.org/rfc/rfc8020
12. HOFFMAN, Paul and McMANUS, Patrick. *RFC 8484: DNS Queries over HTTPS (DoH)*, 2018. Available at: https://www.rfc-editor.org/rfc/rfc8484
13. BELLIS, Ray and HOFFMAN, Paul. *RFC 9619: In the DNS, QDCOUNT Is (Usually) One*, 2024. Available at: https://www.rfc-editor.org/rfc/rfc9619
14. IANA. *Domain Name System (DNS) Parameters* [online]. Internet Assigned Numbers Authority. Available at: https://www.iana.org/assignments/dns-parameters

**Documentation of the system interfaces and libraries**

15. *epoll(7) - Linux manual page* [online]. The Linux man-pages project. Available at: https://man7.org/linux/man-pages/man7/epoll.7.html
16. *poll(2) - Linux manual page* [online]. The Linux man-pages project. Available at: https://man7.org/linux/man-pages/man2/poll.2.html
17. *setsockopt(3p) - Linux manual page* [online]. The Linux man-pages project. Available at: https://man7.org/linux/man-pages/man3/setsockopt.3p.html
18. *getaddrinfo(3) - Linux manual page* [online]. The Linux man-pages project. Available at: https://man7.org/linux/man-pages/man3/getaddrinfo.3.html
19. STENBERG, Daniel et al. *libcurl - the multiprotocol file transfer library* [online]. curl project. Available at: https://curl.se/libcurl/
20. OpenSSL Project. *OpenSSL documentation* [online]. Available at: https://www.openssl.org/docs/
21. VOKES, Scott. *greatest: a C unit testing library* [online]. GitHub, ISC license. Available at: https://github.com/silentbicycle/greatest
22. Valgrind Developers. *Valgrind User Manual* [online]. Available at: https://valgrind.org/docs/manual/manual.html

**Sources used for the data structures and the message format**

23. MATOUŠEK, Petr. *Síťové aplikace a jejich architektura*. Brno: VUTIUM (book recommended by the course; used for the trie).
24. GeeksforGeeks. *Implementation of Trie (Prefix Tree) in C* [online]. Available at: https://www.geeksforgeeks.org/c/implementation-of-trie-prefix-tree-in-c/
25. CODEKERDOS. *DNS networking and the trie* [LinkedIn post, online]. LinkedIn. Available at: https://www.linkedin.com/posts/codekerdos_dns-networking-trie-activity-7404796401429360640-c25t
26. GeeksforGeeks. *DNS message format* [online]. Available at: https://www.geeksforgeeks.org/computer-networks/dns-message-format/


## 11. Use of AI
AI tools (ChatGPT and Claude) were used during the development of this project.

- **Research and learning (ChatGPT):** explanations of DNS, DNS-over-HTTPS, TCP, `epoll`, concurrency and related
  networking concepts.
- **Code review (ChatGPT and Claude):** both tools read parts of the author's code and reported defects and risks
  (for example the start-up time with 200 000 blocklist entries, missing IANA names in the logger tables, read
  errors that were not checked). Every change of the program was written by the author.
- **Testing (Claude):** generation of the unit and end-to-end tests, of the test infrastructure (helpers, the mock
  DoH upstream) and of regression scenarios based on the assignment. All files written this way are marked
  `AI-ASSISTED` in their first lines.
- **Build environment (Claude):** changes to the `Makefile` (the `test`, `unit`, `valgrind` and `zip` targets). The
  initial structure of the `Makefile` was adapted from an earlier IPK project.
- **Documentation (ChatGPT and Claude):** grammar, technical explanations and the preparation of this README; the
  author reviewed and edited the text.

The core of the solution (all code under `src/`) was written by the author; AI tools were not used to write,
complete or refactor it.
