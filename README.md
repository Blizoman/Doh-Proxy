# ISA Project - Filtering DNS-to-DoH Proxy (`isa-dnsproxy`)

**Author:** Andrej Bližnák (xblizna00)
**Date:** November 2026

> Sections marked **TODO (author)** are meant to be written by the author in their own words before the final
> submission. Everything else is a working draft that can be edited freely.

## 1. Project Overview
`isa-dnsproxy` is a DNS proxy for a home network. LAN devices keep sending plain DNS (Do53, UDP and TCP) and the
proxy

- answers names that belong to loaded **zone files** itself, authoritatively (`local`),
- answers names that match a **blocklist** with `NXDOMAIN` (`blocked`), and never forwards them,
- forwards everything else, encrypted, to a **DNS-over-HTTPS** resolver (RFC 8484 `POST`) (`forwarded`).

Every received message produces exactly one line in the query log on `stdout`. The program is written in C17
and uses `libcurl` (with OpenSSL) for the DoH transport.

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
> **TODO (author):** describe the architecture in your own words: modules (`cli`, `parsers`, `trie`, `dns`,
> `local`, `upstream`, `server`, `logger`), the `epoll` event loop shared by the UDP sockets, TCP connections and
> forwarder pipes, the `fork` + `pipe` model for forwarded queries (a child process runs `libcurl`), the cap of
> 128 outstanding upstream requests, how `SIGINT`/`SIGTERM` are handled.

### 4.4 DNS Message Parsing and Building, Truncation
> **TODO (author):** how a message is parsed (header, question, skipping the other sections, `OPT`), how
> responses are built (flags, question copy, bare `OPT`), and how UDP truncation works (limit 512, or the client's
> `OPT` size clamped to 512..1232; a larger response is replaced by its header with `TC` = 1 and the question;
> TCP is never truncated).

### 4.5 Zones and Blocklists
> **TODO (author):** how the shared trie stores labels in reverse order, how the longest apex wins, how names that
> exist are found, CNAME chains (up to 8 hops), negative responses (`SOA`, TTL = min(SOA TTL, MINIMUM)), which
> optional record types are supported (registered but unsupported types are skipped with a warning), and how a
> blocklist is loaded (entries are sorted before they are inserted into the trie).

### 4.6 Forwarding to the Upstream
> **TODO (author):** the `POST` request, ID 0, relaying the answer unchanged, the cases that give `SERVFAIL`,
> TLS verification (`SSL_CERT_FILE`, `--insecure`).

## 5. Libraries

| Library | Project URL | Version tested | License | Responsibility |
|---|---|---|---|---|
| libcurl | https://curl.se/libcurl/ | 8.21.0 | curl license (MIT-like) | DoH transport: HTTP/1.1 `POST`, timeout, TLS handshake and verification, name resolution of the upstream |
| OpenSSL | https://www.openssl.org/ | 3.6.3 | Apache-2.0 | TLS used by libcurl (the program calls it indirectly) |

Everything else (DNS message parsing and building, zones, blocklist, decision logic, query log, TCP framing,
signal handling, error handling) is the author's own code. No DNS library is used.

> **TODO (author):** add one or two sentences on why `libcurl` was chosen (it already implements HTTP/1.1 over
> TLS with certificate and hostname verification and the timeout covering the whole exchange).

## 6. DoH Resolver Used for Testing
> **TODO (author):** name the public resolver you tested against (for example `https://cloudflare-dns.com/dns-query`)
> and how you verified that it satisfies RFC 8484 as used here (`POST`, `application/dns-message`, publicly
> trusted certificate), for instance with `curl` and `tcpdump`/`tshark`.

### 6.1 Packet Capture Excerpt
> **TODO (author):** paste a `tcpdump` or `tshark` excerpt of one client query (Do53) and the matching HTTPS
> exchange to the upstream.

## 7. Testing

```bash
make test
```

builds the program and runs every test module (`make unit` runs only the modules). Each module is one program
built with the greatest framework (`tests/greatest.h`); the output is split into one block per module and the
exit status is non-zero if any test fails. Set `NO_COLOR=1` to disable colours.

### 7.1 What Is Tested
- **Unit modules** (linked with the sources, built with AddressSanitizer and UndefinedBehaviorSanitizer): DNS
  parsing and validation, response building, the message writer, the trie, zones (format, types, CNAME,
  negative answers), blocklists (semantics, order of entries), the logger, UDP truncation, message processing.
- **End-to-end modules** (start the real `./isa-dnsproxy`): command line and exit codes, zone and blocklist
  errors, start-up time with 10 zones and 200 000 blocklist entries, the query log, forwarding with a mock DoH
  upstream (`build/mock_upstream`), TLS verification.

> **TODO (author):** a table or list of the test modules with: what is tested, why, the inputs, the expected
> and the actual result. Mention which tests were prepared with AI assistance (they are marked `AI-ASSISTED` in
> the source) and that every scenario was derived from a sentence of `assignment.md`.

### 7.2 Test Environment
- Reference environment: `x86_64-linux`, devShell `isa` + `c` (`gcc` 15.2.0, `libcurl` 8.21.0, OpenSSL 3.6.3,
  `dig` 9.20.26, `valgrind` 3.26.0).
- `dev-envs` commit tested against: `9aff6a51c50002d880b189657f37eff14a880413` (main at the time of writing;
  record it again with `git -C dev-envs rev-parse HEAD` before the final submission).
- Development machine: WSL2 on Windows 11.
- Tests were also run on the reference virtual machine.

### 7.3 Results
> **TODO (author):** paste the final output of `make test` on the reference VM and a short comment (number of
> modules and tests, anything skipped and why: the out-of-memory test skips itself when the 40 MB limit does not
> trigger an allocation failure on the machine).

### 7.4 Memory Check
> **TODO (author):** the result of the `valgrind` run (`make valgrind`) with a few queries and a clean shutdown.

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
> **TODO (author):** review and keep the items that are true:

1. Octets after the last declared record of a query (or records not covered by the section counts) make the
   query `FORMERR`; the assignment does not say what to do here.
2. In zone files only space and tab separate fields. A vertical tab or form feed is not a separator (blocklists
   accept them).
3. In a zone file the type `ANY` (`*` in the IANA registry) is rejected as an unknown type.
4. Only `HTTP/1.1` is used towards the upstream.
5. On TCP the log line is written right after the response was handed to the connection, which may be before the
   last bytes of a large response are delivered.
6. The upstream timeout is enforced by `libcurl` in the child process; there is no second deadline in the parent.
7. Zones and blocklists are read once at start-up; there is no reload.

## 10. References
> **TODO (author):** paste the contents of `credits.md` here (sources of the trie, `setsockopt`, `poll`,
> `getaddrinfo`, IANA registry, DNS header) and cite them according to the faculty citation guidelines.

- Trie - https://www.linkedin.com/posts/codekerdos_dns-networking-trie-activity-7404796401429360640-c25t
- Trie - doc. Petr Matousek - Kniha
- Trie - https://www.geeksforgeeks.org/c/implementation-of-trie-prefix-tree-in-c/
- Setsockopt - https://man7.org/linux/man-pages/man3/setsockopt.3p.html
- Poll - https://man7.org/linux/man-pages/man2/poll.2.html
- Addrinfo - https://man7.org/linux/man-pages/man3/getaddrinfo.3.html
- IANA records(types) - https://www.iana.org/assignments/dns-parameters?
- DNS header - https://www.geeksforgeeks.org/computer-networks/dns-message-format/
- DNS MOCKAPETRIS, Paul. RFC 1034: https://www.rfc-editor.org/rfc/rfc1034
- DNS MOCKAPETRIS, Paul. RFC 1035: https://www.rfc-editor.org/rfc/rfc1035

## 11. Use of AI
> **TODO (author):** this section must be complete and truthful (see `AI-USAGE.md`). The list below is a draft of
> what is known about the AI assistance in the project; add every other AI tool you used (for example other
> chat assistants, or the Gemini Gem of the assignment), what for, and keep or remove statements so that they
> describe what really happened. State clearly which parts of the program you wrote yourself.

AI assistants were used in this project for the following purposes:

- **Learning and research:** explanations of DNS, DoH, epoll and TCP concepts, and a comparison of the IANA
  record-type registry with the list of types in the zone parser.
- **Tests:** the automated tests (`tests/`), their helpers (`tests/test_util.h`, `tests/test_env.h`,
  `tests/e2e_common.*`, `tests/e2e_dns.h`), the mock DoH upstream (`tests/mock_upstream.c`) and the test
  data were written with AI assistance from scenarios taken from `assignment.md`. Every such file is marked
  `AI-ASSISTED`.
- **Build system:** the `test`, `unit` and VM-related targets of the `Makefile`.
- **Documentation:** drafts of study notes and of this README skeleton; the final text is edited by the author.
- **Review and debugging:** findings about the code (for example a start-up time problem with 200 000
  blocklist entries, missing IANA names in the logger tables, unchecked read errors) were reported by the
  assistant; the changes to the program were made by the author.

> **TODO (author):** confirm the last statement, and add the AI use you know about from the earlier stages of the
> project.
