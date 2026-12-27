# bloody-impersonate: design

A pure-Blood HTTPS client whose TLS ClientHello and HTTP/2 opening are the ones a real browser sends. No C, no `libcurl`, no BoringSSL.

Blood's cryptography is pre-alpha and unaudited, and so is ours. That is accepted for this project; the README says so.

## What Blood v0.0.25 gives us

`pkg/tls` seals its ClientHello and its state machine, but exports the parts underneath. So this package writes its own handshake on those parts, with no fork and no vendored copy.

| Need | Blood v0.0.25 | What we do |
|---|---|---|
| Record protection | `tls.HalfConn`, `record_frame`, `push_plain_record`: public | Use `record_frame` and `push_plain_record`; own `HalfConn13` over `std.crypto` AEADs so TLS 1.3 strips trailing padding from the end instead of scanning the whole record |
| Key schedule | `tls.KeySchedule` is public, but takes a 32-byte secret only | Own schedule over the public `hkdf_extract` and `derive_secret`, since a hybrid secret is 64 bytes |
| Transcript | `tls.hash_into`: public | Keep the messages and hash them at each step: a few KB, five times |
| Certificates | `verify_server_chain`, `verify_signature`, `TrustStore`: public | Use them |
| X25519, P-256, AES-GCM, ChaCha20, SHA-3 | `std.crypto`, `tls.p256_*`: public | Use them |
| Cipher suites, order | Fixed: three TLS 1.3 suites | `HelloSpec.cipher_suites` |
| Extensions, order | Fixed: 6 or 7, in a fixed order | `HelloSpec.extensions`, with Chrome's per-hello shuffle |
| GREASE | None | Suites, groups, shares, versions, signature schemes, two extensions |
| `status_request`, SCT, `session_ticket`, `extended_master_secret`, `renegotiation_info`, `ec_point_formats`, `psk_key_exchange_modes`, `record_size_limit`, `delegated_credentials`, padding, trust anchors, GREASE ECH | Never sent. A certificate entry with any extension is refused | Sent, and their answers accepted |
| `compress_certificate` | None | Message 25, through `pkg/brotli` and `std.compress` (zlib, Zstandard) |
| ALPS (17513, 17613) | None | Sent; when the server answers, the client's own EncryptedExtensions follows |
| X25519MLKEM768 | None (`types.blood` reserves the code point) | `kem/kyber.blood`: ML-KEM-768 and the round-3 Kyber Chrome 124 used |
| P-384 and P-521 shares | P-384 exists but is not negotiated; no P-521 | Both, when a server asks for one with a retry or picks it in TLS 1.2 (`kem/p521.blood`) |
| TLS 1.2 | None | `client/tls12.blood`: ECDHE with AES-GCM or ChaCha20. The CBC and static-RSA suites browsers still offer are refused by name when a server picks one |
| Session tickets | None | `client/ticket.blood`: TLS 1.3 and 1.2, each used once, for the host that gave it, under the trust store that vouched for it |
| HTTP/2 SETTINGS | Fixed: `2:0;3:0;(4);6` | Own framing, any settings in any order |
| HTTP/2 pseudo-header order | Buffered requests fix `:method` first; `open_stream` takes a caller's list | Own HEADERS, in the profile's order |
| Stream priority | "No priority tree" | HEADERS priority fields |
| HPACK encoding | Literals never indexed, no Huffman, table size 0 | Own encoder: Huffman and incremental indexing, as browsers do |
| HPACK, both ways | Decoder: a fixed 4096-byte table, 128 fields. (`http.h3` has a Huffman encoder, but needs FFI) | Own decoder in `h2/decode.blood`, with the 65536-byte table browsers announce; own Huffman coding |
| Cookies | `http.CookieJar`: public. Reads `SameSite` but leaves applying it to the caller | Use it; `session/session.blood` applies `SameSite` as each browser does |
| Body decompression | gzip, deflate and Zstandard in the client, no Brotli | `std.compress`, `pkg/brotli`. Neither decodes deflate or Brotli piece by piece, so streams use `session/deflate.blood` and `session/brotli.blood`, except for a short body that comes whole |
| Proxies | None | HTTP CONNECT and SOCKS5 |
| IPv6 | The dialer is IPv4 only | Dial both, the next address beside a slow one (RFC 8305) |

## Shape

```
Profile ──> HelloSpec ──write_into(host, seed)──> ClientHello bytes
                                                       │
                    ClientHello.parse ──> ja3 / ja3n / ja4 (tests, capture server)

HelloSpec ──> TlsClient (bytes in, bytes out) ──> Conn (socket)
H2Spec ─────> H2Client  (bytes in, bytes out) ──────┤
              Session (cookies, redirects, headers) ┘
                    H2Opening.parse ──> Akamai fingerprint (tests, capture server)
```

- **A spec is data.** `HelloSpec` lists suites and extensions in wire order. A new browser version is a new list, not new code.
- **One seed per connection.** Every random byte and private key comes from 32 random bytes by label (`hello/seed.blood`). Hellos replay in tests, and private keys are derived again instead of stored. The one exception is the ML-KEM key, kept from the hello until the server answers and then wiped, since making it twice is slow.
- **Sans-I/O.** The handshake takes bytes and returns bytes. Sockets live in `client/conn.blood` and `client/proxy.blood`, at the edge.
- **Fail closed.** Whatever a hello offers but we can't finish (CBC suites, P-521 signatures) ends in a named error. Certificates are always verified.

## How parity is checked

1. **Against published values.** Every profile's JA3N and JA4 are compared with values a separate Python script worked out from curl-impersonate's signature files. The script is not in this repo; it agrees with the published hashes where a file has them.
2. **Against real browsers.** `fixtures/` holds what Firefox 161 and Brave 158 sent. The Firefox hello must equal the capture byte for byte once keys and randoms are blanked; Chrome's must have the same extension bodies, trust anchors aside. On HTTP/2 the whole opening, and the field block of every later request, must equal the captures byte for byte.
3. **Against real servers.** `client/replay_tests.blood` decrypts answers recorded from OpenSSL 3.5, BoringSSL, NSS and Google (`tools/record.blood` records full handshakes, not resumed ones), and every profile runs a handshake with `tls.TlsServer`.
4. **Live.** `https://tls.peet.ws/api/all` reports what it saw of each profile.

JA3 and JA4 miss details a stricter server can see. We found these in the captures and match:

- Firefox puts the **same** X25519 key in its hybrid and plain shares; Chromium makes two.
- GREASE ECH payload lengths: 144, 176, 208 or 240 bytes at random in Chromium. Firefox 161 pads as if it held a real hello: 240 for most names, more for long ones or with a ticket.

The Akamai fingerprint misses as much on HTTP/2:

- HPACK choices. Chromium Huffman-codes only when that is shorter and indexes cookies. Firefox always codes, never indexes `:path`, and marks short cookies never to be indexed.
- Firefox's first request is on stream 3, and each request is followed by a WINDOW_UPDATE of its stream.
- Both send one `cookie` field for each cookie.

After the handshake, measured against Brave 158 and Firefox 161 on a local OpenSSL server:

- The HTTP/2 opening is a TLS record of its own. Each DATA frame is too: at most 16,375 bytes in Chromium, 16,000 in Firefox.
- Chromium gives flow-control window back at half, Firefox at a third.
- Asked for a new key, Chromium answers with its next write, Firefox at once.
- Firefox says GOAWAY and `close_notify` before it closes. Chromium just closes. With a TLS 1.3 ticket to offer, Firefox leaves out `session_ticket`.

After a redirect, the headers a browser changes move: Chromium's `sec-ch-ua` group goes behind `Sec-Fetch-Dest`, Firefox's `Referer` ahead of `Origin`.

Known gaps:

- Safari's profiles come from signature files alone, so its HPACK choices are a guess (Chromium's), and so is all of the list above.
- Resuming TLS 1.3, Firefox sends `early_data` if the server takes it. We don't.
- Firefox before 160 keeps the fixed ECH length uTLS recorded: we have no older Firefox to measure.
- `Request` has two modes, a page load and a `fetch`. Reloads, frames, `XMLHttpRequest` and a page's own referrer policy send slightly different headers.
- What counts as one site comes from a short list of public suffixes, not the whole Public Suffix List.
- A raw deflate body that happens to open like a zlib one is refused while streaming.
- Firefox's uploads vary in frame size below the limit. Ours are all at the limit.

## Milestones

**1. TLS ClientHello and JA3/JA4 parity.**
- [x] `HelloSpec`, GREASE, permutation, padding, GREASE ECH
- [x] ClientHello parser, JA3, JA3N, JA4
- [x] Profiles for Chrome, Firefox and Safari
- [x] ML-KEM-768 and round-3 Kyber. Moved up from milestone 4: Chrome has sent a post-quantum share since 124, and a server that takes it needs a real answer
- [x] TLS 1.3 handshake under any `HelloSpec`: retry, compressed certificates, ALPS, client certificate requests, key updates
- [x] `Conn`: the socket edge, with deadlines

**2. HTTP/2 and Akamai parity.**
- [x] `H2Spec`: SETTINGS, WINDOW_UPDATE, pseudo-header order, priority, stream numbering
- [x] HPACK encoder with each browser's rules
- [x] `H2Client`: one request at a time, flow control, CONTINUATION, GOAWAY, ALPS settings
- [x] Akamai fingerprint of a client's bytes

**3. `Session`.**
- [x] `get`, `post`, `request`; timeouts; bounded bodies
- [x] Headers and their order for page loads and `fetch`, on HTTP/2 and HTTP/1.1
- [x] Cookies, redirects, `Origin`, `Referer` and `Sec-Fetch-Site` as browsers work them out
- [x] Connection reuse; a request is sent again only when that can't do it twice
- [x] HTTP/1.1, and gzip, deflate, br and zstd bodies
- [x] Live: JA4 and Akamai fingerprints on tls.peet.ws, and sites that refuse `pkg/http`'s client

**4. The rest.**
- [x] TLS 1.2 with AEAD suites
- [x] Session tickets
- [x] Proxies: HTTP CONNECT, SOCKS5
- [x] Streaming: `Session.open`
- [x] 28 profiles
- [x] A local capture server
- [x] Brotli and deflate while streaming
- [x] Delegated credentials (RFC 9345) and P-521 key exchange

No 0-RTT: a request that can be replayed is worse than a slower one.
