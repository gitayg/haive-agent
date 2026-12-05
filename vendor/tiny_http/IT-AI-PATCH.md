# tiny_http 0.12.0, patched for IT-AI

Upstream 0.12.0 as published, with three changes, each marked `IT-AI patch` in the source:

1. `src/util/equal_reader.rs`: dropping an unread body allocated a buffer the size of the
   declared remainder (`vec![0; remaining]`). One request claiming a huge `Content-Length`
   aborted the process ("memory allocation of N bytes failed"), from any route, before any
   authentication. It now drains through a fixed 64 KiB buffer, at most 1 MiB.
2. Past that 1 MiB, or for a chunked body left unread (`src/request.rs`), the connection is
   poisoned and `src/client.rs` closes it. Upstream parsed the rest of an unread chunked body
   as the next request (request smuggling: the bytes never passed the proxy as a request).
3. `src/test.rs` passes the new `new_request` argument.

Tests: `tests/itai-unread-body.rs` and two unit tests in `equal_reader.rs`; each was seen
failing on the unpatched crate (or with its patch line disabled). The `rustc-serialize`
dev-dependency was dropped (it no longer compiles). `tests/promptness.rs` `expect_continue`
and `content_length_http10` fail on macOS on the unpatched crate too.
