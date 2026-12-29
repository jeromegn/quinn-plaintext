# Changelog

## 0.3.1

- Fix panics on malformed packets (`decrypt` with short payloads and `read_handshake` with malformed transport parameters)
- Fix cross-architecture checksum mismatch between 32-bit and 64-bit targets (#5)
- Expose `ring` (default) and `aws-lc-rs` features instead of always pulling in `rustls-ring` (#6)

## 0.3.0

- Update to `quinn-proto` / `quinn` 0.11

## 0.2.0

- (BREAKING) Add checksum for both header and payload in the tag storage

## 0.1.1

- Documentation improvements

## 0.1.0

- Initial release