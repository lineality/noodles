#### simple_noodles

(under construction)
- TODO: readme adapted from ramen with updates for how the simple noodles
- better help-menu from esc-mode

# Simple Noodles (`simple_noodles`)

**Zero-dependency, Linux `x86_64`, peer-to-peer One-Time Pad encrypted text over User Datagram Protocol.**

- No third-party Rust crates (`[dependencies]` in `Cargo.toml` is empty; standard library + direct Linux `x86_64` `SYS_IOCTL` syscalls only).

- interoperable with `ramen`: identical 118-byte Poly1305 One-Time Pad wire frames, identical Bottom's Up 32 KiB `page_NNN` padsets, and identical `ramen.toml` profiles (a `simple_noodles` user can chat directly with a `ramen` user).
