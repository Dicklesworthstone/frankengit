//! Bounded regular-file reading for CLI inputs, re-exported from
//! [`fgit_node::bounded_file`] so CLI and node surfaces share one audited
//! `O_NOFOLLOW | O_NONBLOCK` + `(dev, ino)` implementation.

pub use fgit_node::bounded_file::{
    open_readonly, read_private_regular_bytes, read_private_regular_bytes_if_present,
    read_regular_bytes, read_regular_bytes_if_present, same_identity,
};
