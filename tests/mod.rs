//! Integration tests.
//!
//! Panicking assertions are the intended failure mode here, and `as` casts
//! only touch small test values, so those crate lints are relaxed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::as_conversions
)]

/// Randomized properties for every supported block size.
mod generic;
/// Known-answer tests against the IEEE 1619.2 reference implementation.
mod kat;
