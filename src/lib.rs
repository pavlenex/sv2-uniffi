#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod channels;
mod codec;
mod messages;

uniffi::setup_scaffolding!();
