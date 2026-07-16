#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

//! Allocation-free platform contracts for the RaSTA protocol engine.
//!
//! This crate contains interfaces only. Operating-system adapters belong in
//! `rasta-std`; protocol decisions belong in `rasta-core`.

mod clock;
mod diagnostic;
mod timer;
mod transport;

pub use clock::Clock;
pub use diagnostic::{DiagnosticSink, LogLevel, Logger};
pub use timer::Timer;
pub use transport::{ChannelId, Transport, TransportError};
