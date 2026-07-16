#![deny(unsafe_code)]
#![deny(missing_docs)]

//! Standard-library adapters for the platform-independent RaSTA contracts.

mod disabled_transport;
mod std_clock;
mod std_timer;
mod udp_transport;

pub use disabled_transport::DisabledTransport;
pub use std_clock::StdClock;
pub use std_timer::StdTimer;
pub use udp_transport::UdpSocketTransport;
