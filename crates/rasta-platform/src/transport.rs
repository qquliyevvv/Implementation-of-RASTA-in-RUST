//! Complete-datagram transport contract.

/// Stable identity of one configured transport channel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct ChannelId(u8);

impl ChannelId {
    /// Identity used when an adapter has not been assigned a deployment ID.
    pub const UNSPECIFIED: Self = Self(0);

    /// Creates a channel identity. Zero is reserved for `UNSPECIFIED`.
    pub const fn new(value: u8) -> Option<Self> {
        if value == 0 { None } else { Some(Self(value)) }
    }

    /// Returns the configured numeric identity.
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Error reported by a transport adapter without inventing protocol success.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum TransportError {
    /// A complete datagram could not be sent.
    SendFailed,
    /// A receive operation failed for a reason other than “no data available”.
    ReceiveFailed,
    /// A caller-provided or fixed adapter buffer was too small.
    BufferTooSmall,
}

/// Sends and receives complete redundancy-layer PDUs on one channel.
pub trait Transport {
    /// Reports whether this fixed slot represents an enabled project channel.
    fn is_enabled(&self) -> bool {
        true
    }

    /// Returns the deployment identity of this channel.
    fn channel_id(&self) -> ChannelId {
        ChannelId::UNSPECIFIED
    }

    /// Sends one complete datagram to the adapter's configured destination.
    fn send(&mut self, data: &[u8]) -> Result<(), TransportError>;

    /// Receives one complete datagram, returning zero when no frame is ready.
    fn receive(&mut self, buffer: &mut [u8]) -> Result<usize, TransportError>;
}

#[cfg(test)]
mod tests {
    use super::ChannelId;

    #[test]
    fn channel_id_reserves_zero_for_unspecified() {
        assert_eq!(ChannelId::new(0), None);
        assert_eq!(ChannelId::new(1).map(ChannelId::get), Some(1));
        assert_eq!(ChannelId::UNSPECIFIED.get(), 0);
    }
}
