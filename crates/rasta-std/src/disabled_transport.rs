use rasta_platform::{Transport, TransportError};

/// Explicitly disabled redundancy channel.
///
/// Sending fails so that this channel cannot turn a primary-channel failure
/// into a false redundancy-layer success. Receiving remains non-blocking and
/// reports that no frame is available.
#[derive(Clone, Copy, Debug, Default)]
pub struct DisabledTransport;

impl DisabledTransport {
    /// Creates the disabled fixed channel slot.
    pub const fn new() -> Self {
        Self
    }
}

impl Transport for DisabledTransport {
    fn is_enabled(&self) -> bool {
        false
    }

    fn send(&mut self, _data: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::SendFailed)
    }

    fn receive(&mut self, _output: &mut [u8]) -> Result<usize, TransportError> {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::DisabledTransport;
    use rasta_platform::{ChannelId, Transport, TransportError};

    #[test]
    fn disabled_channel_reports_not_enabled() {
        let transport = DisabledTransport::new();
        assert!(!transport.is_enabled());
    }

    #[test]
    fn disabled_channel_id_is_unspecified() {
        let transport = DisabledTransport::new();
        assert_eq!(transport.channel_id(), ChannelId::UNSPECIFIED);
    }

    #[test]
    fn send_always_fails_with_send_failed() {
        let mut transport = DisabledTransport::new();
        assert_eq!(
            transport.send(b"redundancy-frame"),
            Err(TransportError::SendFailed)
        );
    }

    #[test]
    fn send_fails_even_for_an_empty_payload() {
        let mut transport = DisabledTransport::new();
        assert_eq!(transport.send(&[]), Err(TransportError::SendFailed));
    }

    #[test]
    fn receive_reports_no_frame_as_ok_zero_and_leaves_buffer_untouched() {
        let mut transport = DisabledTransport::new();
        let mut buffer = [0xAA_u8; 8];
        // The disabled channel never delivers a frame, but it does NOT error:
        // it reports "no data available" as Ok(0), matching a non-blocking read.
        assert_eq!(transport.receive(&mut buffer), Ok(0));
        assert_eq!(buffer, [0xAA_u8; 8]);
    }

    #[test]
    fn receive_into_empty_buffer_is_ok_zero() {
        let mut transport = DisabledTransport::new();
        assert_eq!(transport.receive(&mut []), Ok(0));
    }

    #[test]
    fn default_constructed_channel_honors_the_disabled_contract() {
        // Exercise the derived `Default` impl (via the trait) and confirm it
        // yields the same disabled behavior as `new`.
        let mut transport = <DisabledTransport as Default>::default();
        assert!(!transport.is_enabled());
        assert_eq!(transport.send(b"x"), Err(TransportError::SendFailed));
        assert_eq!(transport.receive(&mut [0_u8; 4]), Ok(0));
    }
}
