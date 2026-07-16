use std::io;
use std::net::UdpSocket;

use rasta_platform::{ChannelId, Transport, TransportError};

/// Connected, non-blocking UDP adapter for one identified redundancy channel.
pub struct UdpSocketTransport {
    socket: UdpSocket,
    channel_id: ChannelId,
}

impl UdpSocketTransport {
    /// Binds a non-blocking UDP transport with an explicit channel identity.
    ///
    /// The strict application constructor rejects [`ChannelId::UNSPECIFIED`],
    /// so deployments must pass one of their validated project channel IDs.
    pub fn new_with_channel(
        local_addr: &str,
        remote_addr: &str,
        channel_id: ChannelId,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(local_addr)?;
        socket.connect(remote_addr)?;
        socket.set_nonblocking(true)?;
        Ok(Self { socket, channel_id })
    }
}

impl Transport for UdpSocketTransport {
    fn channel_id(&self) -> ChannelId {
        self.channel_id
    }

    fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
        self.socket
            .send(data)
            .and_then(|sent| {
                if sent == data.len() {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "partial UDP datagram send",
                    ))
                }
            })
            .map_err(|_| TransportError::SendFailed)
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Result<usize, TransportError> {
        match self.socket.recv(buffer) {
            Ok(n) => Ok(n),
            // `WouldBlock` simply means no datagram is ready on the non-blocking
            // socket. A *connected* UDP socket additionally surfaces transient
            // ICMP conditions on a subsequent receive — most importantly
            // `ConnectionRefused` (Linux, ICMP port-unreachable) and
            // `ConnectionReset` (Windows, WSAECONNRESET), plus host/network
            // unreachability. These are advisory, not fatal: a peer that is
            // momentarily unreachable or restarting must not tear down an
            // otherwise-healthy connection. Report "no data" and let the
            // protocol's Ti/Tmax supervision decide whether the peer is truly
            // gone, exactly as it would for ordinary silence.
            Err(ref e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::HostUnreachable
                        | io::ErrorKind::NetworkUnreachable
                ) =>
            {
                Ok(0)
            }
            Err(_) => Err(TransportError::ReceiveFailed),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread::sleep;
    use std::time::Duration;

    use rasta_platform::{ChannelId, Transport};

    use super::UdpSocketTransport;

    #[test]
    fn udp_adapter_preserves_explicit_channel_identity() {
        let id = ChannelId::new(2).expect("test channel id is nonzero");
        let transport = UdpSocketTransport::new_with_channel("127.0.0.1:0", "127.0.0.1:9", id)
            .expect("loopback UDP bind/connect should succeed");
        assert_eq!(transport.channel_id(), id);
    }

    #[test]
    fn round_trip_delivers_exact_datagram_bytes() {
        let sender_id = ChannelId::new(1).expect("nonzero sender id");
        let receiver_id = ChannelId::new(2).expect("nonzero receiver id");

        // Bind the sender to an ephemeral loopback port (its remote is a
        // temporary placeholder) and read back its real bound address.
        let mut sender =
            UdpSocketTransport::new_with_channel("127.0.0.1:0", "127.0.0.1:9", sender_id)
                .expect("sender bind/connect should succeed");
        let sender_addr = sender
            .socket
            .local_addr()
            .expect("sender must expose its bound address")
            .to_string();

        // Bind the receiver to its own ephemeral port, connected back to the
        // sender so its UDP source filter accepts the sender's datagrams.
        let mut receiver =
            UdpSocketTransport::new_with_channel("127.0.0.1:0", &sender_addr, receiver_id)
                .expect("receiver bind/connect should succeed");
        let receiver_addr = receiver
            .socket
            .local_addr()
            .expect("receiver must expose its bound address")
            .to_string();

        // Re-point the sender at the receiver's real port (only known now that
        // the receiver is bound); the send/receive assertions below still run
        // entirely through the public adapter methods.
        sender
            .socket
            .connect(&receiver_addr)
            .expect("re-pointing the connected sender at the receiver should succeed");

        let payload = b"RaSTA-redundancy-PDU";
        sender
            .send(payload)
            .expect("loopback send of a complete datagram should succeed");

        // The socket is non-blocking, so poll briefly (bounded, ~<=100ms) until
        // the loopback datagram is delivered.
        let mut buffer = [0_u8; 64];
        let mut received = 0_usize;
        for _ in 0..100 {
            match receiver.receive(&mut buffer) {
                Ok(0) => sleep(Duration::from_millis(1)),
                Ok(n) => {
                    received = n;
                    break;
                }
                Err(e) => panic!("unexpected receive error over loopback: {e:?}"),
            }
        }

        assert_eq!(
            received,
            payload.len(),
            "received datagram length must match"
        );
        assert_eq!(
            &buffer[..received],
            payload,
            "received datagram bytes must match what was sent"
        );
    }

    #[test]
    fn receive_on_idle_socket_maps_would_block_to_ok_zero() {
        let id = ChannelId::new(3).expect("nonzero id");
        let mut transport = UdpSocketTransport::new_with_channel("127.0.0.1:0", "127.0.0.1:9", id)
            .expect("idle loopback bind/connect should succeed");
        let mut buffer = [0_u8; 16];
        // No datagram was ever sent: a non-blocking WouldBlock is reported as
        // Ok(0) ("no frame ready"), not as a ReceiveFailed error.
        assert_eq!(transport.receive(&mut buffer), Ok(0));
    }
}
