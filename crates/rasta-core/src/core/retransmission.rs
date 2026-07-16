//! Retransmission logic with ordered retrieval.
// RaSTA requires retransmitted packets to be in strict sequence.

use crate::core::pdu::Packet;

/// Fixed-capacity store of unconfirmed data PDUs eligible for retransmission.
///
/// At most [`Self::CAPACITY`] packets are retained. Ordering uses wrapping
/// 32-bit sequence distance, so rollover does not reorder adjacent packets.
pub struct RetransmissionBuffer {
    /// Fixed packet slots; occupied entries are unconfirmed application data.
    pub packets: [Option<Packet>; 16],
    oldest_seq: Option<u32>,
}

impl Default for RetransmissionBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl RetransmissionBuffer {
    /// Maximum number of simultaneously retained PDUs (`Nsendmax` ceiling).
    pub const CAPACITY: usize = 16;

    /// Creates an empty retransmission buffer.
    pub fn new() -> Self {
        const NONE_PACKET: Option<Packet> = None;
        RetransmissionBuffer {
            packets: [NONE_PACKET; 16],
            oldest_seq: None,
        }
    }

    /// Retains `packet` in the first free slot.
    ///
    /// Returns `false` without overwriting unconfirmed data when full.
    pub fn store(&mut self, packet: Packet) -> bool {
        for slot in self.packets.iter_mut() {
            if slot.is_none() {
                let seq = packet.sequence_number;
                *slot = Some(packet);
                self.update_oldest_after_insert(seq);
                return true;
            }
        }

        // Unconfirmed data is safety-relevant and must never be overwritten.
        false
    }

    /// Removes every packet acknowledged by `confirmed_seq` in modular order.
    pub fn clear_up_to(&mut self, confirmed_seq: u32) {
        // Remove packets that the other side acknowledged (seq <= confirmed_seq)
        for slot in self.packets.iter_mut() {
            if slot
                .as_mut()
                .filter(|p| confirmed_seq.wrapping_sub(p.sequence_number) < 0x8000_0000)
                .is_some()
            {
                *slot = None;
            }
        }

        self.recalculate_oldest();
    }

    fn update_oldest_after_insert(&mut self, seq: u32) {
        match self.oldest_seq {
            None => self.oldest_seq = Some(seq),
            Some(old) if seq.wrapping_sub(old) > 0x8000_0000 => self.oldest_seq = Some(seq),
            Some(_) => {}
        }
    }

    fn recalculate_oldest(&mut self) {
        self.oldest_seq = None;
        let mut oldest = None;
        for p in self.packets.iter().flatten() {
            match oldest {
                None => oldest = Some(p.sequence_number),
                Some(old) if p.sequence_number.wrapping_sub(old) > 0x8000_0000 => {
                    oldest = Some(p.sequence_number)
                }
                Some(_) => {}
            }
        }
        self.oldest_seq = oldest;
    }

    /// Finds a retained packet by its exact sequence number.
    pub fn get_packet(&self, seq: u32) -> Option<&Packet> {
        self.packets
            .iter()
            .flatten()
            .find(|p| p.sequence_number == seq)
    }

    /// Returns the retained packet at `index` in wrapping-safe sequence order.
    /// Control PDU sequence gaps are intentionally ignored because only
    /// application data is retained for retransmission.
    pub fn packet_by_order(&self, index: usize) -> Option<&Packet> {
        let base = self.oldest_seq?;
        self.packets.iter().flatten().find(|candidate| {
            let candidate_distance = candidate.sequence_number.wrapping_sub(base);
            let rank = self
                .packets
                .iter()
                .flatten()
                .filter(|other| other.sequence_number.wrapping_sub(base) < candidate_distance)
                .count();
            rank == index
        })
    }

    /// Removes and returns the packet with sequence number `seq`, if retained.
    pub fn remove(&mut self, seq: u32) -> Option<Packet> {
        for slot in &mut self.packets {
            if slot
                .as_ref()
                .is_some_and(|packet| packet.sequence_number == seq)
            {
                let packet = slot.take();
                self.recalculate_oldest();
                return packet;
            }
        }
        None
    }

    /// Removes all retained packets.
    pub fn clear(&mut self) {
        for slot in &mut self.packets {
            *slot = None;
        }
        self.oldest_seq = None;
    }

    /// Returns the oldest retained sequence number in modular order.
    pub fn oldest_sequence(&self) -> Option<u32> {
        self.oldest_seq
    }

    /// Returns the number of occupied slots.
    pub fn count(&self) -> usize {
        self.packets.iter().flatten().count()
    }
}
