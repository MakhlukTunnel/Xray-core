//! Port of Go `congestion/bbr/packet_number_indexed_queue.go`.
//! Packet numbers are quinn application-space numbers; the Go
//! invalid sentinel -1 becomes `None` state here.

use super::ringbuffer::RingBuffer;

#[derive(Debug, Clone)]
struct EntryWrapper<T> {
    present: bool,
    entry: Option<T>,
}

#[derive(Debug, Clone)]
pub struct PacketNumberIndexedQueue<T> {
    entries: RingBuffer<EntryWrapper<T>>,
    number_of_present_entries: usize,
    first_packet: Option<u64>,
}

impl<T> PacketNumberIndexedQueue<T> {
    pub fn new(size: usize) -> Self {
        Self {
            entries: RingBuffer::new(size),
            number_of_present_entries: 0,
            first_packet: None,
        }
    }

    pub fn emplace(&mut self, packet_number: u64, entry: T) -> bool {
        if self.is_empty() {
            self.entries.push_back(EntryWrapper {
                present: true,
                entry: Some(entry),
            });
            self.number_of_present_entries = 1;
            self.first_packet = Some(packet_number);
            return true;
        }
        if Some(packet_number) <= self.last_packet() {
            return false;
        }
        let offset = (packet_number - self.first_packet.unwrap()) as usize;
        if offset > self.entries.len() {
            for _ in 0..(offset - self.entries.len()) {
                self.entries.push_back(EntryWrapper {
                    present: false,
                    entry: None,
                });
            }
        }
        self.entries.push_back(EntryWrapper {
            present: true,
            entry: Some(entry),
        });
        self.number_of_present_entries += 1;
        true
    }

    fn entry_wrapper(&self, packet_number: u64) -> Option<&EntryWrapper<T>> {
        let first = self.first_packet?;
        if self.is_empty() || packet_number < first {
            return None;
        }
        let offset = (packet_number - first) as usize;
        if offset >= self.entries.len() {
            return None;
        }
        let ew = self.entries.offset(offset);
        if ew.present { Some(ew) } else { None }
    }

    fn entry_wrapper_mut(&mut self, packet_number: u64) -> Option<&mut EntryWrapper<T>> {
        let first = self.first_packet?;
        if self.is_empty() || packet_number < first {
            return None;
        }
        let offset = (packet_number - first) as usize;
        if offset >= self.entries.len() {
            return None;
        }
        let ew = self.entries.offset_mut(offset);
        if ew.present { Some(ew) } else { None }
    }

    pub fn get_entry(&self, packet_number: u64) -> Option<&T> {
        self.entry_wrapper(packet_number)
            .and_then(|ew| ew.entry.as_ref())
    }

    pub fn remove(&mut self, packet_number: u64) -> Option<T> {
        let ew = self.entry_wrapper_mut(packet_number)?;
        let entry = ew.entry.take();
        ew.present = false;
        self.number_of_present_entries -= 1;
        if Some(packet_number) == self.first_packet {
            self.clearup();
        }
        entry
    }

    /// Remove entries with packet number < `packet_number`.
    pub fn remove_up_to(&mut self, packet_number: u64) {
        while !self.entries.is_empty() && self.first_packet.is_some_and(|f| f < packet_number) {
            if self.entries.front().present {
                self.number_of_present_entries -= 1;
            }
            self.entries.pop_front();
            self.first_packet = self.first_packet.map(|f| f + 1);
        }
        self.clearup();
    }

    pub fn is_empty(&self) -> bool {
        self.number_of_present_entries == 0
    }

    pub fn number_of_present_entries(&self) -> usize {
        self.number_of_present_entries
    }

    pub fn entry_slots_used(&self) -> usize {
        self.entries.len()
    }

    pub fn first_packet(&self) -> Option<u64> {
        self.first_packet
    }

    pub fn last_packet(&self) -> Option<u64> {
        if self.is_empty() {
            return None;
        }
        self.first_packet
            .map(|f| f + (self.entries.len() - 1) as u64)
    }

    fn clearup(&mut self) {
        while !self.entries.is_empty() && !self.entries.front().present {
            self.entries.pop_front();
            self.first_packet = self.first_packet.map(|f| f + 1);
        }
        if self.entries.is_empty() {
            self.first_packet = None;
        }
    }
}
