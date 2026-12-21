// Mirrors transport/internet/finalmask/mkcp/header/header_dtls.go.
// Go zero-initializes epoch/length/sequence.
use super::header::Header;

#[derive(Default)]
pub struct Dtls {
    epoch: u16,
    length: u16,
    sequence: u32,
}

impl Header for Dtls {
    fn size(&self) -> usize {
        1 + 2 + 2 + 6 + 2
    }
    fn serialize(&mut self, b: &mut [u8]) {
        b[0] = 23;
        b[1] = 254;
        b[2] = 253;
        b[3] = (self.epoch >> 8) as u8;
        b[4] = self.epoch as u8;
        b[5] = 0;
        b[6] = 0;
        b[7] = (self.sequence >> 24) as u8;
        b[8] = (self.sequence >> 16) as u8;
        b[9] = (self.sequence >> 8) as u8;
        b[10] = self.sequence as u8;
        self.sequence = self.sequence.wrapping_add(1);
        b[11] = (self.length >> 8) as u8;
        b[12] = self.length as u8;
        self.length = self.length.wrapping_add(17);
        if self.length > 100 {
            self.length = self.length.wrapping_sub(50);
        }
    }
}
