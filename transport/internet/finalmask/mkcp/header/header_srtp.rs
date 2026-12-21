// Mirrors transport/internet/finalmask/mkcp/header/header_srtp.go.
use super::header::Header;

#[derive(Default)]
pub struct Srtp {
    header: u16,
    number: u16,
}

impl Header for Srtp {
    fn size(&self) -> usize {
        4
    }
    fn serialize(&mut self, b: &mut [u8]) {
        self.number = self.number.wrapping_add(1);
        b[0..2].copy_from_slice(&self.header.to_be_bytes());
        b[2..4].copy_from_slice(&self.number.to_be_bytes());
    }
}
