// Mirrors transport/internet/finalmask/mkcp/header/header_utp.go.
use super::header::Header;

#[derive(Default)]
pub struct Utp {
    header: u8,
    extension: u8,
    connection_id: u16,
}

impl Header for Utp {
    fn size(&self) -> usize {
        4
    }
    fn serialize(&mut self, b: &mut [u8]) {
        b[0..2].copy_from_slice(&self.connection_id.to_be_bytes());
        b[2] = self.header;
        b[3] = self.extension;
    }
}
