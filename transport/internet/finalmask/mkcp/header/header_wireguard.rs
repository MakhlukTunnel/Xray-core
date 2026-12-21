// Mirrors transport/internet/finalmask/mkcp/header/header_wireguard.go.
use super::header::Header;

#[derive(Default)]
pub struct Wireguard;

impl Header for Wireguard {
    fn size(&self) -> usize {
        4
    }
    fn serialize(&mut self, b: &mut [u8]) {
        b[0] = 0x04;
        b[1] = 0x00;
        b[2] = 0x00;
        b[3] = 0x00;
    }
}
