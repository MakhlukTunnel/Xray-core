// Mirrors transport/internet/finalmask/mkcp/header/header_wechat.go.
use super::header::Header;

#[derive(Default)]
pub struct Wechat {
    sn: u32,
}

impl Header for Wechat {
    fn size(&self) -> usize {
        13
    }
    fn serialize(&mut self, b: &mut [u8]) {
        self.sn = self.sn.wrapping_add(1);
        b[0] = 0xa1;
        b[1] = 0x08;
        b[2..6].copy_from_slice(&self.sn.to_be_bytes());
        b[6] = 0x00;
        b[7] = 0x10;
        b[8] = 0x11;
        b[9] = 0x18;
        b[10] = 0x30;
        b[11] = 0x22;
        b[12] = 0x30;
    }
}
