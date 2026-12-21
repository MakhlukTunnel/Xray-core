// Mirrors transport/internet/finalmask/mkcp/header/header.go.
pub trait Header: Send + Sync {
    fn size(&self) -> usize;
    fn serialize(&mut self, b: &mut [u8]);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum HeaderId {
    Dns = 0,
    Dtls = 1,
    Srtp = 2,
    Utp = 3,
    Wechat = 4,
    Wireguard = 5,
}
