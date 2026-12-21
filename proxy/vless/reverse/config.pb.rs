//! Prost counterpart of `config.pb.go` (package `xray.app.reverse`).

/// Go `Control_State`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ControlState {
    Active = 0,
    Drain = 1,
}

/// Go `Control`: heartbeat state sent on the reverse control session.
/// `random` pads the message to a random length so control frames do not
/// have a fixed size on the wire.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Control {
    #[prost(enumeration = "ControlState", tag = "1")]
    pub state: i32,
    #[prost(bytes = "vec", tag = "99")]
    pub random: Vec<u8>,
}

impl Control {
    pub fn state_enum(&self) -> ControlState {
        ControlState::try_from(self.state).unwrap_or(ControlState::Active)
    }
}
