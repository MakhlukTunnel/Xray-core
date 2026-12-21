//! Protobuf definitions generated from the pinned Xray-core schema.
//! Runtime support for each field is validated separately by the handler builder.
#[allow(clippy::all)]
pub mod common {
    pub mod net {
        include!("xray.common.net.rs");
    }
    pub mod geodata {
        // Single definition lives in common/geodata/geodat.pb.rs,
        // the counterpart of Go's common/geodata/geodat.pb.go.
        pub use crate::common::geodata::geodat_pb::*;
    }
    pub mod log {
        include!("xray.common.log.rs");
    }
    pub mod serial {
        pub use crate::common::serial::TypedMessage;
    }
    pub mod protocol {
        pub use crate::common::protocol::user_pb::User;
        include!("server_endpoint.rs");
    }
}
#[allow(clippy::all)]
pub mod transport {
    pub mod internet {
        include!("xray.transport.internet.rs");
    }
}
#[allow(clippy::all)]
pub mod app {
    pub mod proxyman {
        include!("xray.app.proxyman.rs");
    }
}
#[allow(clippy::all)]
pub mod proxy {
    pub mod freedom {
        include!("xray.proxy.freedom.rs");
    }
    pub mod http {
        include!("xray.proxy.http.rs");
    }
    pub mod socks {
        include!("xray.proxy.socks.rs");
    }
}
