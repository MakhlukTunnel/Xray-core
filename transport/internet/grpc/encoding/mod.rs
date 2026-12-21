#[path = "customSeviceName.rs"]
pub mod custom_service_name;
pub mod encoding;
pub mod hunkconn;
pub mod multiconn;
pub mod remoteaddr;

#[cfg(test)]
pub mod remoteaddr_test;

pub use custom_service_name::CustomServiceName;
pub use encoding::{
    MAX_MESSAGE_SIZE, decode_grpc_frame, decode_hunk_message, encode_grpc_frame, encode_hunk_frame,
};
pub use hunkconn::{GrpcHunkStream, GrpcStreamSide, HunkConnection};
pub use multiconn::MultiConnection;
pub use remoteaddr::{
    GrpcPeerContext, local_addr_from_context, parse_trusted_x_forwarded_for,
    remote_addr_from_context,
};
