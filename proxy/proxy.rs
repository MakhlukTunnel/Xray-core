use crate::common::net::Network;
use rand::RngExt;
use std::collections::HashMap;
use std::sync::LazyLock;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) mod raw_copy {
    use crate::common::net::BoxStream;
    use crate::features::stats::Counter;
    use crate::transport::internet::stat::StatStream;
    use nix::fcntl::{FcntlArg, OFlag, SpliceFFlags, fcntl, splice};
    use std::{
        any::Any,
        io,
        os::fd::{AsFd, OwnedFd},
        sync::Arc,
    };
    use tokio::{io::Interest, net::TcpStream};

    // The upload still owns its normal stream wrappers. Only duplicate a
    // socket when every layer in this direction is transparent to the bytes.
    fn socket(
        stream: &BoxStream,
        writing: bool,
        counters: &mut Vec<Arc<Counter>>,
    ) -> Option<TcpStream> {
        let raw: &dyn Any = stream.as_ref().get_ref();
        if let Some(stats) = raw.downcast_ref::<StatStream<BoxStream>>() {
            let (inner, counter) = stats.splice_parts(writing);
            counters.extend(counter);
            return socket(inner, writing, counters);
        }
        if writing && let Some(prefix) = raw.downcast_ref::<crate::proxy::http::PrefixedStream>() {
            return socket(prefix.writer(), writing, counters);
        }
        if !writing
            && let Some(fragment) =
                raw.downcast_ref::<crate::transport::internet::finalmask::fragment::FragmentConn>()
            && fragment.splice()
        {
            return socket(&fragment.stream, writing, counters);
        }
        let fd = raw
            .downcast_ref::<TcpStream>()?
            .as_fd()
            .try_clone_to_owned()
            .ok()?;
        TcpStream::from_std(fd.into()).ok()
    }

    pub(crate) struct Download {
        source: TcpStream,
        target: TcpStream,
        reader: OwnedFd,
        writer: OwnedFd,
        counters: Vec<Arc<Counter>>,
        written: u64,
    }

    const MAX_SPLICE: usize = 1 << 20;

    impl Download {
        pub(crate) fn new(source: &BoxStream, target: &BoxStream) -> Option<Self> {
            let mut counters = Vec::new();
            let source = socket(source, false, &mut counters)?;
            let target = socket(target, true, &mut counters)?;
            let (reader, writer) = nix::unistd::pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK).ok()?;
            let _ = fcntl(&writer, FcntlArg::F_SETPIPE_SZ(MAX_SPLICE as i32));
            Some(Self {
                source,
                target,
                reader,
                writer,
                counters,
                written: 0,
            })
        }

        pub(crate) async fn copy(
            mut self,
            counters: impl IntoIterator<Item = Arc<Counter>>,
        ) -> io::Result<u64> {
            self.counters.extend(counters);
            crate::common::errors::log_debug("CopyRawConn splice");
            // Drain the entire pipe before the next socket read. EAGAIN then
            // always refers to the socket whose readiness we are polling.
            loop {
                let mut remaining = self
                    .source
                    .async_io(Interest::READABLE, || {
                        transfer(&self.source, &self.writer, MAX_SPLICE)
                    })
                    .await?;
                if remaining == 0 {
                    return Ok(self.written);
                }
                while remaining > 0 {
                    let n = self
                        .target
                        .async_io(Interest::WRITABLE, || {
                            transfer(&self.reader, &self.target, remaining)
                        })
                        .await?;
                    if n == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    self.written += n as u64;
                    // Count live, not only on drop, so traffic
                    // meters and connection snapshots see
                    // downlink bytes while the relay runs.
                    for counter in &self.counters {
                        counter.add(n as i64);
                    }
                    remaining -= n;
                }
            }
        }
    }

    fn transfer(from: &impl AsFd, to: &impl AsFd, len: usize) -> io::Result<usize> {
        loop {
            match splice(from, None, to, None, len, SpliceFFlags::SPLICE_F_NONBLOCK) {
                Err(nix::errno::Errno::EINTR) => continue,
                result => return result.map_err(io::Error::from),
            }
        }
    }

    impl Drop for Download {
        fn drop(&mut self) {
            // Bytes are counted per chunk in `copy`; nothing
            // is left to flush here.
            let _ = self.written;
        }
    }
}

pub const PROXY_VERSION: &str = "26.12.22";

pub const TLS13_SUPPORTED_VERSIONS: &[u8] = &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
pub const TLS_CLIENT_HANDSHAKE_START: &[u8] = &[0x16, 0x03];
pub const TLS_SERVER_HANDSHAKE_START: &[u8] = &[0x16, 0x03, 0x03];
pub const TLS_APPLICATION_DATA_START: &[u8] = &[0x17, 0x03, 0x03];

pub const TLS_HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
pub const TLS_HANDSHAKE_TYPE_SERVER_HELLO: u8 = 0x02;

pub const COMMAND_PADDING_CONTINUE: u8 = 0x00;
pub const COMMAND_PADDING_END: u8 = 0x01;
pub const COMMAND_PADDING_DIRECT: u8 = 0x02;

pub const BUFFER_SIZE: usize = 2048;

pub static TLS13_CIPHER_SUITE_DIC: LazyLock<HashMap<u16, &'static str>> = LazyLock::new(|| {
    let mut m = HashMap::new();
    m.insert(0x1301, "TLS_AES_128_GCM_SHA256");
    m.insert(0x1302, "TLS_AES_256_GCM_SHA384");
    m.insert(0x1303, "TLS_CHACHA20_POLY1305_SHA256");
    m.insert(0x1304, "TLS_AES_128_CCM_SHA256");
    m.insert(0x1305, "TLS_AES_128_CCM_8_SHA256");
    m
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundState {
    pub within_padding_buffers: bool,
    pub uplink_reader_direct_copy: bool,
    pub remaining_command: i32,
    pub remaining_content: i32,
    pub remaining_padding: i32,
    pub current_command: i32,
    pub is_padding: bool,
    pub downlink_writer_direct_copy: bool,
}

impl Default for InboundState {
    fn default() -> Self {
        Self {
            within_padding_buffers: true,
            uplink_reader_direct_copy: false,
            remaining_command: -1,
            remaining_content: -1,
            remaining_padding: -1,
            current_command: 0,
            is_padding: true,
            downlink_writer_direct_copy: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundState {
    pub within_padding_buffers: bool,
    pub downlink_reader_direct_copy: bool,
    pub remaining_command: i32,
    pub remaining_content: i32,
    pub remaining_padding: i32,
    pub current_command: i32,
    pub is_padding: bool,
    pub uplink_writer_direct_copy: bool,
}

impl Default for OutboundState {
    fn default() -> Self {
        Self {
            within_padding_buffers: true,
            downlink_reader_direct_copy: false,
            remaining_command: -1,
            remaining_content: -1,
            remaining_padding: -1,
            current_command: 0,
            is_padding: true,
            uplink_writer_direct_copy: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TrafficState {
    pub user_uuid: Vec<u8>,
    pub number_of_packet_to_filter: i32,
    pub enable_xtls: bool,
    pub is_tls12_or_above: bool,
    pub is_tls: bool,
    pub cipher: u16,
    pub remaining_server_hello: i32,
    pub inbound: InboundState,
    pub outbound: OutboundState,
}

impl TrafficState {
    pub fn new(user_uuid: &[u8]) -> Self {
        Self {
            user_uuid: user_uuid.to_vec(),
            number_of_packet_to_filter: 8,
            enable_xtls: false,
            is_tls12_or_above: false,
            is_tls: false,
            cipher: 0,
            remaining_server_hello: -1,
            inbound: InboundState::default(),
            outbound: OutboundState::default(),
        }
    }
}

/// Go `tlsRecordEnd` (#7452): walk `data` as TLS records where the first
/// `skip` bytes finish a record of type `typ` from an earlier write.
/// Returns (end of last complete application-data record or 0,
/// bytes of last record still to come or -1, type of last record).
pub fn tls_record_end(data: &[u8], skip: i32, typ: u8) -> (i32, i32, u8) {
    let mut i = skip.max(0) as usize;
    let mut handshake = skip > 0 && typ == 0x16;
    let mut end = if skip > 0 && typ == 0x17 && i <= data.len() {
        skip
    } else {
        0
    };
    let mut typ = typ;
    while i + 5 <= data.len() {
        typ = data[i];
        if !(0x14..=0x17).contains(&typ) || data[i + 1] != 0x03 {
            return (0, -1, 0);
        }
        handshake = handshake || typ == 0x16;
        let next = i + 5 + ((data[i + 3] as usize) << 8 | data[i + 4] as usize);
        if typ == 0x17 && next <= data.len() {
            end = next as i32;
        }
        i = next;
    }
    if handshake {
        end = 0;
    }
    if i < data.len() {
        return (end, -1, 0);
    }
    (end, (i - data.len()) as i32, typ)
}

pub fn is_complete_record(data: &[u8]) -> bool {
    let mut i = 0;
    while i < data.len() {
        if i + 5 > data.len() || data[i] != 0x17 || data[i + 1] != 0x03 || data[i + 2] != 0x03 {
            return false;
        }
        let record_len = u16::from_be_bytes([data[i + 3], data[i + 4]]) as usize;
        if record_len == 0 || data.len() - (i + 5) < record_len {
            return false;
        }
        i += 5 + record_len;
    }
    true
}

pub fn log_xtls_unknown_command(command: i32, buffer_len: usize) {
    crate::common::errors::log_debug_fmt(format_args!(
        "XtlsRead unknown command {command}{buffer_len}"
    ));
}

pub fn xtls_padding(
    content: Option<&[u8]>,
    command: u8,
    user_uuid: Option<&[u8]>,
    long_padding: bool,
    testseed: Option<&[u32]>,
) -> Vec<u8> {
    let seed = testseed.unwrap_or(&[900, 500, 900, 256]);
    let content_len = content.map_or(0, |c| c.len()) as i32;
    let mut rng = rand::rng();
    let mut pad = if (content_len as u32) < seed[0] && long_padding {
        (if seed[1] > 0 {
            rng.random_range(0..seed[1]) as i32
        } else {
            0
        }) + seed[2] as i32
            - content_len
    } else if seed[3] > 0 {
        rng.random_range(0..seed[3]) as i32
    } else {
        0
    };
    pad = pad
        .min(((BUFFER_SIZE as i32) - 21 - content_len).max(0))
        .max(0);
    let mut out = Vec::new();
    if let Some(u) = user_uuid {
        out.extend_from_slice(u);
    }
    out.extend_from_slice(&[
        command,
        (content_len >> 8) as u8,
        content_len as u8,
        (pad >> 8) as u8,
        pad as u8,
    ]);
    if let Some(c) = content {
        out.extend_from_slice(c);
    }
    if pad > 0 {
        out.resize(out.len() + pad as usize, 0);
    }
    crate::common::errors::log_debug_fmt(format_args!("XtlsPadding {content_len} {pad} {command}"));
    out
}

pub fn xtls_unpadding(data: &[u8], state: &mut TrafficState, is_uplink: bool) -> Vec<u8> {
    let (rem_cmd, rem_content, rem_pad, cur_cmd) = if is_uplink {
        let s = &mut state.inbound;
        (
            &mut s.remaining_command,
            &mut s.remaining_content,
            &mut s.remaining_padding,
            &mut s.current_command,
        )
    } else {
        let s = &mut state.outbound;
        (
            &mut s.remaining_command,
            &mut s.remaining_content,
            &mut s.remaining_padding,
            &mut s.current_command,
        )
    };
    let (mut cursor, len) = (0, data.len());
    if *rem_cmd == -1 && *rem_content == -1 && *rem_pad == -1 {
        if len >= 21 && &data[..16] == state.user_uuid.as_slice() {
            cursor = 16;
            *rem_cmd = 5;
        } else {
            return data.to_vec();
        }
    }
    let mut result = Vec::new();
    while cursor < len {
        if *rem_cmd > 0 {
            let b = data[cursor] as i32;
            cursor += 1;
            match *rem_cmd {
                5 => *cur_cmd = b,
                4 => *rem_content = b << 8,
                3 => *rem_content |= b,
                2 => *rem_pad = b << 8,
                1 => {
                    *rem_pad |= b;
                    crate::common::errors::log_debug_fmt(format_args!(
                        "Xtls Unpadding new block, content {} padding {} command {}",
                        *rem_content, *rem_pad, *cur_cmd
                    ));
                }
                _ => {}
            }
            *rem_cmd -= 1;
        } else if *rem_content > 0 {
            let n = (*rem_content as usize).min(len - cursor);
            result.extend_from_slice(&data[cursor..cursor + n]);
            cursor += n;
            *rem_content -= n as i32;
        } else if *rem_pad > 0 {
            let n = (*rem_pad as usize).min(len - cursor);
            cursor += n;
            *rem_pad -= n as i32;
        }
        if *rem_cmd <= 0 && *rem_content <= 0 && *rem_pad <= 0 {
            if *cur_cmd == COMMAND_PADDING_CONTINUE as i32 {
                *rem_cmd = 5;
            } else {
                (*rem_cmd, *rem_content, *rem_pad) = (-1, -1, -1);
                result.extend_from_slice(&data[cursor..]);
                break;
            }
        }
    }
    result
}

pub fn xtls_filter_tls(data: &[u8], s: &mut TrafficState) {
    if data.is_empty() {
        return;
    }
    s.number_of_packet_to_filter -= 1;
    if data.len() >= 6 {
        if &data[..3] == TLS_SERVER_HANDSHAKE_START && data[5] == TLS_HANDSHAKE_TYPE_SERVER_HELLO {
            s.remaining_server_hello = u16::from_be_bytes([data[3], data[4]]) as i32 + 5;
            s.is_tls12_or_above = true;
            s.is_tls = true;
            if data.len() >= 79 && s.remaining_server_hello >= 79 {
                let off = 44 + data[43] as usize;
                if data.len() >= off + 2 {
                    s.cipher = u16::from_be_bytes([data[off], data[off + 1]]);
                }
            } else {
                crate::common::errors::log_debug_fmt(format_args!(
                    "XtlsFilterTls short server hello, tls 1.2 or older? {} {}",
                    data.len(),
                    s.remaining_server_hello
                ));
            }
        } else if &data[..2] == TLS_CLIENT_HANDSHAKE_START
            && data[5] == TLS_HANDSHAKE_TYPE_CLIENT_HELLO
        {
            s.is_tls = true;
            crate::common::errors::log_debug_fmt(format_args!(
                "XtlsFilterTls found tls client hello! {}",
                data.len()
            ));
        }
    }
    if s.remaining_server_hello > 0 {
        let end = (s.remaining_server_hello as usize).min(data.len());
        s.remaining_server_hello -= data.len() as i32;
        if data[..end]
            .windows(TLS13_SUPPORTED_VERSIONS.len())
            .any(|w| w == TLS13_SUPPORTED_VERSIONS)
        {
            let v = match TLS13_CIPHER_SUITE_DIC.get(&s.cipher) {
                Some(&v) => {
                    if v != "TLS_AES_128_CCM_8_SHA256" {
                        s.enable_xtls = true;
                    }
                    v.to_string()
                }
                None => format!("Old cipher: {:x}", s.cipher),
            };
            crate::common::errors::log_debug_fmt(format_args!(
                "XtlsFilterTls found tls 1.3! {} {v}",
                data.len()
            ));
            s.number_of_packet_to_filter = 0;
            return;
        } else if s.remaining_server_hello <= 0 {
            crate::common::errors::log_debug_fmt(format_args!(
                "XtlsFilterTls found tls 1.2! {}",
                data.len()
            ));
            s.number_of_packet_to_filter = 0;
            return;
        } else {
            crate::common::errors::log_debug_fmt(format_args!(
                "XtlsFilterTls inconclusive server hello {} {}",
                data.len(),
                s.remaining_server_hello
            ));
        }
    }
    if s.number_of_packet_to_filter <= 0 {
        crate::common::errors::log_debug_fmt(format_args!(
            "XtlsFilterTls stop filtering{}",
            data.len()
        ));
    }
}

pub trait Inbound: Send + Sync {
    fn network(&self) -> Vec<Network>;
}

pub trait Outbound: Send + Sync {
    fn tag(&self) -> &str;
}

/// Runtime user operations. Protocol handlers validate/convert the typed account
/// before accepting it; returned users contain their canonical account protobuf.
pub trait UserManager: Send + Sync {
    fn add_user(
        &self,
        user: crate::common::protocol::user_pb::User,
    ) -> crate::common::errors::Result<()>;
    fn remove_user(&self, email: &str) -> crate::common::errors::Result<()>;
    fn get_user(&self, email: &str) -> Option<crate::common::protocol::user_pb::User>;
    fn get_users(&self) -> Vec<crate::common::protocol::user_pb::User>;
    fn get_users_count(&self) -> usize;
}

#[derive(Default)]
pub struct DefaultUserManager {
    users: std::sync::RwLock<HashMap<String, crate::common::protocol::user_pb::User>>,
}
impl DefaultUserManager {
    pub fn new() -> Self {
        Self::default()
    }
}
impl UserManager for DefaultUserManager {
    fn add_user(
        &self,
        user: crate::common::protocol::user_pb::User,
    ) -> crate::common::errors::Result<()> {
        self.users.write().unwrap().insert(user.email.clone(), user);
        Ok(())
    }
    fn remove_user(&self, email: &str) -> crate::common::errors::Result<()> {
        self.users.write().unwrap().remove(email);
        Ok(())
    }
    fn get_user(&self, email: &str) -> Option<crate::common::protocol::user_pb::User> {
        self.users.read().unwrap().get(email).cloned()
    }
    fn get_users(&self) -> Vec<crate::common::protocol::user_pb::User> {
        self.users.read().unwrap().values().cloned().collect()
    }
    fn get_users_count(&self) -> usize {
        self.users.read().unwrap().len()
    }
}
