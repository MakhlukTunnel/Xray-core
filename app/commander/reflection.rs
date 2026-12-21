//! gRPC server reflection (grpc.reflection.v1 / v1alpha), mirroring
//! grpc-go `reflection.Register`. File descriptors are generated
//! from the in-repo .proto schemas with protoc
//! (`--descriptor_set_out --include_imports`) and embedded.

use prost::Message;

static DESCRIPTOR_SET: &[u8] = include_bytes!("reflection_descriptors.bin");

#[derive(Clone, PartialEq, Message)]
pub struct ServerReflectionRequest {
    #[prost(string, tag = "1")]
    pub host: String,
    #[prost(oneof = "reflection_request::MessageRequest", tags = "3, 4, 5, 6, 7")]
    pub message_request: Option<reflection_request::MessageRequest>,
}

pub mod reflection_request {
    use prost::Oneof;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum MessageRequest {
        #[prost(string, tag = "3")]
        FileByFilename(String),
        #[prost(string, tag = "4")]
        FileContainingSymbol(String),
        #[prost(message, tag = "5")]
        FileContainingExtension(super::ExtensionRequest),
        #[prost(string, tag = "6")]
        AllExtensionNumbersOfType(String),
        #[prost(string, tag = "7")]
        ListServices(String),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct ExtensionRequest {
    #[prost(string, tag = "1")]
    pub containing_type: String,
    #[prost(int32, tag = "2")]
    pub extension_number: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ServerReflectionResponse {
    #[prost(string, tag = "1")]
    pub valid_host: String,
    #[prost(message, optional, tag = "2")]
    pub original_request: Option<ServerReflectionRequest>,
    #[prost(oneof = "reflection_response::MessageResponse", tags = "4, 5, 6, 7")]
    pub message_response: Option<reflection_response::MessageResponse>,
}

pub mod reflection_response {
    use prost::Oneof;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum MessageResponse {
        #[prost(message, tag = "4")]
        FileDescriptorResponse(super::FileDescriptorResponse),
        #[prost(message, tag = "5")]
        AllExtensionNumbersResponse(super::ExtensionNumberResponse),
        #[prost(message, tag = "6")]
        ListServicesResponse(super::ListServiceResponse),
        #[prost(message, tag = "7")]
        ErrorResponse(super::ErrorResponse),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct FileDescriptorResponse {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub file_descriptor_proto: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ExtensionNumberResponse {
    #[prost(string, tag = "1")]
    pub base_type_name: String,
    #[prost(int32, repeated, tag = "2")]
    pub extension_number: Vec<i32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ListServiceResponse {
    #[prost(message, repeated, tag = "1")]
    pub service: Vec<ServiceResponse>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ServiceResponse {
    #[prost(string, tag = "1")]
    pub name: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ErrorResponse {
    #[prost(int32, tag = "1")]
    pub error_code: i32,
    #[prost(string, tag = "2")]
    pub error_message: String,
}

/// Split a FileDescriptorSet into its FileDescriptorProto entries.
fn descriptor_files() -> Vec<&'static [u8]> {
    let mut files = Vec::new();
    let mut rest = DESCRIPTOR_SET;
    while !rest.is_empty() {
        let Some((tag, used)) = read_varint(rest) else {
            break;
        };
        rest = &rest[used..];
        if tag & 7 != 2 {
            break;
        }
        let Some((len, used)) = read_varint(rest) else {
            break;
        };
        rest = &rest[used..];
        let len = len as usize;
        if rest.len() < len {
            break;
        }
        if tag >> 3 == 1 {
            files.push(&rest[..len]);
        }
        rest = &rest[len..];
    }
    files
}

fn read_varint(data: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (i, byte) in data.iter().enumerate().take(10) {
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None
}

/// Yield (field_number, bytes) for length-delimited fields.
fn fields(data: &[u8]) -> Vec<(u64, &[u8])> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let Some((tag, used)) = read_varint(rest) else {
            break;
        };
        rest = &rest[used..];
        match tag & 7 {
            0 => {
                let Some((_, used)) = read_varint(rest) else {
                    break;
                };
                rest = &rest[used..];
            }
            2 => {
                let Some((len, used)) = read_varint(rest) else {
                    break;
                };
                rest = &rest[used..];
                let len = len as usize;
                if rest.len() < len {
                    break;
                }
                out.push((tag >> 3, &rest[..len]));
                rest = &rest[len..];
            }
            5 => {
                if rest.len() < 4 {
                    break;
                }
                rest = &rest[4..];
            }
            1 => {
                if rest.len() < 8 {
                    break;
                }
                rest = &rest[8..];
            }
            _ => break,
        }
    }
    out
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Symbols defined by one FileDescriptorProto: package + message,
/// nested message, enum, service and method names.
fn file_symbols(file: &[u8]) -> Vec<String> {
    let mut package = String::new();
    let mut top = Vec::new();
    for (number, bytes) in fields(file) {
        match number {
            2 => package = text(bytes),
            // message_type=4, enum_type=5, service=6
            4 | 5 | 6 => top.push((number, bytes)),
            _ => {}
        }
    }
    fn collect(prefix: &str, descriptor: &[u8], out: &mut Vec<String>) {
        let mut name = String::new();
        let mut nested = Vec::new();
        for (number, bytes) in fields(descriptor) {
            match number {
                1 => name = text(bytes),
                // nested_type=3, enum_type=4 (DescriptorProto),
                // method=2 (ServiceDescriptorProto)
                2 | 3 | 4 => nested.push((number, bytes)),
                _ => {}
            }
        }
        if name.is_empty() {
            return;
        }
        let full = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}.{name}")
        };
        out.push(full.clone());
        for (_, child) in nested {
            collect(&full, child, out);
        }
    }
    let mut out = Vec::new();
    for (_, descriptor) in top {
        collect(&package, descriptor, &mut out);
    }
    out
}

fn file_name(file: &[u8]) -> String {
    fields(file)
        .into_iter()
        .find(|(number, _)| *number == 1)
        .map(|(_, bytes)| text(bytes))
        .unwrap_or_default()
}

fn error_response(request: ServerReflectionRequest, message: String) -> ServerReflectionResponse {
    ServerReflectionResponse {
        valid_host: request.host.clone(),
        original_request: Some(request),
        message_response: Some(reflection_response::MessageResponse::ErrorResponse(
            ErrorResponse {
                error_code: 5,
                error_message: message,
            },
        )),
    }
}

/// Answer one reflection request. `services` is the enabled service
/// list (fully-qualified names) for ListServices.
pub fn handle(request: ServerReflectionRequest, services: &[String]) -> ServerReflectionResponse {
    use reflection_request::MessageRequest;
    use reflection_response::MessageResponse;
    let files = descriptor_files();
    let response = match request.message_request.clone() {
        Some(MessageRequest::ListServices(_)) => {
            let mut names: Vec<String> = services.to_vec();
            names.push("grpc.reflection.v1.ServerReflection".into());
            names.push("grpc.reflection.v1alpha.ServerReflection".into());
            names.sort();
            names.dedup();
            MessageResponse::ListServicesResponse(ListServiceResponse {
                service: names
                    .into_iter()
                    .map(|name| ServiceResponse { name })
                    .collect(),
            })
        }
        Some(MessageRequest::FileByFilename(name)) => {
            match files.iter().find(|file| file_name(file) == name) {
                Some(file) => MessageResponse::FileDescriptorResponse(FileDescriptorResponse {
                    file_descriptor_proto: vec![file.to_vec()],
                }),
                None => {
                    return error_response(request, format!("file not found: {name}"));
                }
            }
        }
        Some(MessageRequest::FileContainingSymbol(symbol)) => {
            let symbol = symbol.trim_start_matches('.').to_string();
            match files
                .iter()
                .find(|file| file_symbols(file).iter().any(|s| s == &symbol))
            {
                Some(file) => MessageResponse::FileDescriptorResponse(FileDescriptorResponse {
                    file_descriptor_proto: vec![file.to_vec()],
                }),
                None => {
                    return error_response(request, format!("symbol not found: {symbol}"));
                }
            }
        }
        Some(MessageRequest::AllExtensionNumbersOfType(type_name)) => {
            MessageResponse::AllExtensionNumbersResponse(ExtensionNumberResponse {
                base_type_name: type_name,
                extension_number: Vec::new(),
            })
        }
        Some(MessageRequest::FileContainingExtension(extension)) => {
            return error_response(
                request,
                format!(
                    "extension {} of {} not found",
                    extension.extension_number, extension.containing_type
                ),
            );
        }
        None => {
            return error_response(request, "invalid request".into());
        }
    };
    ServerReflectionResponse {
        valid_host: request.host.clone(),
        original_request: Some(request),
        message_response: Some(response),
    }
}
