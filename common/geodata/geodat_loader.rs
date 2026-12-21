//! Xray-core geodat_loader.go. Scan only the selected entry, process complete
//! fields in 64 KiB windows and retain partial fields for the next read.
use crate::common::errors::{Error, Result};
use crate::core::wire::common::geodata::{GeoIp, GeoSiteRule};
use prost::{
    Message,
    encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field},
};
use std::{
    fs::File,
    io::{BufReader, Read, Seek},
    path::Path,
};
const WINDOW: usize = 64 * 1024;
fn invalid(why: impl ToString) -> Error {
    Error::Config(why.to_string())
}
/// Base-error text without this crate's variant prefixes, for the
/// `outer > base` chains Go builds with errors.New(...).Base(err).
fn base_text(error: &Error) -> String {
    match error {
        Error::Config(message) | Error::Message(message) => message.clone(),
        Error::Io(error) => error.to_string(),
        other => other.to_string(),
    }
}
fn entry(
    file: &str,
    code: &str,
    dir: Option<&Path>,
    check_only: bool,
) -> Result<(BufReader<File>, usize)> {
    // Go checkFile/loadFile/loadSite: open failures are
    // "failed to open <file>", seek failures are "failed to check
    // code <code> from <file>" (checkFile) or "failed to load code
    // <code> from <file>" (load paths), each with the base error.
    let open = |error: Error| {
        Error::Message(format!(
            "common/geodata: failed to open {file} > {}",
            base_text(&error)
        ))
    };
    if file.contains('\0')
        || file.split('/').any(|part| matches!(part, "" | "." | ".."))
        || !Path::new(file)
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return Err(open(invalid("asset path must stay in asset directory")));
    }
    let path = dir
        .map(|d| d.join(file))
        .unwrap_or_else(|| crate::common::platform::platform::get_asset_location(file));
    let meta = path.metadata().map_err(Error::from).map_err(open)?;
    if !meta.is_file() {
        return Err(open(invalid("asset is not a regular file")));
    }
    let mut reader =
        BufReader::with_capacity(WINDOW, File::open(path).map_err(Error::from).map_err(open)?);
    let n = seek(&mut reader, code.as_bytes(), meta.len()).map_err(|error| {
        let verb = if check_only { "check" } else { "load" };
        Error::Message(format!(
            "common/geodata: failed to {verb} code {code} from {file} > {}",
            base_text(&error)
        ))
    })?;
    Ok((reader, n))
}
fn byte(r: &mut impl Read) -> Result<u8> {
    let mut b = [0];
    r.read_exact(&mut b)?;
    Ok(b[0])
}
fn length(r: &mut impl Read) -> Result<u64> {
    let mut n = 0;
    for shift in (0..64).step_by(7) {
        let b = byte(r)?;
        if shift == 63 && b > 1 {
            break;
        }
        n |= u64::from(b & 127) << shift;
        if b < 128 {
            return Ok(n);
        }
    }
    Err(invalid("varint overflow"))
}
fn seek<R: Read + Seek>(r: &mut BufReader<R>, code: &[u8], size: u64) -> Result<usize> {
    if code.is_empty() {
        return Err(invalid("empty code"));
    }
    // The primary recognizes a code only when its length fits one byte.
    let mut prefix = [0; 257];
    loop {
        let tag = byte(r)?;
        let n = length(r)?;
        if n == 0 || n > size || n > isize::MAX as u64 {
            return Err(invalid("invalid body length"));
        }
        if tag == 10 && code.len() <= 255 && n >= code.len() as u64 + 2 {
            let prefix = &mut prefix[..code.len() + 2];
            r.read_exact(prefix)?;
            if prefix[0] == 10 && prefix[1] as usize == code.len() && &prefix[2..] == code {
                r.seek_relative(-(prefix.len() as i64))?;
                return Ok(n as usize);
            }
            r.seek_relative(n as i64 - prefix.len() as i64)?;
        } else {
            r.seek_relative(n as i64)?;
        }
    }
}
pub(crate) fn check_file(file: &str, code: &str, dir: Option<&Path>) -> Result<()> {
    entry(file, code, dir, true).map(|_| ())
}
pub(crate) fn load_ip(file: &str, code: &str, dir: Option<&Path>) -> Result<GeoIp> {
    let (mut r, n) = entry(file, code, dir, false)?;
    let mut body = vec![0; n];
    r.read_exact(&mut body).map_err(|error| {
        Error::Message(format!(
            "common/geodata: failed to load code {code} from {file} > {error}"
        ))
    })?;
    GeoIp::decode(body.as_slice()).map_err(|error| {
        Error::Message(format!(
            "common/geodata: error unmarshal IP in {file}:{code} > {error}"
        ))
    })
}

struct Field<'a> {
    tag: u32,
    wire: WireType,
    data: &'a [u8],
    number: u64,
}
fn field<'a>(input: &mut &'a [u8]) -> Result<Field<'a>> {
    let (tag, wire) = decode_key(input).map_err(invalid)?;
    let mut f = Field {
        tag,
        wire,
        data: &[],
        number: 0,
    };
    match wire {
        WireType::LengthDelimited => {
            let n = decode_varint(input).map_err(invalid)?;
            if n > input.len() as u64 {
                return Err(invalid("truncated geodata field"));
            }
            (f.data, *input) = input.split_at(n as usize);
        }
        WireType::Varint => f.number = decode_varint(input).map_err(invalid)?,
        _ => skip_field(wire, tag, input, DecodeContext::default()).map_err(invalid)?,
    }
    Ok(f)
}
fn attribute(mut input: &[u8]) -> Result<&str> {
    let mut key = "";
    while !input.is_empty() {
        let f = field(&mut input)?;
        if f.tag == 1 && f.wire == WireType::LengthDelimited {
            key = std::str::from_utf8(f.data).map_err(invalid)?;
        }
    }
    Ok(key)
}
struct SiteDecoder<'a> {
    want: Vec<&'a str>,
    has: Vec<bool>,
    emit: &'a mut dyn FnMut(i32, &str),
}
impl<'a> SiteDecoder<'a> {
    fn new(attrs: &'a str, emit: &'a mut dyn FnMut(i32, &str)) -> Self {
        let want = if attrs.is_empty() {
            Vec::new()
        } else {
            attrs.split('@').collect()
        };
        Self {
            has: vec![false; want.len()],
            want,
            emit,
        }
    }
    fn domain(&mut self, mut input: &[u8]) -> Result<()> {
        self.has.fill(false);
        let (mut typ, mut value) = (0, "");
        while !input.is_empty() {
            let f = field(&mut input)?;
            match (f.tag, f.wire) {
                (1, WireType::Varint) => typ = f.number as i32,
                (2, WireType::LengthDelimited) => {
                    value = std::str::from_utf8(f.data).map_err(invalid)?
                }
                (3, WireType::LengthDelimited) => {
                    let key = attribute(f.data)?;
                    for (want, has) in self.want.iter().zip(&mut self.has) {
                        *has |= *want == key;
                    }
                }
                _ => {}
            }
        }
        if self.has.iter().all(|v| *v) {
            (self.emit)(typ, value);
        }
        Ok(())
    }
    fn decode(&mut self, mut input: &[u8], more: bool) -> Result<usize> {
        let len = input.len();
        while !input.is_empty() {
            let used = len - input.len();
            let f = match field(&mut input) {
                Ok(f) => f,
                Err(_) if more => return Ok(used),
                Err(e) => return Err(e),
            };
            match (f.tag, f.wire) {
                (1, WireType::LengthDelimited) => {
                    std::str::from_utf8(f.data).map_err(invalid)?;
                }
                (2, WireType::LengthDelimited) => self.domain(f.data)?,
                _ => {}
            }
        }
        Ok(len)
    }
    fn read(&mut self, reader: &mut impl Read, mut remaining: usize) -> Result<()> {
        let mut buf = vec![0; remaining.min(WINDOW)];
        let mut pending = 0;
        while remaining != 0 {
            let end = buf.len().min(remaining);
            reader.read_exact(&mut buf[pending..end])?;
            let used = self.decode(&buf[..end], end < remaining)?;
            if used == 0 {
                // A single field larger than a window. Use the rest of this entry.
                buf.resize(remaining, 0);
                reader.read_exact(&mut buf[end..])?;
                self.decode(&buf, false)?;
                break;
            }
            remaining -= used;
            buf.copy_within(used..end, 0);
            pending = end - used;
        }
        Ok(())
    }
}
pub(crate) fn load_site(
    site: &GeoSiteRule,
    dir: Option<&Path>,
    emit: &mut dyn FnMut(i32, &str),
) -> Result<()> {
    let (mut r, n) = entry(&site.file, &site.code, dir, false)?;
    SiteDecoder::new(&site.attrs, emit)
        .read(&mut r, n)
        .map_err(|error| match error {
            // Go loadSite: read failures are "failed to load code",
            // decode failures are "error unmarshal Site".
            Error::Io(inner) => Error::Message(format!(
                "common/geodata: failed to load code {} from {} > {inner}",
                site.code, site.file
            )),
            other => Error::Message(format!(
                "common/geodata: error unmarshal Site in {}:{} > {}",
                site.file,
                site.code,
                base_text(&other)
            )),
        })
}

#[cfg(test)]
#[path = "geodat_loader_test.rs"]
mod tests;
