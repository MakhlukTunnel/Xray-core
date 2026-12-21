use crate::common::errors::{Error, Result};
use crate::common::platform::platform::{get_asset_location, get_cert_location};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

pub fn file_exists(path: impl AsRef<Path>) -> bool {
    path.as_ref().exists()
}

pub fn read_file(path: impl AsRef<Path>) -> Result<Vec<u8>> {
    fs::read(path.as_ref()).map_err(Error::Io)
}

pub fn open_file(path: impl AsRef<Path>) -> Result<File> {
    File::open(path.as_ref()).map_err(Error::Io)
}

pub fn read_asset(file: &str) -> Result<Vec<u8>> {
    read_file(get_asset_location(file))
}

pub fn open_asset(file: &str) -> Result<File> {
    open_file(get_asset_location(file))
}

/// Mirrors Go filesystem.ResolveAsset: the asset path must stay inside
/// the asset directory (filepath.IsLocal) and name an existing regular
/// file; returns the resolved location.
pub fn resolve_asset(file: &str) -> Result<PathBuf> {
    if !is_local_path(file) || file == "." {
        return Err(Error::Config(
            "asset path must stay in asset directory".into(),
        ));
    }
    let path = get_asset_location(file);
    let info = fs::metadata(&path).map_err(Error::Io)?;
    if !info.is_file() {
        return Err(Error::Config("asset is not a regular file".into()));
    }
    Ok(path)
}

/// ResolveAsset against an explicit asset directory (tests, and the
/// geodata downloader's injected resolver).
#[cfg(test)]
pub(crate) fn resolve_asset_in(dir: &Path, file: &str) -> Result<PathBuf> {
    if !is_local_path(file) || file == "." {
        return Err(Error::Config(
            "asset path must stay in asset directory".into(),
        ));
    }
    let path = dir.join(file);
    let info = fs::metadata(&path).map_err(Error::Io)?;
    if !info.is_file() {
        return Err(Error::Config("asset is not a regular file".into()));
    }
    Ok(path)
}

/// Go filepath.IsLocal: not empty, not absolute, and lexical cleaning
/// never escapes above the starting directory.
fn is_local_path(file: &str) -> bool {
    if file.is_empty() {
        return false;
    }
    let mut depth: i64 = 0;
    for component in Path::new(file).components() {
        match component {
            std::path::Component::Normal(_) => depth += 1,
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return false,
        }
    }
    true
}

pub fn read_cert(file: &str) -> Result<Vec<u8>> {
    let path = PathBuf::from(file);
    if path.is_absolute() {
        return read_file(path);
    }
    read_file(get_cert_location(file))
}

pub fn copy_file(dst: impl AsRef<Path>, src: impl AsRef<Path>) -> Result<u64> {
    fs::copy(src.as_ref(), dst.as_ref()).map_err(Error::Io)
}

pub fn write_file(path: impl AsRef<Path>, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.as_ref().parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent).map_err(Error::Io)?;
    }
    fs::write(path.as_ref(), data).map_err(Error::Io)
}

pub fn read_all_to_bytes<R: Read>(mut reader: R) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).map_err(Error::Io)?;
    Ok(buf)
}

pub fn resolve_lua_file(path: &str) -> Result<PathBuf> {
    use crate::common::platform::platform::{
        CONFIG_LOCATION, EnvFlag, get_conf_dir_path, get_executable_dir,
    };
    let path = Path::new(path);
    if !path
        .file_name()
        .is_some_and(|v| v.to_string_lossy().to_ascii_lowercase().ends_with(".lua"))
    {
        return Err(Error::Config("Lua file extension must be .lua".into()));
    }
    if path.is_absolute() {
        return Ok(path.into());
    }
    for dir in [
        PathBuf::from(get_conf_dir_path()),
        EnvFlag::new(CONFIG_LOCATION).get_value(String::new).into(),
        PathBuf::from("."),
        get_executable_dir(),
    ] {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(path);
        if candidate.try_exists()? {
            return Ok(std::path::absolute(candidate)?);
        }
    }
    Err(std::io::Error::from(std::io::ErrorKind::NotFound).into())
}
