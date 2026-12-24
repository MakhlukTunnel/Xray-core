#[cfg(not(windows))]
use rustls::RootCertStore;
#[cfg(not(windows))]
use std::sync::Arc;

pub fn load_system_roots() -> usize {
    super::tls::system_roots()
        .as_ref()
        .map_or(0, |roots| roots.len())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn native_roots() -> std::io::Result<Arc<RootCertStore>> {
    use std::{env, path::PathBuf};
    // Go crypto/x509 replaces the file and directory lists independently.
    let mut files: Vec<_> = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/tls/cacert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();
    let mut dirs = vec![
        PathBuf::from("/etc/ssl/certs"),
        PathBuf::from("/etc/pki/tls/certs"),
    ];
    if cfg!(target_os = "android") {
        dirs.push("/system/etc/security/cacerts".into());
        dirs.push("/data/misc/keychain/certs-added".into());
    }
    if let Some(file) = env::var_os("SSL_CERT_FILE").filter(|p| !p.is_empty()) {
        files = vec![file.into()];
    }
    if let Some(paths) = env::var_os("SSL_CERT_DIR").filter(|p| !p.is_empty()) {
        dirs = env::split_paths(&paths).collect();
    }
    disk_roots(&files, &dirs)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn disk_roots(
    files: &[std::path::PathBuf],
    dirs: &[std::path::PathBuf],
) -> std::io::Result<Arc<RootCertStore>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    use std::{collections::HashSet, fs, io};
    let mut certs = HashSet::new();
    let mut first_error = None;
    let mut remember = |err: io::Error| {
        if err.kind() != io::ErrorKind::NotFound {
            first_error.get_or_insert(err);
        }
    };
    let mut append = |pem: &[u8]| {
        certs.extend(CertificateDer::pem_slice_iter(pem).flatten());
    };
    for file in files {
        match fs::read(file) {
            Ok(data) => {
                append(&data);
                break;
            }
            Err(err) => remember(err),
        }
    }
    for dir in dirs {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) => {
                remember(err);
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|ty| ty.is_symlink())
                && fs::read_link(&path).is_ok_and(|target| {
                    target
                        .parent()
                        .is_some_and(|parent| parent.as_os_str().is_empty())
                })
            {
                continue;
            }
            if path.is_file()
                && let Ok(data) = fs::read(path)
            {
                append(&data);
            }
        }
    }
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(certs);
    if roots.is_empty()
        && let Some(error) = first_error
    {
        return Err(error);
    }
    Ok(Arc::new(roots))
}

#[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
pub(super) fn native_roots() -> std::io::Result<Arc<RootCertStore>> {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs()?);
    Ok(Arc::new(roots))
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[test]
fn disk_roots_read_first_bundle_and_all_directories_once() {
    use std::{fs, os::unix::fs::symlink, path::PathBuf};
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let path =
        std::env::temp_dir().join(format!("xray-ca-{}", crate::common::uuid::Uuid::new_v4()));
    fs::create_dir(&path).unwrap();
    let _cleanup = Temp(path.clone());
    let cert = || {
        rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .unwrap()
            .cert
            .pem()
    };
    let duplicate = cert();
    let bundle = path.join("bundle");
    let ignored = path.join("ignored");
    fs::write(&bundle, format!("{duplicate}{}", cert())).unwrap();
    fs::write(&ignored, cert()).unwrap();
    let dirs = [path.join("one"), path.join("two")];
    for dir in &dirs {
        fs::create_dir(dir).unwrap();
        fs::write(dir.join("root"), cert()).unwrap();
        symlink("root", dir.join("alias")).unwrap();
        fs::write(dir.join("shared"), &duplicate).unwrap();
    }
    assert_eq!(
        disk_roots(
            &[path.join("missing"), bundle.clone(), ignored.clone()],
            &dirs
        )
        .unwrap()
        .len(),
        4
    );
    fs::write(&bundle, "no certs").unwrap();
    assert!(disk_roots(&[bundle, ignored], &[]).unwrap().is_empty());
    assert!(disk_roots(&[], &[path.join("missing")]).unwrap().is_empty());
    assert!(disk_roots(&[path], &[]).is_err());
}
