pub fn load_system_roots() -> usize {
    super::tls::system_roots()
        .as_ref()
        .map_or(0, |roots| roots.len())
}

#[cfg(windows)]
pub(super) fn native_roots() -> std::io::Result<std::sync::Arc<rustls::RootCertStore>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs()?);
    Ok(std::sync::Arc::new(roots))
}
