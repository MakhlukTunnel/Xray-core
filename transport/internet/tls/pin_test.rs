#[cfg(test)]
mod tests {
    use super::super::pin::{
        generate_cert_hash, generate_cert_hash_hex, verify_peer_cert, verify_peer_cert_hex,
    };
    use crate::common::base64::Engine;

    const SINGLE_CERT_BASE64: &str = concat!(
        "MIINWzCCC0OgAwIBAgITMwK6ajqdrV0tahuIrQAAArpqOjANBgkqhkiG9w0BAQwF",
        "ADBdMQswCQYDVQQGEwJVUzEeMBwGA1UEChMVTWljcm9zb2Z0IENvcnBvcmF0aW9u",
        "MS4wLAYDVQQDEyVNaWNyb3NvZnQgQXp1cmUgUlNBIFRMUyBJc3N1aW5nIENBIDA0",
        "MB4XDTI1MDkwOTEwMzE1NloXDTI2MDMwODEwMzE1NlowYzELMAkGA1UEBhMCVVMx",
        "CzAJBgNVBAgTAldBMRAwDgYDVQQHEwdSZWRtb25kMR4wHAYDVQQKExVNaWNyb3Nv",
        "ZnQgQ29ycG9yYXRpb24xFTATBgNVBAMTDHd3dy5iaW5nLmNvbTCCASIwDQYJKoZI",
        "hvcNAQEBBQADggEPADCCAQoCggEBAMBflymLifrVkjp8K4/XrHSt+/xDrrZIJyTI",
        "JOhIGZJZ88sNjo4OChQWV8O3CTQwrbKJDd6KjZFFc6BPKpEJZ891w2zkymMbE7wh",
        "vQVviSCIVCO+49pLrEvfh5ZvdbXhtNzm/ZRvkoI8h4ZKPBRNmX5sGpSQ9p0loJBj",
        "Jk1HbzLv0vRk5bLb/J6x7YexaAu86C9TjqnC4irO+AZZNI/0S70ZHxX+ETZVV0EX",
        "QU8UmqV68e4YhAQwiLYdAQw125n2hGWoLokQSZTyEiIIoubB00pE5zf0Qaq6Q4s8",
        "Go5Ukw1A4HjWMisHVKq369pgI8VDZtMzOhS+O0DEQZLwOFETZxECAwEAAaOCCQww",
        "ggkIMIIBgAYKKwYBBAHWeQIEAgSCAXAEggFsAWoAdgCWl2S/VViXrfdDh2g3CEJ3",
        "6fA61fak8zZuRqQ/D8qpxgAAAZkuEXLdAAAEAwBHMEUCIBLzX4AJgVJdQshSMBLS",
        "hBMQX8zgRm2U3IXjLk37JM3QAiEAkVrmCFx0+BM3NOoCAXBU1WzVuniPxJP3Ysbd",
        "OO3dkEAAdwBkEcRspBLsp4kcogIuALyrTygH1B41J6vq/tUDyX3N8AAAAZkuEXKd",
        "AAAEAwBIMEYCIQCCO1ys+tlI8Fhp4J/Dqk3VVtSi408Nuw8T6YciDL6LPgIhAPjp",
        "fm/gMkASgNimNuMFH8oiJbqeQ/yo2zQfub894iMuAHcAVmzVo3a+g9/jQrZ1xJwj",
        "JJinabrDgsurSaOHfZqzLQEAAAGZLhFy2QAABAMASDBGAiEA/93O6XiiYhfeANHh",
        "0n2nJyVvFAc6sBNT2S7WOR28vR0CIQC7i+leDRRIeY2BYJwaRlAqHlSyU4DZu5IG",
        "caxiWFeavzAnBgkrBgEEAYI3FQoEGjAYMAoGCCsGAQUFBwMCMAoGCCsGAQUFBwMB",
        "MDwGCSsGAQQBgjcVBwQvMC0GJSsGAQQBgjcVCIe91xuB5+tGgoGdLo7QDIfw2h1d",
        "gqvnMIft8R8CAWQCAS0wgbQGCCsGAQUFBwEBBIGnMIGkMHMGCCsGAQUFBzAChmdo",
        "dHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20vcGtpb3BzL2NlcnRzL01pY3Jvc29mdCUy",
        "MEF6dXJlJTIwUlNBJTIwVExTJTIwSXNzdWluZyUyMENBJTIwMDQlMjAtJTIweHNp",
        "Z24uY3J0MC0GCCsGAQUFBzABhiFodHRwOi8vb25lb2NzcC5taWNyb3NvZnQuY29t",
        "L29jc3AwHQYDVR0OBBYEFAsWImxddBew8yEv3yGDsmy90FzPMA4GA1UdDwEB/wQE",
        "AwIFoDCCBREGA1UdEQSCBQgwggUEghMqLnBsYXRmb3JtLmJpbmcuY29tggoqLmJp",
        "bmcuY29tgghiaW5nLmNvbYIWaWVvbmxpbmUubWljcm9zb2Z0LmNvbYITKi53aW5k",
        "b3dzc2VhcmNoLmNvbYIZY24uaWVvbmxpbmUubWljcm9zb2Z0LmNvbYIRKi5vcmln",
        "aW4uYmluZy5jb22CDSoubW0uYmluZy5uZXSCDiouYXBpLmJpbmcuY29tgg0qLmNu",
        "LmJpbmcubmV0gg0qLmNuLmJpbmcuY29tghBzc2wtYXBpLmJpbmcuY29tghBzc2wt",
        "YXBpLmJpbmcubmV0gg4qLmFwaS5iaW5nLm5ldIIOKi5iaW5nYXBpcy5jb22CD2Jp",
        "bmdzYW5kYm94LmNvbYIWZmVlZGJhY2subWljcm9zb2Z0LmNvbYIbaW5zZXJ0bWVk",
        "aWEuYmluZy5vZmZpY2UubmV0gg5yLmJhdC5iaW5nLmNvbYIQKi5yLmJhdC5iaW5n",
        "LmNvbYIPKi5kaWN0LmJpbmcuY29tgg4qLnNzbC5iaW5nLmNvbYIQKi5hcHBleC5i",
        "aW5nLmNvbYIWKi5wbGF0Zm9ybS5jbi5iaW5nLmNvbYINd3AubS5iaW5nLmNvbYIM",
        "Ki5tLmJpbmcuY29tgg9nbG9iYWwuYmluZy5jb22CEXdpbmRvd3NzZWFyY2guY29t",
        "gg5zZWFyY2gubXNuLmNvbYIRKi5iaW5nc2FuZGJveC5jb22CGSouYXBpLnRpbGVz",
        "LmRpdHUubGl2ZS5jb22CGCoudDAudGlsZXMuZGl0dS5saXZlLmNvbYIYKi50MS50",
        "aWxlcy5kaXR1LmxpdmUuY29tghgqLnQyLnRpbGVzLmRpdHUubGl2ZS5jb22CGCou",
        "dDMudGlsZXMuZGl0dS5saXZlLmNvbYILM2QubGl2ZS5jb22CE2FwaS5zZWFyY2gu",
        "bGl2ZS5jb22CFGJldGEuc2VhcmNoLmxpdmUuY29tghVjbndlYi5zZWFyY2gubGl2",
        "ZS5jb22CDWRpdHUubGl2ZS5jb22CEWZhcmVjYXN0LmxpdmUuY29tgg5pbWFnZS5s",
        "aXZlLmNvbYIPaW1hZ2VzLmxpdmUuY29tghFsb2NhbC5saXZlLmNvbS5hdYIUbG9j",
        "YWxzZWFyY2gubGl2ZS5jb22CFGxzNGQuc2VhcmNoLmxpdmUuY29tgg1tYWlsLmxp",
        "dmUuY29tghFtYXBpbmRpYS5saXZlLmNvbYIObG9jYWwubGl2ZS5jb22CDW1hcHMu",
        "bGl2ZS5jb22CEG1hcHMubGl2ZS5jb20uYXWCD21pbmRpYS5saXZlLmNvbYINbmV3",
        "cy5saXZlLmNvbYIcb3JpZ2luLmNud2ViLnNlYXJjaC5saXZlLmNvbYIWcHJldmll",
        "dy5sb2NhbC5saXZlLmNvbYIPc2VhcmNoLmxpdmUuY29tghJ0ZXN0Lm1hcHMubGl2",
        "ZS5jb22CDnZpZGVvLmxpdmUuY29tgg92aWRlb3MubGl2ZS5jb22CFXZpcnR1YWxl",
        "YXJ0aC5saXZlLmNvbYIMd2FwLmxpdmUuY29tghJ3ZWJtYXN0ZXIubGl2ZS5jb22C",
        "FXd3dy5sb2NhbC5saXZlLmNvbS5hdYIUd3d3Lm1hcHMubGl2ZS5jb20uYXWCE3dl",
        "Ym1hc3RlcnMubGl2ZS5jb22CGGVjbi5kZXYudmlydHVhbGVhcnRoLm5ldIIMd3d3",
        "LmJpbmcuY29tMAwGA1UdEwEB/wQCMAAwagYDVR0fBGMwYTBfoF2gW4ZZaHR0cDov",
        "L3d3dy5taWNyb3NvZnQuY29tL3BraW9wcy9jcmwvTWljcm9zb2Z0JTIwQXp1cmUl",
        "MjBSU0ElMjBUTFMlMjBJc3N1aW5nJTIwQ0ElMjAwNC5jcmwwZgYDVR0gBF8wXTBR",
        "BgwrBgEEAYI3TIN9AQEwQTA/BggrBgEFBQcCARYzaHR0cDovL3d3dy5taWNyb3Nv",
        "ZnQuY29tL3BraW9wcy9Eb2NzL1JlcG9zaXRvcnkuaHRtMAgGBmeBDAECAjAfBgNV",
        "HSMEGDAWgBQ7cNFT6XYlnWCoymYPxpuub1QWajAdBgNVHSUEFjAUBggrBgEFBQcD",
        "AgYIKwYBBQUHAwEwDQYJKoZIhvcNAQEMBQADggIBAEQCoppNllgoHtfLJt2m7cVL",
        "AILYFxJdi9qc4LUBfaQEdUwAfsC1pSk5YFB0aGcmVFKMvMMOeENOrWgNJVTLYI05",
        "8mu6XmbiqUeIu1Rlye/yNirYm33Js2f3VXYp6HSzisF5cWq4QwYqA6XIMfDl61/y",
        "IXVb5l5eTfproM2grn3RcVVbk5DuEUfyDPzYYNm8elxzac4RrbkDif/b+tVFxmrJ",
        "CUx1o3VLiVVzbIFCDc5r6pPArm1EdgseJ7pRdXzg6flwA0INRpeLCpjtvkHeZCh7",
        "GS2JUBhFv7M+lneJljNU/trTkYiho+ZRW9AgLcN73c4+1wHttPHk+w19m5Ge182V",
        "HzCQdO27IGovKN8jkprGafGxYhyCn4KdSYbRrG7fjkckzpJrjCpF2/bJJ+o4Zi9P",
        "rJIKHzY5lIMXcD7wwwT2WwlKXoTDrgm4QKN18V+kZaoOILdKyMlEww4jPFUqk6j1",
        "0Qeod55F5h4tCq2lmwDIa/jyWTGgqTr4UESqj46NB5+JkGYl0O1PPbS1nUm9sN1l",
        "hkY45iskXVXqLl6AVVcXyxMTefD43M81tFVuJJgpdD/BaMaXAuBdNDfTQcJwhP99",
        "uI6HqHFD3iEct8fBkYfQiwH2e1eu9OwgujiWHsutyK8VvzVB3/YnhQ/TzciRjPqz",
        "7ykUutQNUALq8dQwoTnK"
    );

    #[test]
    fn test_calculate_cert_hash_bing() {
        let der = crate::common::base64::engine::general_purpose::STANDARD
            .decode(SINGLE_CERT_BASE64)
            .expect("valid base64 DER");
        let hash = generate_cert_hash(&der);
        let hex_hash = generate_cert_hash_hex(&der);
        assert_eq!(
            hex_hash,
            "ae243d668ec9c7f74a0dcd1ad21c6676b4efe30c39728934b362093af886bf77"
        );
        let expected_bytes = crate::common::hex::decode(
            "ae243d668ec9c7f74a0dcd1ad21c6676b4efe30c39728934b362093af886bf77",
        )
        .unwrap();
        assert_eq!(hash.as_slice(), expected_bytes.as_slice());
    }

    #[test]
    fn test_verify_peer_cert_logic() {
        let cert1 = b"dummy certificate 1";
        let cert2 = b"dummy certificate 2";
        let hash1 = generate_cert_hash(cert1);
        let hash2 = generate_cert_hash(cert2);

        assert!(verify_peer_cert(&[cert1], &[hash1]));

        assert!(verify_peer_cert(&[cert1, cert2], &[hash2]));

        let mut bad_hash = hash1;
        bad_hash[0] ^= 0xff;
        assert!(!verify_peer_cert(&[cert1], &[bad_hash]));

        let hex1 = generate_cert_hash_hex(cert1);
        assert!(verify_peer_cert_hex(&[cert1], &[hex1]));
        assert!(!verify_peer_cert_hex(&[cert1], &["00112233".to_string()]));
    }
}

#[cfg(test)]
mod verification {
    use super::super::pin::{PeerVerifier, generate_cert_hash};
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
    use rustls::{
        RootCertStore,
        client::danger::ServerCertVerifier,
        pki_types::{CertificateDer, ServerName, UnixTime},
    };
    use std::sync::Arc;

    fn issue(ca_name: &str) -> (CertificateDer<'static>, CertificateDer<'static>) {
        issue_with(ca_name, |_| {})
    }

    fn issue_with(
        ca_name: &str,
        customize: fn(&mut CertificateParams),
    ) -> (CertificateDer<'static>, CertificateDer<'static>) {
        let mut root = CertificateParams::default();
        root.distinguished_name = DistinguishedName::new();
        root.distinguished_name.push(DnType::CommonName, ca_name);
        root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        customize(&mut root);
        let key = KeyPair::generate().unwrap();
        let ca = root.self_signed(&key).unwrap();
        let issuer = rcgen::Issuer::from_params(&root, &key);
        let leaf = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])
            .unwrap()
            .signed_by(&KeyPair::generate().unwrap(), &issuer)
            .unwrap();
        (leaf.der().clone(), ca.der().clone())
    }

    fn verifier(cert: &CertificateDer<'_>) -> PeerVerifier {
        PeerVerifier {
            roots: Arc::new(RootCertStore::empty()),
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
            pins: vec![generate_cert_hash(cert)],
            names: None,
        }
    }

    fn accepted(
        verifier: &PeerVerifier,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &str,
    ) -> bool {
        verifier
            .verify_server_cert(
                leaf,
                chain,
                &ServerName::try_from(name).unwrap(),
                &[],
                UnixTime::now(),
            )
            .is_ok()
    }

    #[test]
    fn leaf_pin_takes_priority_only_after_parsing_the_whole_chain() {
        let (leaf, ca) = issue("root");
        let mut v = verifier(&leaf);
        v.names = Some(vec!["wrong.invalid".into()]);
        assert!(accepted(&v, &leaf, &[], "wrong.invalid"));
        let mut trailing = ca.to_vec();
        trailing.push(0);
        assert!(!accepted(&v, &leaf, &[trailing.into()], "localhost"));
        let malformed = CertificateDer::from(vec![1, 2, 3]);
        assert!(!accepted(
            &verifier(&malformed),
            &malformed,
            &[],
            "localhost"
        ));
        v.pins[0][0] ^= 1;
        assert!(!accepted(&v, &leaf, &[], "localhost"));
    }

    #[test]
    fn ca_pin_requires_a_valid_chain_and_verified_name() {
        let (leaf, ca) = issue("root");
        let mut v = verifier(&ca);
        let chain = &[ca];
        assert!(accepted(&v, &leaf, chain, "localhost"));
        assert!(!accepted(&v, &leaf, &[], "localhost"));
        assert!(!accepted(&v, &leaf, chain, "wrong.invalid"));
        v.names = Some(vec!["no.test".into(), "127.0.0.1".into()]);
        assert!(accepted(&v, &leaf, chain, "wrong.invalid"));
        v.names.as_mut().unwrap().pop();
        assert!(!accepted(&v, &leaf, chain, "localhost"));
        v.names = None;
        v.pins[0][0] ^= 1;
        assert!(!accepted(&v, &leaf, chain, "localhost"));
    }

    #[test]
    fn unrelated_pinned_authority_cannot_extend_the_existing_roots() {
        let (leaf, ca) = issue("trusted");
        let (other_leaf, other_ca) = issue("unrelated");
        let mut v = verifier(&other_ca);
        Arc::make_mut(&mut v.roots).add(ca.clone()).unwrap();
        assert!(!accepted(&v, &leaf, &[ca, other_ca], "localhost"));
        v.pins = vec![generate_cert_hash(&other_leaf)];
        assert!(!accepted(&v, &leaf, &[other_leaf], "localhost"));
        v.pins.clear();
        v.names = Some(vec!["localhost".into()]);
        assert!(accepted(&v, &leaf, &[], "wrong.invalid"));
    }

    #[test]
    fn pinned_authorities_require_current_validity_and_server_signing_usage() {
        use rcgen::{ExtendedKeyUsagePurpose, KeyUsagePurpose, date_time_ymd};
        let invalid: [fn(&mut CertificateParams); 4] = [
            |root| root.not_before = date_time_ymd(3000, 1, 1),
            |root| root.not_after = date_time_ymd(2001, 1, 1),
            |root| root.key_usages = vec![KeyUsagePurpose::DigitalSignature],
            |root| root.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth],
        ];
        for change in invalid {
            let (leaf, ca) = issue_with("root", change);
            let mut v = verifier(&ca);
            let chain = &[ca];
            assert!(!accepted(&v, &leaf, chain, "localhost"));
            v.pins.push(generate_cert_hash(&leaf));
            assert!(accepted(&v, &leaf, chain, "localhost"));
        }
        let (leaf, ca) = issue_with("root", |root| {
            root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            root.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        });
        assert!(accepted(&verifier(&ca), &leaf, &[ca], "localhost"));
    }

    #[test]
    fn mitm_names_are_scoped_and_never_fall_back_to_sni() {
        let (leaf, ca) = issue("root");
        let mut v = verifier(&ca);
        let chain = &[ca];
        v.names = Some(vec!["FromMITM".into()]);
        assert!(accepted(
            &v.for_session("localhost"),
            &leaf,
            chain,
            "wrong.invalid"
        ));
        assert!(!accepted(&v.for_session(""), &leaf, chain, "localhost"));
        assert!(!accepted(
            &v.for_session("api.localhost"),
            &leaf,
            chain,
            "localhost"
        ));
        v.names = Some(vec!["localhost".into(), "fromMitm".into()]);
        assert!(accepted(&v.for_session(""), &leaf, chain, "wrong.invalid"));
        assert_eq!(
            v.for_session("a.b.c.test").names.unwrap(),
            ["c.test", "b.c.test", "a.b.c.test", "localhost"]
        );
    }
}
