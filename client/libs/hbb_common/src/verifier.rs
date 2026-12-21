use crate::ResultType;
use rustls_pki_types::{ServerName, UnixTime};
use std::sync::Arc;
use tokio_rustls::rustls::{self, client::WebPkiServerVerifier, ClientConfig};
use tokio_rustls::rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    DigitallySignedStruct, Error as TLSError, SignatureScheme,
};

/// Accepts any certificate and any handshake signature. Only for a host the user or a cached
/// decision allowed to be unverified; never for the account API.
///
/// 接受任何证书和握手签名。只用于已被允许不校验的主机，绝不用于账号 API。
// https://github.com/seanmonstar/reqwest/blob/fd61bc93e6f936454ce0b978c6f282f06eee9287/src/tls.rs#L608
#[derive(Debug)]
pub(crate) struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer,
        _intermediates: &[rustls_pki_types::CertificateDer],
        _server_name: &ServerName,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TLSError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TLSError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TLSError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_SHA1_Legacy,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
        ]
    }
}

/// A certificate verifier that tries a primary verifier first,
/// and falls back to a platform verifier if the primary fails.
#[cfg(any(target_os = "android", target_os = "ios"))]
#[derive(Debug)]
struct FallbackPlatformVerifier {
    primary: Arc<dyn ServerCertVerifier>,
    fallback: Arc<dyn ServerCertVerifier>,
}

#[cfg(any(target_os = "android", target_os = "ios"))]
impl FallbackPlatformVerifier {
    fn with_platform_fallback(
        primary: Arc<dyn ServerCertVerifier>,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<Self, TLSError> {
        #[cfg(target_os = "android")]
        if !crate::config::ANDROID_RUSTLS_PLATFORM_VERIFIER_INITIALIZED
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(TLSError::General(
                "rustls-platform-verifier not initialized".to_string(),
            ));
        }
        let fallback = Arc::new(rustls_platform_verifier::Verifier::new(provider)?);
        Ok(Self { primary, fallback })
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
impl ServerCertVerifier for FallbackPlatformVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        intermediates: &[rustls_pki_types::CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TLSError> {
        match self.primary.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            Err(primary_err) => {
                match self.fallback.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                ) {
                    Ok(verified) => Ok(verified),
                    Err(fallback_err) => {
                        log::error!(
                            "Both primary and fallback verifiers failed to verify server certificate, primary error: {:?}, fallback error: {:?}",
                            primary_err,
                            fallback_err
                        );
                        Err(primary_err)
                    }
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TLSError> {
        // Both WebPkiServerVerifier and rustls_platform_verifier use the same signature verification implementation.
        // https://github.com/rustls/rustls/blob/1ee126adb3352a2dcd72420dcd6040351a6ddc1e/rustls/src/webpki/server_verifier.rs#L278
        // https://github.com/rustls/rustls/blob/1ee126adb3352a2dcd72420dcd6040351a6ddc1e/rustls/src/crypto/mod.rs#L17
        // https://github.com/rustls/rustls-platform-verifier/blob/1099f161bfc5e3ac7f90aad88b1bf788e72906cb/rustls-platform-verifier/src/verification/android.rs#L9
        // https://github.com/rustls/rustls-platform-verifier/blob/1099f161bfc5e3ac7f90aad88b1bf788e72906cb/rustls-platform-verifier/src/verification/apple.rs#L6
        self.primary.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TLSError> {
        // Same implementation as verify_tls12_signature.
        self.primary.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // Both WebPkiServerVerifier and rustls_platform_verifier use the same crypto provider,
        // so their supported signature schemes are identical.
        // https://github.com/rustls/rustls/blob/1ee126adb3352a2dcd72420dcd6040351a6ddc1e/rustls/src/webpki/server_verifier.rs#L172C52-L172C85
        // https://github.com/rustls/rustls-platform-verifier/blob/1099f161bfc5e3ac7f90aad88b1bf788e72906cb/rustls-platform-verifier/src/verification/android.rs#L327
        // https://github.com/rustls/rustls-platform-verifier/blob/1099f161bfc5e3ac7f90aad88b1bf788e72906cb/rustls-platform-verifier/src/verification/apple.rs#L304
        self.primary.supported_verify_schemes()
    }
}

/// QRDesk b47 (doc 22): accepts what `inner` accepts, and otherwise a
/// certificate bound to the server key `pk` (see `crate::qrd_tlspin`) whatever
/// name or address was used to reach it. The handshake signature is still
/// checked against the certificate's public key by `inner`, so only the
/// holder of that certificate's private key gets through.
///
/// 先按常规方式校验；不通过时，再看证书是否由服务器密钥 `pk` 签名绑定（见
/// `crate::qrd_tlspin`），此时不看域名。握手签名仍由 `inner` 核对，所以只有持有该
/// 证书私钥的一方才能通过。
#[derive(Debug)]
pub struct KeyBoundVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    pk: Vec<u8>,
}

impl KeyBoundVerifier {
    pub fn new(inner: Arc<dyn ServerCertVerifier>, pk: Vec<u8>) -> Self {
        Self { inner, pk }
    }
}

impl ServerCertVerifier for KeyBoundVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        intermediates: &[rustls_pki_types::CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TLSError> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(v) => Ok(v),
            Err(e) => match crate::qrd_tlspin::verify(end_entity.as_ref(), &self.pk, now.as_secs())
            {
                Ok(_) => Ok(ServerCertVerified::assertion()),
                // An ordinary certificate: report why it failed normally.
                Err(crate::qrd_tlspin::PinError::NoBinding) => Err(e),
                Err(p) => Err(TLSError::General(p.to_string())),
            },
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TLSError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TLSError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// QRDesk b47: the client config for the account API. Trusts `ca_pem` alone
/// when given (an internal build's private CA), else the usual roots (plus
/// the platform verifier on Android/iOS); and, with the server key `pk`, the
/// server's key-bound certificate too.
///
/// 账号 API 的 TLS 配置：给了 `ca_pem`（内部版的私有 CA）就只信任它，否则用常规根证书；有服务器
/// 密钥 `pk` 时，也接受与它绑定的证书。
pub fn api_client_config(ca_pem: &str, pk: Option<Vec<u8>>) -> ResultType<ClientConfig> {
    let builder = rustls::ClientConfig::builder();
    let provider = builder.crypto_provider().clone();
    let inner: Arc<dyn ServerCertVerifier> = if !ca_pem.is_empty() {
        let mut roots = rustls::RootCertStore::empty();
        use rustls_pki_types::pem::PemObject;
        let mut n = 0;
        for c in rustls_pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(c.map_err(|e| anyhow::anyhow!("API CA: {e:?}"))?)?;
            n += 1;
        }
        if n == 0 {
            crate::bail!("the compiled-in API CA holds no certificate");
        }
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .allow_unknown_revocation_status()
            .build()
            .map_err(|e| anyhow::anyhow!(e))?
    } else {
        let webpki = webpki_server_verifier(provider.clone())?;
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            match FallbackPlatformVerifier::with_platform_fallback(webpki.clone(), provider) {
                Ok(f) => Arc::new(f),
                Err(e) => {
                    log::error!("Failed to create fallback verifier: {:?}", e);
                    webpki
                }
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            webpki
        }
    };
    let verifier: Arc<dyn ServerCertVerifier> = match pk {
        Some(pk) if pk.len() == 32 => Arc::new(KeyBoundVerifier::new(inner, pk)),
        _ => inner,
    };
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

fn webpki_server_verifier(
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> ResultType<Arc<WebPkiServerVerifier>> {
    // Load root certificates from both bundled webpki_roots and system-native certificate stores.
    // This approach is consistent with how reqwest and tokio-tungstenite handle root certificates.
    // https://github.com/snapview/tokio-tungstenite/blob/35d110c24c9d030d1608ec964d70c789dfb27452/src/tls.rs#L95
    // https://github.com/seanmonstar/reqwest/blob/b126ca49da7897e5d676639cdbf67a0f6838b586/src/async_impl/client.rs#L643
    let mut root_cert_store = rustls::RootCertStore::empty();
    root_cert_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let rustls_native_certs::CertificateResult { certs, errors, .. } =
        rustls_native_certs::load_native_certs();
    if !errors.is_empty() {
        log::warn!("native root CA certificate loading errors: {errors:?}");
    }
    root_cert_store.add_parsable_certificates(certs);

    // Build verifier using with_root_certificates behavior (WebPkiServerVerifier without CRLs).
    // Both reqwest and tokio-tungstenite use this approach.
    // https://github.com/seanmonstar/reqwest/blob/b126ca49da7897e5d676639cdbf67a0f6838b586/src/async_impl/client.rs#L749
    // https://github.com/snapview/tokio-tungstenite/blob/35d110c24c9d030d1608ec964d70c789dfb27452/src/tls.rs#L127
    // https://github.com/rustls/rustls/blob/1ee126adb3352a2dcd72420dcd6040351a6ddc1e/rustls/src/client/builder.rs#L47
    // with_root_certificates creates a WebPkiServerVerifier without revocation checking:
    // https://github.com/rustls/rustls/blob/1ee126adb3352a2dcd72420dcd6040351a6ddc1e/rustls/src/webpki/server_verifier.rs#L177
    // https://github.com/rustls/rustls/blob/1ee126adb3352a2dcd72420dcd6040351a6ddc1e/rustls/src/webpki/server_verifier.rs#L168
    // Since no CRL is provided (as is the case here), we must explicitly set allow_unknown_revocation_status()
    // to match the behavior of with_root_certificates, which allows unknown revocation status by default.
    // https://github.com/rustls/rustls/blob/1ee126adb3352a2dcd72420dcd6040351a6ddc1e/rustls/src/webpki/server_verifier.rs#L37
    // Note: build() only returns an error if the root certificate store is empty, which won't happen here.
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(root_cert_store),
        provider.clone(),
    )
    .allow_unknown_revocation_status()
    .build()
    .map_err(|e| anyhow::anyhow!(e))?;
    Ok(verifier)
}

pub fn client_config(danger_accept_invalid_cert: bool) -> ResultType<ClientConfig> {
    if danger_accept_invalid_cert {
        client_config_danger()
    } else {
        client_config_safe()
    }
}

pub fn client_config_safe() -> ResultType<ClientConfig> {
    // Use the default builder which uses the default protocol versions and crypto provider.
    // The with_protocol_versions API has been removed in rustls master branch:
    // https://github.com/rustls/rustls/pull/2599
    // This approach is consistent with tokio-tungstenite's usage:
    // https://github.com/snapview/tokio-tungstenite/blob/35d110c24c9d030d1608ec964d70c789dfb27452/src/tls.rs#L126
    let config_builder = rustls::ClientConfig::builder();
    let provider = config_builder.crypto_provider().clone();
    let webpki_verifier = webpki_server_verifier(provider.clone())?;
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        match FallbackPlatformVerifier::with_platform_fallback(webpki_verifier.clone(), provider) {
            Ok(fallback_verifier) => {
                let config = config_builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(fallback_verifier))
                    .with_no_client_auth();
                Ok(config)
            }
            Err(e) => {
                log::error!(
                    "Failed to create fallback verifier: {:?}, use webpki verifier instead",
                    e
                );
                let config = config_builder
                    .with_webpki_verifier(webpki_verifier)
                    .with_no_client_auth();
                Ok(config)
            }
        }
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let config = config_builder
            .with_webpki_verifier(webpki_verifier)
            .with_no_client_auth();
        Ok(config)
    }
}

pub fn client_config_danger() -> ResultType<ClientConfig> {
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    Ok(config)
}

#[cfg(test)]
mod key_bound_tests {
    use super::*;
    use std::convert::TryFrom;

    // Made by QRDeskServer's tls_pinned::generate with a throwaway test key
    // (seed [7; 32]) at unix time 1_800_000_000; valid one year.
    const PK: &str = "6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=";
    const CERT: &str = "MIIBuzCCAWGgAwIBAgIURjtFaZ04nrO10psrYbSZt32x++4wCgYIKoZIzj0EAwIwIzEhMB8GA1UEAwwYUVJEZXNrU2VydmVyIChrZXktYm91bmQpMB4XDTI3MDExNDAwMDAwMFoXDTI4MDExNTAwMDAwMFowIzEhMB8GA1UEAwwYUVJEZXNrU2VydmVyIChrZXktYm91bmQpMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEiPLQPrFFnZl/iNmm1hZVY+5gHLqLPVa+UB90EfVnEmRm8Kjn3XqSdDjIXzpMTDQEAhej7qw6wRR35suxxb77nKNzMHEwFAYDVR0RBA0wC4IJbG9jYWxob3N0MFkGCWmo1MjForGmMQRMUVJEMQAAAABtKwWAr3vuZZ7dtKgSK0wBqWL9DmpuEteHGQJgZf4p2FgO52g9HkDG64Zq91kQn4tHnoVpAEeZD1mMTKlC1q1FKmyOAjAKBggqhkjOPQQDAgNIADBFAiEAwZn6UZbuLO8Bw7wtzdbfTRMyIFUTfL7o4SFjtCpIsJ4CIAFqrO3M2KoE/WCM9EP6HUTq/xNNzeeNfmDrlp9ykU0u";
    const NOW: u64 = 1_800_000_000;

    fn b64(s: &str) -> Vec<u8> {
        crate::base64::Engine::decode(&crate::base64::engine::general_purpose::STANDARD, s).unwrap()
    }

    #[test]
    fn server_made_certificate_verifies() {
        let cert = b64(CERT);
        let pk = b64(PK);
        assert_eq!(
            crate::qrd_tlspin::verify(&cert, &pk, NOW),
            Ok(NOW + 365 * 86400)
        );
        let mut other = pk.clone();
        other[0] ^= 1;
        assert!(crate::qrd_tlspin::verify(&cert, &other, NOW).is_err());
    }

    #[test]
    fn key_bound_verifier_accepts_by_key_for_an_ip_address() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let provider = rustls::ClientConfig::builder().crypto_provider().clone();
        let inner: Arc<dyn ServerCertVerifier> = webpki_server_verifier(provider).unwrap();
        let cert = rustls_pki_types::CertificateDer::from(b64(CERT));
        let name = ServerName::try_from("192.168.1.10").unwrap();
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(NOW));
        // Public roots alone reject it ...
        assert!(inner
            .verify_server_cert(&cert, &[], &name, &[], now)
            .is_err());
        // ... the server's Key accepts it, under any name.
        let v = KeyBoundVerifier::new(inner.clone(), b64(PK));
        assert!(v.verify_server_cert(&cert, &[], &name, &[], now).is_ok());
        let dns = ServerName::try_from("anything.example").unwrap();
        assert!(v.verify_server_cert(&cert, &[], &dns, &[], now).is_ok());
        // A different Key: refused, saying so.
        let mut other = b64(PK);
        other[1] ^= 1;
        let v = KeyBoundVerifier::new(inner.clone(), other);
        let e = v
            .verify_server_cert(&cert, &[], &name, &[], now)
            .unwrap_err();
        assert!(e.to_string().contains("different server key"), "{e}");
        // Past the binding's end: refused.
        let v = KeyBoundVerifier::new(inner, b64(PK));
        let late = UnixTime::since_unix_epoch(std::time::Duration::from_secs(NOW + 400 * 86400));
        assert!(v.verify_server_cert(&cert, &[], &name, &[], late).is_err());
    }

    #[test]
    fn api_client_config_builds() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        assert!(api_client_config("", None).is_ok());
        assert!(api_client_config("", Some(b64(PK))).is_ok());
        assert!(api_client_config(
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            None
        )
        .is_err());
    }
}
