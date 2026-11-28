use base64::Engine;
use der::{Decode, Encode};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use url::Url;
use x509_cert::Certificate;

/// Extract and validate SHA-256 certificate fingerprints from a share link.
pub fn parse_pins(uri: &str) -> Result<Vec<String>, String> {
    if !uri.contains("://") {
        return Ok(Vec::new());
    }
    let url = match Url::parse(uri) {
        Ok(url) => url,
        Err(_) => return Ok(Vec::new()),
    };
    let query: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    let value = query
        .iter()
        .find(|(key, _)| matches!(key.as_str(), "pcs" | "pinnedPeerCertSha256" | "pinSHA256"))
        .map(|(_, value)| value.clone());

    let Some(value) = value else {
        return Ok(Vec::new());
    };

    let mut pins = Vec::new();
    for pin in value.split(',') {
        let hex = pin.replace(':', "").trim().to_lowercase();
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(
                "Certificate fingerprint must contain exactly 64 hexadecimal characters.".into(),
            );
        }
        pins.push(hex);
    }
    Ok(pins)
}

#[derive(Debug, Clone)]
struct CaptureVerifier {
    chain: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl ServerCertVerifier for CaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut chain = self
            .chain
            .lock()
            .map_err(|_| rustls::Error::General("Certificate chain lock failed.".into()))?;
        chain.clear();
        chain.push(end_entity.as_ref().to_vec());
        for certificate in intermediates {
            chain.push(certificate.as_ref().to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Fetch the peer certificate chain, match the exact SHA-256 pin from the
/// profile, and return the SPKI SHA-256 value expected by sing-box.
pub async fn verify_pinned_certificate(
    server: &str,
    port: u16,
    server_name: &str,
    pins: &[String],
) -> Result<String, String> {
    let verifier = CaptureVerifier {
        chain: Arc::new(Mutex::new(Vec::new())),
    };
    let provider = rustls::crypto::ring::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier.clone()))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));

    let name = if let Ok(ip) = server_name.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(server_name.to_string())
            .map_err(|_| "The server name is not a valid TLS name.".to_string())?
    };
    let tcp = tokio::time::timeout(
        Duration::from_secs(8),
        tokio::net::TcpStream::connect((server, port)),
    )
    .await
    .map_err(|_| "Timed out while verifying the server certificate fingerprint.".to_string())?
    .map_err(|e| e.to_string())?;
    tokio::time::timeout(Duration::from_secs(8), connector.connect(name, tcp))
        .await
        .map_err(|_| "Timed out while verifying the server certificate fingerprint.".to_string())?
        .map_err(|e| e.to_string())?;

    let chain = verifier
        .chain
        .lock()
        .map_err(|_| "Certificate chain lock failed.".to_string())?
        .clone();
    let matched = chain.iter().find(|certificate| {
        let digest = hex::encode(Sha256::digest(certificate));
        pins.iter().any(|pin| pin == &digest)
    });
    let Some(certificate) = matched else {
        return Err(
            "The server certificate does not match the fingerprint in this profile. Connection stopped."
                .into(),
        );
    };

    let certificate = Certificate::from_der(certificate)
        .map_err(|_| "The server certificate could not be parsed.".to_string())?;
    let spki = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| "The server public key could not be encoded.".to_string())?;
    Ok(base64::engine::general_purpose::STANDARD.encode(Sha256::digest(spki)))
}
