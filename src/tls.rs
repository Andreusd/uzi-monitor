use anyhow::{bail, Context, Result};
use rcgen::{
    date_time_ymd, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    Ia5String, KeyPair, KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use std::fs::{self, File};
use std::io::BufReader;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::info;

pub fn tls_dir() -> PathBuf {
    crate::config::Config::config_dir().join("tls")
}

pub fn local_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("HOSTNAME")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| "localhost".to_string())
}

/// Detects the machine's primary IPv4 LAN address without sending packets.
pub fn detect_lan_ip() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.168.0.1:80")
        .or_else(|_| sock.connect("10.0.0.1:80"))
        .or_else(|_| sock.connect("1.1.1.1:80"))
        .ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() => Some(v4.to_string()),
        _ => None,
    }
}

pub fn load_or_generate_tls_config() -> Result<Arc<ServerConfig>> {
    let dir = tls_dir();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");

    if !cert_path.exists() || !key_path.exists() {
        generate_self_signed(&dir, &cert_path, &key_path)?;
    }

    load_tls_config_from_files(&cert_path, &key_path)
}

fn load_tls_config_from_files(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;

    let cfg =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .context("Failed to select TLS protocol versions")?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("Failed to initialize rustls ServerConfig")?;

    Ok(Arc::new(cfg))
}

fn generate_self_signed(dir: &Path, cert_path: &Path, key_path: &Path) -> Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("Failed to create TLS directory {}", dir.display()))?;

    let lan_ip = detect_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());
    let hostname = local_hostname();

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "UziMonitor LAN HTTPS");
    params.distinguished_name = dn;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_735_689_600);
    let current_year = 1970 + (now_secs / 31_557_600) as i32;
    params.not_before = date_time_ymd(current_year - 1, 1, 1);
    params.not_after = date_time_ymd(current_year + 9, 12, 31);

    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let mut san_labels = Vec::new();
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    san_labels.push("IP:127.0.0.1".to_string());

    if let Ok(dns) = Ia5String::try_from("localhost".to_string()) {
        params.subject_alt_names.push(SanType::DnsName(dns));
        san_labels.push("DNS:localhost".to_string());
    }

    if lan_ip != "127.0.0.1" {
        if let Ok(ip) = lan_ip.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
            san_labels.push(format!("IP:{lan_ip}"));
        }
    }

    if !hostname.is_empty() && !hostname.eq_ignore_ascii_case("localhost") {
        let host_lower = hostname.to_ascii_lowercase();
        if let Ok(dns) = Ia5String::try_from(host_lower.clone()) {
            params.subject_alt_names.push(SanType::DnsName(dns));
            san_labels.push(format!("DNS:{host_lower}"));
        }
        let local_name = format!("{host_lower}.local");
        if let Ok(dns) = Ia5String::try_from(local_name.clone()) {
            params.subject_alt_names.push(SanType::DnsName(dns));
            san_labels.push(format!("DNS:{local_name}"));
        }
    }

    info!(
        "Generating local ECDSA P-256 TLS certificate in {} (SANs: {})",
        dir.display(),
        san_labels.join(", ")
    );

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .context("Failed to generate ECDSA P-256 key pair")?;
    let cert = params
        .self_signed(&key_pair)
        .context("Failed to self-sign local TLS certificate")?;

    fs::write(key_path, key_pair.serialize_pem())
        .with_context(|| format!("Failed to write private key {}", key_path.display()))?;
    fs::write(cert_path, cert.pem())
        .with_context(|| format!("Failed to write certificate {}", cert_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let f = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    let mut reader = BufReader::new(f);
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("Failed to parse PEM certs in {}", path.display()))?;
    if certs.is_empty() {
        bail!("No certificates found in {}", path.display());
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let f = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    let mut reader = BufReader::new(f);
    rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("Failed to parse private key in {}", path.display()))?
        .ok_or_else(|| anyhow::anyhow!("No private key found in {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_loads_ecdsa_p256_tls_cert() {
        let dir = std::env::temp_dir().join(format!(
            "uzimonitor_tls_test_{}",
            std::process::id()
        ));
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");

        generate_self_signed(&dir, &cert_path, &key_path).expect("generate self-signed cert");
        let _cfg = load_tls_config_from_files(&cert_path, &key_path)
            .expect("load generated cert into rustls ServerConfig");

        let _ = fs::remove_file(&cert_path);
        let _ = fs::remove_file(&key_path);
        let _ = fs::remove_dir(&dir);
    }
}
