use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SsrfError {
    #[error("blocked non-public IP address {ip} ({reason})")]
    BlockedIp { ip: IpAddr, reason: &'static str },
    #[error("DNS resolution failed for {host}:{port}: {detail}")]
    DnsFailed {
        host: String,
        port: u16,
        detail: String,
    },
    #[error("DNS resolution returned no addresses for {host}:{port}")]
    NoAddresses { host: String, port: u16 },
}

/// Validates an IPv4 address against SSRF / RFC1918 / loopback / CGNAT / link-local /
/// cloud metadata / multicast / reserved ranges.
pub fn validate_ipv4(ip: Ipv4Addr, allow_loopback_for_tests: bool) -> Result<(), SsrfError> {
    let octets = ip.octets();

    // 127.0.0.0/8 loopback
    if octets[0] == 127 {
        if allow_loopback_for_tests {
            return Ok(());
        }
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V4(ip),
            reason: "IPv4 loopback (127.0.0.0/8)",
        });
    }

    // 0.0.0.0/8 current network / unspecified
    if octets[0] == 0 {
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V4(ip),
            reason: "IPv4 unspecified/current network (0.0.0.0/8)",
        });
    }

    // 10.0.0.0/8 RFC1918
    if octets[0] == 10 {
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V4(ip),
            reason: "RFC1918 private range (10.0.0.0/8)",
        });
    }

    // 100.64.0.0/10 CGNAT / shared address space (Tailscale, ISP CGNAT)
    if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V4(ip),
            reason: "CGNAT / shared address space (100.64.0.0/10)",
        });
    }

    // 169.254.0.0/16 link-local & cloud metadata (AWS/GCP/Azure 169.254.169.254)
    if octets[0] == 169 && octets[1] == 254 {
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V4(ip),
            reason: "link-local / cloud metadata (169.254.0.0/16)",
        });
    }

    // 172.16.0.0/12 RFC1918
    if octets[0] == 172 && (16..=31).contains(&octets[1]) {
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V4(ip),
            reason: "RFC1918 private range (172.16.0.0/12)",
        });
    }

    // 192.0.0.0/24 IETF protocol assignments
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V4(ip),
            reason: "IETF protocol range (192.0.0.0/24)",
        });
    }

    // 192.168.0.0/16 RFC1918
    if octets[0] == 192 && octets[1] == 168 {
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V4(ip),
            reason: "RFC1918 private range (192.168.0.0/16)",
        });
    }

    // 198.18.0.0/15 benchmarking
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V4(ip),
            reason: "benchmarking range (198.18.0.0/15)",
        });
    }

    // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved/broadcast
    if octets[0] >= 224 {
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V4(ip),
            reason: "multicast or reserved IPv4 range (224.0.0.0+)",
        });
    }

    Ok(())
}

/// Validates an IPv6 address including loopback, ULA, link-local, multicast,
/// IPv4-mapped IPv6 (`::ffff:0:0/96`), and NAT64 (`64:ff9b::/96`).
pub fn validate_ipv6(ip: Ipv6Addr, allow_loopback_for_tests: bool) -> Result<(), SsrfError> {
    if ip.is_loopback() {
        if allow_loopback_for_tests {
            return Ok(());
        }
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V6(ip),
            reason: "IPv6 loopback (::1)",
        });
    }

    if ip.is_unspecified() {
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V6(ip),
            reason: "IPv6 unspecified (::)",
        });
    }

    if ip.is_multicast() {
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V6(ip),
            reason: "IPv6 multicast (ff00::/8)",
        });
    }

    let segments = ip.segments();

    // Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d)
    if let Some(v4) = ip.to_ipv4_mapped() {
        return validate_ipv4(v4, allow_loopback_for_tests).map_err(|e| match e {
            SsrfError::BlockedIp { reason, .. } => SsrfError::BlockedIp {
                ip: IpAddr::V6(ip),
                reason,
            },
            other => other,
        });
    }

    // Unwrap NAT64 well-known prefix (64:ff9b::/96)
    if segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
    {
        let v4 = Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            (segments[6] & 0xff) as u8,
            (segments[7] >> 8) as u8,
            (segments[7] & 0xff) as u8,
        );
        return validate_ipv4(v4, allow_loopback_for_tests).map_err(|e| match e {
            SsrfError::BlockedIp { reason, .. } => SsrfError::BlockedIp {
                ip: IpAddr::V6(ip),
                reason,
            },
            other => other,
        });
    }

    // fc00::/7 Unique Local Address (ULA)
    if (segments[0] & 0xfe00) == 0xfc00 {
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V6(ip),
            reason: "IPv6 ULA private range (fc00::/7)",
        });
    }

    // fe80::/10 link-local
    if (segments[0] & 0xffc0) == 0xfe80 {
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V6(ip),
            reason: "IPv6 link-local (fe80::/10)",
        });
    }

    // fec0::/10 deprecated site-local
    if (segments[0] & 0xffc0) == 0xfec0 {
        return Err(SsrfError::BlockedIp {
            ip: IpAddr::V6(ip),
            reason: "IPv6 site-local (fec0::/10)",
        });
    }

    Ok(())
}

pub fn validate_ip(ip: IpAddr, allow_loopback_for_tests: bool) -> Result<(), SsrfError> {
    match ip {
        IpAddr::V4(v4) => validate_ipv4(v4, allow_loopback_for_tests),
        IpAddr::V6(v6) => validate_ipv6(v6, allow_loopback_for_tests),
    }
}

/// Resolves DNS ONCE, validates EVERY returned address against anti-SSRF rules
/// (preventing mixed-record DNS rebinding), and returns a single pinned `SocketAddr`
/// to dial directly without re-resolving.
pub async fn resolve_and_pin(
    host: &str,
    port: u16,
    allow_loopback_for_tests: bool,
) -> Result<SocketAddr, SsrfError> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');

    // Fast path for raw IP literals
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        validate_ip(ip, allow_loopback_for_tests)?;
        return Ok(SocketAddr::new(ip, port));
    }

    let lookup_target = format!("{trimmed}:{port}");
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(lookup_target)
        .await
        .map_err(|e| SsrfError::DnsFailed {
            host: trimmed.to_string(),
            port,
            detail: e.to_string(),
        })?
        .collect();

    if addrs.is_empty() {
        return Err(SsrfError::NoAddresses {
            host: trimmed.to_string(),
            port,
        });
    }

    // Reject the entire lookup if ANY record resolves to a non-public IP (anti-rebinding)
    for addr in &addrs {
        validate_ip(addr.ip(), allow_loopback_for_tests)?;
    }

    // Prefer IPv4 when available for deterministic egress, otherwise return first pinned addr
    let pinned = addrs
        .iter()
        .copied()
        .find(|a| a.is_ipv4())
        .unwrap_or(addrs[0]);

    Ok(pinned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn blocks_all_ssrf_and_rfc1918_ranges() {
        let blocked = [
            "127.0.0.1",
            "127.255.255.254",
            "0.0.0.0",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.5",
            "64:ff9b::10.0.0.1",
        ];

        for raw in blocked {
            let ip = IpAddr::from_str(raw).unwrap();
            assert!(
                validate_ip(ip, false).is_err(),
                "expected {raw} to be SSRF-blocked"
            );
        }
    }

    #[test]
    fn allows_public_internet_ips() {
        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "2606:4700:4700::1111",
        ];
        for raw in allowed {
            let ip = IpAddr::from_str(raw).unwrap();
            assert!(
                validate_ip(ip, false).is_ok(),
                "expected public IP {raw} to be allowed"
            );
        }
    }

    #[tokio::test]
    async fn resolve_and_pin_blocks_localhost_and_metadata_by_default() {
        assert!(resolve_and_pin("127.0.0.1", 80, false).await.is_err());
        assert!(resolve_and_pin("169.254.169.254", 80, false).await.is_err());
        assert!(resolve_and_pin("10.0.0.42", 443, false).await.is_err());
        assert!(resolve_and_pin("localhost", 80, false).await.is_err());
    }
}
