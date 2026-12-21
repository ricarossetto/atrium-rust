use atrium_installer::{is_forbidden_ip, validate_release_url};
use std::net::IpAddr;

#[test]
fn ssrf_bloqueia_matriz_completa_ipv4_e_ipv6_e_permite_ips_publicos() {
    let forbidden = [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.0.0.1",
        "192.0.2.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "64:ff9b::127.0.0.1",
        "64:ff9b:1::1",
        "100::1",
        "2001::1",
        "2001:db8::1",
        "2002:7f00:0001::",
        "fc00::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
    ];
    for raw in forbidden {
        let ip: IpAddr = raw.parse().expect("ip válido");
        assert!(is_forbidden_ip(ip), "IP {raw} deveria ser bloqueado");
    }

    for raw in ["1.1.1.1", "8.8.8.8", "2606:4700::1", "2001:4860:4860::8888"] {
        let ip: IpAddr = raw.parse().expect("ip público válido");
        assert!(!is_forbidden_ip(ip), "IP público {raw} deveria ser aceito");
    }
}

#[test]
fn validate_release_url_bloqueia_ips_privados_e_hosts_locais_em_producao() {
    let blocked_urls = [
        "https://127.0.0.1/feed.json",
        "https://10.0.0.1/feed.json",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/feed.json",
        "https://[::1]/feed.json",
        "https://[::ffff:127.0.0.1]/feed.json",
        "https://[64:ff9b::127.0.0.1]/feed.json",
        "https://[2002:7f00:0001::]/feed.json",
        "https://[fc00::1]/feed.json",
        "https://[fe80::1]/feed.json",
        "https://localhost/feed.json",
        "https://api.localhost/feed.json",
        "https://printer.local/feed.json",
    ];
    for url in blocked_urls {
        assert!(
            validate_release_url(url, false).is_err(),
            "URL {url} deveria ser bloqueada em produção"
        );
    }

    assert!(validate_release_url("https://github.com/org/repo/releases/latest", false).is_ok());
    assert!(validate_release_url("https://1.1.1.1/feed.json", false).is_ok());
    assert!(validate_release_url("https://[2606:4700::1]/feed.json", false).is_ok());
    assert!(validate_release_url("http://127.0.0.1:8080/feed.json", true).is_ok());
}
