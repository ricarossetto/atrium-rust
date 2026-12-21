use atrium_judicial::http::is_forbidden_ip;
use std::net::IpAddr;

#[test]
fn judicial_http_bloqueia_matriz_completa_ipv4_e_ipv6() {
    let forbidden = [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.0.1",
        "224.0.0.1",
        "::",
        "::1",
        "::127.0.0.1",
        "::10.0.0.1",
        "::ffff:127.0.0.1",
        "::ffff:0:127.0.0.1",
        "::ffff:0:10.0.0.1",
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

    for raw in ["1.1.1.1", "2606:4700::1"] {
        let ip: IpAddr = raw.parse().expect("ip público válido");
        assert!(!is_forbidden_ip(ip), "IP público {raw} deveria ser aceito");
    }
}
