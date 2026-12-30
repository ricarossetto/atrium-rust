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

#[test]
fn judicial_http_resolver_bloqueia_hostname_loopback_e_falha_fechado_em_dns() {
    use atrium_judicial::http::{
        ConcreteHttpClient, ConcreteHttpConfig, HttpClient, HttpRequest, TransportErrorCode,
    };
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").expect("listener local");
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let hits_bg = Arc::clone(&hits);
    let stop_bg = Arc::clone(&stop);
    let thread = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if let Ok((mut stream, _)) = listener.accept() {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 64];
                let _ = stream.read(&mut buf);
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    });

    let cfg = ConcreteHttpConfig::default()
        .with_allowlist(["localhost", "nao-existe.invalid"])
        .allow_loopback_http_for_tests();
    let mut cfg = cfg;
    cfg.connect_timeout = Duration::from_secs(2);
    cfg.max_retries = 0;
    let client = ConcreteHttpClient::new(cfg);

    let err = client
        .execute(&HttpRequest::get(format!("https://localhost:{port}/")))
        .expect_err("hostname que resolve para loopback deve ser bloqueado");
    assert_eq!(err.codigo, TransportErrorCode::HostNotAllowed, "{err}");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "não pode conectar ao loopback"
    );

    let err = client
        .execute(&HttpRequest::get(
            "https://nao-existe.invalid/consulta".to_string(),
        ))
        .expect_err("erro de DNS deve falhar fechado");
    assert_eq!(err.codigo, TransportErrorCode::HostNotAllowed, "{err}");

    stop.store(true, Ordering::Relaxed);
    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    let _ = thread.join();
}
