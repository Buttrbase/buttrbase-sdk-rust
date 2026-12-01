#![forbid(unsafe_code)]

#[cfg(feature = "tls-pq")]
#[test]
fn client_init_installs_pq_x25519mlkem768_provider() {
    let _client = buttrbase_sdk::ButtrBaseClient::new("bb_test_cid_pq", "bb_test_sk_pq");
    let installed = rustls::crypto::CryptoProvider::get_default()
        .expect("ButtrBaseClient::new must install default rustls CryptoProvider");
    assert_eq!(
        installed.kx_groups[0].name(),
        rustls::NamedGroup::X25519MLKEM768,
        "expected X25519MLKEM768 as top key-exchange group"
    );
    assert!(
        installed
            .kx_groups
            .iter()
            .any(|g| g.name() == rustls::NamedGroup::X25519),
        "expected classical X25519 fallback group"
    );
}

#[test]
fn dependency_graph_does_not_pull_ring() {
    let out = std::process::Command::new(env!("CARGO"))
        .args(["tree", "--invert", "ring"])
        .output()
        .expect("cargo tree should run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("buttrbase-sdk v"),
        "buttrbase-sdk must NOT pull classical-only `ring` into the dependency graph.\n\
         cargo tree output:\n{stdout}"
    );
}
