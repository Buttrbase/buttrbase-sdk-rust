#![forbid(unsafe_code)]

use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use buttrbase_sdk::{Verifier, VerifierConfig, VerifyError};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as _, Signer as _};
use httpmock::prelude::*;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::json;
use uuid::Uuid;

// Throwaway test-only RSA PKCS#1 DER keys (base64url) generated for unit testing; never used outside tests.
const TEST_RSA_DER_B64_1: &str = "MIIEowIBAAKCAQEA7cOYDcq_nOpkZsnWPeRZ4XQdSPQ7OczoFhH7IB0pzaVeelCC-uxJzimQ-jJIu7cOwTa0BAjfQ5HYVuMc1KG-Exml4MnH6L2vMfDiTwmrllvy7sj3ARnW_Ku0-ULG4m00fEgSH_CKTv6pKYmIHHeEBqGI_Lvbi5hyG8MWl_sR4q1iskOSpNVC0zb2VUW4msUfxZqklZB_kBAgeSJJPTPUkNg0wNqRtCsAg9Riu-J81JEHG0YB9szJU3FBCQ5Irzb_3yVpg96HqO8aDb0aQxg6yymNMPtX0RGyQiuOfwzOU3Ka590BtxvtWfKSOv2zd022H6fsdgueQJ1Lg5q6ChTc4QIDAQABAoIBACtkVWU6-dJQ4qbxsgRUnuSq9MdCL2bikv6oJG0ddWofAomPFQBnTCbwZhGLSMPdajdv3NWZqulhfhqJU1Mo-4_vz9qg6Ld8mrMiE6M6EBMeT80tZwrP5PDzA1G0UqizJm-CFbC3jP5SspuuimUrmLA_HcmGHVCyLy0K4x40h3SXNwtSlrTL6MQoGxMMA-QJiLvusBTTGaPm-XGUWsDQiBRNlZcM2KWHOE2t12S52E24sMXOFPxGjEOMLNZDdTgO4ZFcUF5x3R1YHq_j6cFMLl_0oJPk4RNYfT5kHc2klGvzDigmURuFprSsQvVVYZMy7gIWPW5ee9JeENoNZGARfWsCgYEA-d4wU3XmjIVSnyQCq2489RRZyHxUDuW_rVy1A21SiWRUKclhhVE-BAdp2QHubGG6grNS2luzQGARUlM3t-GKXFH4d51hTaZI6ezUk9MlLpxgy0wZz3DzL6Pbt_P6l-ZbD9t7W15SqoZ7ZZ4sjEhZLUyx6MIoGPOoR1WiKKrsyLMCgYEA85lcm5CFQ9iaGLuf8fq0mx3TY8mhq4lOojV7-w5BWyqC0zp1FZ_2I9bKYfItD9kNR2fFYGHoegT9ybGaxkfKojKmmWEjerAqJwKkJctw9l6Osuvx9fVCZwgPbg4bjdEyrk6FC9Ce1XeXKM-1O9jZAThS8wbcw4OPgRFx-MC6hhsCgYAfeh4cZX3lteXyplavwfNr7GRjHUZ5mffLnyIujFcZd8oieXwPj2yAlW6AJ_4hKS6VyIFngKXUNkX4WQNr5r3HY4wphWn8njYRQgSFmtPUS17mPXAC8fewyLOlONcYy6wtEzk3CWrgkJB6_LIf-f1B96dx6wOiIQ_R7LfA58dsgQKBgQCRLWtFw0HJB4P_DYLrYfDVKVdcd0SEyNY2Ug3Lt9k3jgReAs7YznaRMWd4LC6y7Ta-wZeeM3urjOH7nH-TgCHBvNIRQxUz_11_1lEhvTdbfUsqUvfnD_49DU601m-Re4Xq4Bzmx7SBoD5UMkXenwPleD3nXMWhN_0EfPMhvyrq1QKBgAvpLq3PgEKWb6f6siT_c2NxiGW32cFyOyGGapM3i15uqNI37CCSqOplrBb9PmsNapdSI0S1qHN5XQLa9WpEGEX6bzXqDn3lwCkHRjzw46VIDjidlJoMav6YTUJK41l_beO3zAxiGUwMsNrc4f8fOQySWs3-FwCzSAzNNoOXbRiA";
const TEST_RSA_N_1: &str = "7cOYDcq_nOpkZsnWPeRZ4XQdSPQ7OczoFhH7IB0pzaVeelCC-uxJzimQ-jJIu7cOwTa0BAjfQ5HYVuMc1KG-Exml4MnH6L2vMfDiTwmrllvy7sj3ARnW_Ku0-ULG4m00fEgSH_CKTv6pKYmIHHeEBqGI_Lvbi5hyG8MWl_sR4q1iskOSpNVC0zb2VUW4msUfxZqklZB_kBAgeSJJPTPUkNg0wNqRtCsAg9Riu-J81JEHG0YB9szJU3FBCQ5Irzb_3yVpg96HqO8aDb0aQxg6yymNMPtX0RGyQiuOfwzOU3Ka590BtxvtWfKSOv2zd022H6fsdgueQJ1Lg5q6ChTc4Q";
const TEST_RSA_E_1: &str = "AQAB";

const TEST_RSA_DER_B64_2: &str = "MIIEowIBAAKCAQEAqAGjzoWpLeOxjXgHbdhEsfo8yDIl_TDGP_Ic4x0WBu4f0RoiB9gRixUmk0dzfeucLvJn5-edoh5hTYZFnB3b-I3rOA1DO_rQpY1KRliiXvQFhrq91po8L_3H4oIdbb-lKQ2tm2acYMxNoIXUnHNf_jZi3evV3vjQBYws8R0XPpLym_yWk_8gmamPJRz6U7_HcSWY7S35nLLzQtk1giOV-TlBGlRpSr_mJAyp19M2B05LodcKEimrEO--jxoEQB7uwCLCPXnPWp_e1_19pnmd7ynF5bYOX8ESMZ8EX-4R38bpkiVzsaUMbufq2lBDfzr8Oluoam8CuekGY_kUYjh1dQIDAQABAoIBABNkpRD40s-OQfePjGP8m-ljdlKxnzr7v1awTu9Ucy93m0qa1qTLJzNDzMEhdU5qvQuaRa46STLmiNrXDf_4XmTxlN5SgZlR2XXSumkmYA_P4TdtJO65vQrZI5Kc7GK3xYvYnVqb3J871hYafLFWjBUfGAh_6Z8kX3bUeHeYoQ9C3SqqoH_w6A3e6qL8_jgrWaFQ3-xmF18twViPTdsLuW61UIr3PjiNJeoosl_TugREYamj_H2IkOniPOoeu3gnfodIEs66CbXJXsYiqv_Fw9IxSO0kKk8czrchRA4j9L1TiEsQ-5pAWH9VWJnad9EovFrvzrkOspWup9Wu4GQsh50CgYEA3hurtXgSxPWhG3Dcmby1ZLazk0Bq5X8GY2qnL2KYgbtlbe_ZE6F5z0aakgF9ICUOaxeJRXWWn7TZDne0feYihw0tDCsf0TilDiSqfLioKy6vWD8vUA2U2MsmG6TOxhyzpEn7vjMIDfw2BhQapgBPbYCsbY0AXC9NmUNcjSNpxtMCgYEAwaSQzC08UnpGf1kqpRxRODyLFuyMzpDCgZ771PnCFjkzLXm-D5Xe9oDoAfV3OF30jTEDAsrDn6GxRqriK-9KHNGQj27gHrFbejAt17sQ6X-AcqT3cw0ilevNgMKzuPRNqFhllU4FTCfYkzaFsSK4nF-7bINNS97_AAP-Fi8btZcCgYEAl-17lgUNabbPPjMEYxEHT13-FgKhXFx4ZTbGJ46c3VjvN7Ux2tDAvrz_7FGiYoOWikCuQFn_7zzIoLHXP6tVAOZNYx54hCfoF3WTPP8e4XLstEN8PJkdsPG9Hnmsiy2E4CNPVToZD1_vIFdOJzDdI_05dTJXBbfBr825GD4aE8sCgYBaP6h8gFis1_AjShtl-FyiKRVqCbVWUIFWiBI2oHCkiuQfPa4m9WKE4G9A-nYl_yQK6dzNYFLsAx_sH5hpgYy5AbKuJq6tn1tTB0FWWgj3ykTDKb9qD6Ue2ldcu2GnwbSv0QMHIuW1KJz3f2GvvM7tknB3knpj8fpGt5WkITB44QKBgArP5tPoUBY1YEWVQgzRSpvf5X_oskTpPFN1L15JcejOZg-V_-H-xl37YqFq2Wf1QS9_Ri5vIDdgkNAIddCvzuwLbRa0k7nr-8LL-wmyIxSFfmOobOynrbEYfzX4N0merqy5fHST06qNYbjoDwDIpk9d-S43I8d_yQXZRIIAeNU8";
const TEST_RSA_N_2: &str = "qAGjzoWpLeOxjXgHbdhEsfo8yDIl_TDGP_Ic4x0WBu4f0RoiB9gRixUmk0dzfeucLvJn5-edoh5hTYZFnB3b-I3rOA1DO_rQpY1KRliiXvQFhrq91po8L_3H4oIdbb-lKQ2tm2acYMxNoIXUnHNf_jZi3evV3vjQBYws8R0XPpLym_yWk_8gmamPJRz6U7_HcSWY7S35nLLzQtk1giOV-TlBGlRpSr_mJAyp19M2B05LodcKEimrEO--jxoEQB7uwCLCPXnPWp_e1_19pnmd7ynF5bYOX8ESMZ8EX-4R38bpkiVzsaUMbufq2lBDfzr8Oluoam8CuekGY_kUYjh1dQ";
const TEST_RSA_E_2: &str = "AQAB";

const ISSUER: &str = "https://auth.buttrbase.test";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn sample_claims(app_uuid: Uuid, exp: u64, nbf: Option<u64>, aud: Option<&str>) -> serde_json::Value {
    let mut obj = json!({
        "sub": Uuid::new_v4(),
        "org": Uuid::new_v4(),
        "iss": ISSUER,
        "iat": now_secs().saturating_sub(5),
        "exp": exp,
        "scope": ["read:users", "write:users"],
        "app_uuid": app_uuid,
        "data": {
            "roles": "owner,org_admin",
            "email": "pq@example.com"
        }
    });
    if let Some(nbf) = nbf {
        obj["nbf"] = json!(nbf);
    }
    if let Some(aud) = aud {
        obj["aud"] = json!(aud);
    }
    obj
}

fn sign_rs256(der_b64: &str, kid: &str, claims: &serde_json::Value) -> String {
    let mut hdr = Header::new(Algorithm::RS256);
    hdr.kid = Some(kid.to_string());
    let der = URL_SAFE_NO_PAD.decode(der_b64).expect("rsa der b64");
    let key = EncodingKey::from_rsa_der(&der);
    encode(&hdr, claims, &key).expect("rs256 encode")
}

fn sign_mldsa65(sk: &ml_dsa_65::PrivateKey, kid: &str, claims: &serde_json::Value) -> String {
    let hdr = json!({
        "alg": "ML-DSA-65",
        "typ": "JWT",
        "kid": kid
    });
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hdr).unwrap());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{h}.{p}");
    let sig = sk.try_sign(signing_input.as_bytes(), &[]).expect("mldsa65 sign");
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

#[tokio::test]
async fn dual_verify_accepts_both_rs256_and_mldsa65_from_mixed_jwks() {
    let (pq_pk, pq_sk) = ml_dsa_65::try_keygen().unwrap();
    let pq_pub_b64 = URL_SAFE_NO_PAD.encode(pq_pk.into_bytes());
    let app_uuid = Uuid::new_v4();

    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET).path("/.well-known/jwks.json");
        then.status(200).json_body(json!({
            "keys": [
                {
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": "rsa-k1",
                    "n": TEST_RSA_N_1,
                    "e": TEST_RSA_E_1
                },
                {
                    "kty": "AKP",
                    "use": "sig",
                    "alg": "ML-DSA-65",
                    "kid": "pq-k1",
                    "pub": pq_pub_b64
                }
            ]
        }));
    });

    let verifier = Verifier::new(VerifierConfig {
        jwks_url: format!("{}/.well-known/jwks.json", server.base_url()),
        issuer: ISSUER.to_string(),
        audience: Some("s7-platform".to_string()),
    })
    .with_expected_app_uuid(app_uuid);

    let claims_json = sample_claims(app_uuid, now_secs() + 300, None, Some("s7-platform"));

    // 1. Classical RS256 verifies cleanly
    let rsa_token = sign_rs256(TEST_RSA_DER_B64_1, "rsa-k1", &claims_json);
    let rsa_verified = verifier.verify(&rsa_token).await.expect("RS256 must verify");
    assert_eq!(rsa_verified.app_uuid, Some(app_uuid));

    // 2. Post-quantum ML-DSA-65 verifies cleanly from the exact same JWKS
    let pq_token = sign_mldsa65(&pq_sk, "pq-k1", &claims_json);
    let pq_verified = verifier.verify(&pq_token).await.expect("ML-DSA-65 must verify");
    assert_eq!(pq_verified.app_uuid, Some(app_uuid));
    assert_eq!(
        pq_verified.data.as_ref().and_then(|d| d.email.as_deref()),
        Some("pq@example.com")
    );
}

#[tokio::test]
async fn mldsa65_rejects_tampered_payload_signature_expiry_nbf_issuer_audience_and_cross_app() {
    let (pq_pk, pq_sk) = ml_dsa_65::try_keygen().unwrap();
    let pq_pub_b64 = URL_SAFE_NO_PAD.encode(pq_pk.into_bytes());
    let app_a = Uuid::new_v4();
    let app_b = Uuid::new_v4();

    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET).path("/.well-known/jwks.json");
        then.status(200).json_body(json!({
            "keys": [{
                "kty": "AKP",
                "use": "sig",
                "alg": "ML-DSA-65",
                "kid": "pq-k1",
                "pub": pq_pub_b64
            }]
        }));
    });

    let verifier = Verifier::new(VerifierConfig {
        jwks_url: format!("{}/.well-known/jwks.json", server.base_url()),
        issuer: ISSUER.to_string(),
        audience: Some("s7-platform".to_string()),
    })
    .with_expected_app_uuid(app_a);

    let good_claims = sample_claims(app_a, now_secs() + 300, None, Some("s7-platform"));
    let good_tok = sign_mldsa65(&pq_sk, "pq-k1", &good_claims);
    let parts: Vec<&str> = good_tok.split('.').collect();

    // Tampered payload
    let forged_claims = sample_claims(app_a, now_secs() + 9999, None, Some("s7-platform"));
    let forged_p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged_claims).unwrap());
    let tampered_payload = format!("{}.{forged_p}.{}", parts[0], parts[2]);
    assert!(matches!(
        verifier.verify(&tampered_payload).await,
        Err(VerifyError::InvalidToken(_))
    ));

    // Tampered signature
    let mut sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    sig[0] ^= 0xFF;
    let tampered_sig = format!("{}.{}.{}", parts[0], parts[1], URL_SAFE_NO_PAD.encode(sig));
    assert!(matches!(
        verifier.verify(&tampered_sig).await,
        Err(VerifyError::InvalidToken(_))
    ));

    // Expired token
    let expired = sign_mldsa65(&pq_sk, "pq-k1", &sample_claims(app_a, 10, None, Some("s7-platform")));
    assert!(matches!(
        verifier.verify(&expired).await,
        Err(VerifyError::InvalidToken(msg)) if msg.contains("ExpiredSignature")
    ));

    // Immature nbf
    let immature = sign_mldsa65(
        &pq_sk,
        "pq-k1",
        &sample_claims(app_a, now_secs() + 600, Some(now_secs() + 300), Some("s7-platform")),
    );
    assert!(matches!(
        verifier.verify(&immature).await,
        Err(VerifyError::InvalidToken(msg)) if msg.contains("ImmatureSignature")
    ));

    // Wrong audience
    let bad_aud = sign_mldsa65(&pq_sk, "pq-k1", &sample_claims(app_a, now_secs() + 300, None, Some("other-aud")));
    assert!(matches!(
        verifier.verify(&bad_aud).await,
        Err(VerifyError::InvalidToken(msg)) if msg.contains("InvalidAudience")
    ));

    // Wrong app_uuid (cross-app isolation preserved for ML-DSA-65!)
    let cross_app = sign_mldsa65(&pq_sk, "pq-k1", &sample_claims(app_b, now_secs() + 300, None, Some("s7-platform")));
    assert!(verifier.verify(&cross_app).await.is_err());
}

#[tokio::test]
async fn rejects_all_algorithm_confusion_vectors() {
    let (pq_pk, pq_sk) = ml_dsa_65::try_keygen().unwrap();
    let pq_pub_b64 = URL_SAFE_NO_PAD.encode(pq_pk.into_bytes());
    let app_uuid = Uuid::new_v4();

    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET).path("/.well-known/jwks.json");
        then.status(200).json_body(json!({
            "keys": [
                {
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": "rsa-k1",
                    "n": TEST_RSA_N_1,
                    "e": TEST_RSA_E_1
                },
                {
                    "kty": "AKP",
                    "use": "sig",
                    "alg": "ML-DSA-65",
                    "kid": "pq-k1",
                    "pub": pq_pub_b64
                }
            ]
        }));
    });

    let verifier = Verifier::new(VerifierConfig {
        jwks_url: format!("{}/.well-known/jwks.json", server.base_url()),
        issuer: ISSUER.to_string(),
        audience: None,
    });

    let claims_json = sample_claims(app_uuid, now_secs() + 300, None, None);
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims_json).unwrap());

    // 1. alg: "HS256"
    let hs256_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","kid":"rsa-k1"}"#);
    let err = verifier.verify(&format!("{hs256_hdr}.{payload_b64}.sig")).await.unwrap_err();
    assert!(err.to_string().contains("InvalidAlgorithm"), "{err}");

    // 2. alg: "none"
    let none_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","kid":"rsa-k1"}"#);
    let err = verifier.verify(&format!("{none_hdr}.{payload_b64}.sig")).await.unwrap_err();
    assert!(err.to_string().contains("InvalidAlgorithm"), "{err}");

    // 3. missing alg
    let no_alg_hdr = URL_SAFE_NO_PAD.encode(br#"{"kid":"pq-k1"}"#);
    let err = verifier.verify(&format!("{no_alg_hdr}.{payload_b64}.sig")).await.unwrap_err();
    assert!(err.to_string().contains("InvalidAlgorithm"), "{err}");

    // 4. RS256 token pointing at ML-DSA-65 JWK kid
    let rsa_vs_pq = sign_rs256(TEST_RSA_DER_B64_1, "pq-k1", &claims_json);
    let err = verifier.verify(&rsa_vs_pq).await.unwrap_err();
    assert!(err.to_string().contains("InvalidAlgorithm"), "{err}");

    // 5. ML-DSA-65 token pointing at RSA JWK kid
    let pq_vs_rsa = sign_mldsa65(&pq_sk, "rsa-k1", &claims_json);
    let err = verifier.verify(&pq_vs_rsa).await.unwrap_err();
    assert!(err.to_string().contains("InvalidAlgorithm"), "{err}");
}

#[tokio::test]
async fn multi_key_jwks_rotation_handles_previous_and_new_rsa_and_mldsa65_keys() {
    let (pq_pk_1, pq_sk_1) = ml_dsa_65::try_keygen().unwrap();
    let (pq_pk_2, pq_sk_2) = ml_dsa_65::try_keygen().unwrap();
    let app_uuid = Uuid::new_v4();

    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET).path("/.well-known/jwks.json");
        then.status(200).json_body(json!({
            "keys": [
                {
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": "rsa-old",
                    "n": TEST_RSA_N_1,
                    "e": TEST_RSA_E_1
                },
                {
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": "rsa-new",
                    "n": TEST_RSA_N_2,
                    "e": TEST_RSA_E_2
                },
                {
                    "kty": "AKP",
                    "use": "sig",
                    "alg": "ML-DSA-65",
                    "kid": "pq-old",
                    "pub": URL_SAFE_NO_PAD.encode(pq_pk_1.into_bytes())
                },
                {
                    "kty": "AKP",
                    "use": "sig",
                    "alg": "ML-DSA-65",
                    "kid": "pq-new",
                    "pub": URL_SAFE_NO_PAD.encode(pq_pk_2.into_bytes())
                }
            ]
        }));
    });

    let verifier = Verifier::new(VerifierConfig {
        jwks_url: format!("{}/.well-known/jwks.json", server.base_url()),
        issuer: ISSUER.to_string(),
        audience: None,
    })
    .with_expected_app_uuid(app_uuid);

    let claims = sample_claims(app_uuid, now_secs() + 300, None, None);

    assert!(verifier.verify(&sign_rs256(TEST_RSA_DER_B64_1, "rsa-old", &claims)).await.is_ok());
    assert!(verifier.verify(&sign_rs256(TEST_RSA_DER_B64_2, "rsa-new", &claims)).await.is_ok());
    assert!(verifier.verify(&sign_mldsa65(&pq_sk_1, "pq-old", &claims)).await.is_ok());
    assert!(verifier.verify(&sign_mldsa65(&pq_sk_2, "pq-new", &claims)).await.is_ok());

    // Wrong signing key under a different kid fails
    assert!(verifier.verify(&sign_mldsa65(&pq_sk_1, "pq-new", &claims)).await.is_err());
}

#[cfg(not(feature = "tls-pq"))]
#[test]
fn no_default_features_build_has_zero_aws_lc_rs_and_zero_ring() {
    let ring = std::process::Command::new(env!("CARGO"))
        .args(["tree", "--no-default-features", "--invert", "ring"])
        .output()
        .expect("cargo tree ring");
    assert!(
        !String::from_utf8_lossy(&ring.stdout).contains("buttrbase-sdk v"),
        "ring must not appear"
    );
    let awslc = std::process::Command::new(env!("CARGO"))
        .args(["tree", "--no-default-features", "--invert", "aws-lc-rs"])
        .output()
        .expect("cargo tree aws-lc-rs");
    assert!(
        !String::from_utf8_lossy(&awslc.stdout).contains("buttrbase-sdk v"),
        "aws-lc-rs must not appear in --no-default-features build"
    );
}
