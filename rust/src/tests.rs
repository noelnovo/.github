use super::*;
#[test]
fn deploy_only_audience_and_project() {
    let mut v = json!({"aud":[AUD],"ref_protected":true,"project_id":"10","project_path":PROJECT,"namespace_id":"4","namespace_path":"downops","pipeline_source":"push","ref_type":"branch","ref":"main","ref_path":"refs/heads/main"});
    let token = |v: &V| format!("x.{}.y", URL_SAFE_NO_PAD.encode(v.to_string()));
    assert!(claims(&token(&v)).is_ok());
    for k in [
        "aud",
        "project_id",
        "ref",
        "ref_protected",
        "pipeline_source",
        "ref_type",
        "namespace_id",
        "project_path",
    ] {
        let saved = v[k].take();
        assert!(claims(&token(&v)).is_err());
        v[k] = saved;
    }
}
#[test]
fn reject_wide_lease() {
    let good = json!({"policies":[ROLE],"token_type":"service","lease_duration":300});
    assert!(authority(&good).is_ok());
    for (key, val) in [
        ("policies", json!([ROLE, "default"])),
        ("lease_duration", json!(301)),
        ("lease_duration", json!(false)),
        ("identity_policies", json!(["default"])),
        ("token_type", json!("batch")),
    ] {
        let mut bad = good.clone();
        bad[key] = val;
        assert!(authority(&bad).is_err())
    }
}
#[test]
fn reject_untrusted_identifiers() {
    assert!(sha(&"a".repeat(40)));
    assert!(!sha(&"A".repeat(40)));
    for n in ["-1", "01", "0", "1/2", "", "12345678901234567"] {
        assert!(!number(n))
    }
    assert!(!password(&format!("{}\r", "x".repeat(30))))
}
