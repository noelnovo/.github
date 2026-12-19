use super::*;
#[test]
fn lcov_exact_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("rust/src")).unwrap();
    fs::write(root.join("rust/src/main.rs"), "fn main() {}\n").unwrap();
    let good = "SF:/build/src/main.rs\nDA:1,4\nLF:1\nLH:1\nend_of_record\n";
    assert_eq!(
        lcov(root, good, true).unwrap(),
        good.replace("/build/", "rust/")
    );
    for bad in [
        good.repeat(2),
        good.replace("src/", "../"),
        good.replace("1,4", "1,-1"),
        good.replace("1,4", "1,0"),
        good.replace("1,4", "2,1"),
        good.replace("end_of_record", ""),
        good.replace("DA:1,4\n", ""),
        good.replace("LF:1", "LF:1\nLF:1"),
    ] {
        assert!(lcov(root, &bad, true).is_err())
    }
    fs::write(root.join("rust/src/added.rs"), "fn added() {}\n").unwrap();
    assert!(lcov(root, good, true).is_err());
}
#[test]
fn js_and_rust_are_not_interchangeable() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("app/static")).unwrap();
    fs::write(root.join("app/static/token.js"), "foo()\n").unwrap();
    let good = "SF:file:///app/app/static/token.js\nDA:1,2\nend_of_record\n";
    assert!(lcov(root, good, false).is_ok());
    assert!(lcov(root, &good.replace("token.js", "other.js"), false).is_err());
}
#[test]
fn preserve_runtime_and_require_lock() {
    let mut bom = json!({"bomFormat":"CycloneDX","components":[{"name":"os"}]});
    let data = format!(
        "[[package]]\nname='example'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{}'\n",
        "a".repeat(64)
    );
    augment(&mut bom, &data).unwrap();
    augment(&mut bom, &data).unwrap();
    assert_eq!(bom["components"][0]["name"], "os");
    assert_eq!(bom["components"][1]["purl"], "pkg:cargo/example@1.0.0");
    assert_eq!(components(&mut bom).unwrap().len(), 2);
    assert!(augment(&mut bom, "").is_err());
    assert!(augment(&mut json!({"bomFormat":"CycloneDX","components":[]}), &data).is_err())
}
#[test]
fn reject_symlink_and_oversize() {
    use std::os::unix::fs::symlink;
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("data");
    let link = t.path().join("link");
    fs::write(&p, "1234").unwrap();
    symlink(&p, &link).unwrap();
    assert!(regular(&p, 4).is_ok());
    assert!(regular(&p, 3).is_err());
    assert!(regular(&link, 4).is_err())
}
#[test]
fn receipt_binds_all_inputs() {
    let temp = tempfile::tempdir().unwrap();
    let src = temp.path();
    let out = src.join("out");
    fs::create_dir(&out).unwrap();
    fs::create_dir_all(src.join("rust/src")).unwrap();
    fs::create_dir_all(src.join("app/static")).unwrap();
    let lock = format!(
        "[[package]]\nname='crate'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{}'\n",
        "b".repeat(64)
    );
    fs::write(src.join("rust/Cargo.lock"), &lock).unwrap();
    let mut bom = json!({"bomFormat":"CycloneDX","components":[{"name":"os"}]});
    augment(&mut bom, &lock).unwrap();
    fs::write(out.join("bom.json"), bom.to_string()).unwrap();
    let id = json!({"event":"merge_request_event","pipeline":"111","head":"a","target":"main","base":"b","project":"10"});
    for (file, report) in [
        ("app/static/token.js", "lcov.info"),
        ("rust/src/main.rs", "rust.lcov"),
    ] {
        fs::write(src.join(file), "source\n").unwrap();
        fs::write(
            out.join(report),
            format!("SF:{file}\nDA:1,1\nend_of_record\n"),
        )
        .unwrap();
    }
    let (_, receipt) = check(&out, src, &id, true, false).unwrap();
    assert!(check(&out, src, &id, true, true).is_err());
    fs::write(out.join("receipt.json"), receipt.to_string()).unwrap();
    check(&out, src, &id, true, true).unwrap();
    for k in ["pipeline", "head", "base", "project", "target", "event"] {
        let mut changed = id.clone();
        changed[k] = json!("changed");
        assert!(check(&out, src, &changed, true, true).is_err());
    }
    for file in ["bom.json", "rust.lcov", "lcov.info"] {
        let p = out.join(file);
        let original = fs::read_to_string(&p).unwrap();
        fs::write(&p, format!("{original}\n")).unwrap();
        assert!(check(&out, src, &id, true, true).is_err());
        fs::write(p, original).unwrap();
    }
}
