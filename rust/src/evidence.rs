use super::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
const SYFT: &str =
    "anchore/syft@sha256:03215d0e98b661d0ecbc8575dbc14d65be1743b5de5df6410aecb7e80f95b060";
const OUT: &str = "security-output";
const IMAGE: &str = "prompt-candidate:runtime";
const TAR: &str = "security-output/runtime.tar";
const MB: u64 = 1024 * 1024;
fn regular(p: &Path, max: u64) -> Result<()> {
    let m = p.symlink_metadata()?;
    ensure!(m.is_file() && m.len() > 0 && m.len() <= max);
    Ok(())
}
fn digest(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}
fn image_hash() -> Result<String> {
    regular(Path::new(TAR), 512 * MB)?;
    let mut h = Sha256::new();
    std::io::copy(&mut fs::File::open(TAR)?, &mut h)?;
    Ok(format!("{:x}", h.finalize()))
}
fn components(v: &mut V) -> Result<&mut Vec<V>> {
    ensure!(v["bomFormat"] == "CycloneDX");
    let cs = v["components"].as_array_mut().context("components")?;
    ensure!(!cs.is_empty());
    Ok(cs)
}
// Syft may not recover statically linked Rust crates. Preserve its entire graph
// and supplement with every registry package in the tested lock (including dev).
fn augment(v: &mut V, lock: &str) -> Result<()> {
    let cs = components(v)?;
    let doc = toml::from_str::<toml::Value>(lock)?;
    let mut count = 0;
    for p in doc
        .get("package")
        .and_then(|p| p.as_array())
        .context("lock")?
    {
        let get = |k: &str| p.get(k).and_then(|x| x.as_str()).context("package");
        let n = get("name")?;
        let ver = get("version")?;
        if n == "prompt-gateway" && p.get("source").is_none() {
            continue;
        }
        ensure!(get("source")? == "registry+https://github.com/rust-lang/crates.io-index");
        let hash = get("checksum")?;
        ensure!(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()));
        let purl = format!("pkg:cargo/{n}@{}", ver.replace('+', "%2B"));
        count += 1;
        if !cs.iter().any(|x| x["purl"] == purl) {
            cs.push(json!({"name":n,"type":"library","version":ver,"purl":purl,"bom-ref":purl,"hashes":[{"alg":"SHA-256","content":hash}]}))
        }
    }
    ensure!(count > 0);
    Ok(())
}
fn sources(root: &Path, sub: &str, set: &mut BTreeSet<String>) -> Result<()> {
    for item in fs::read_dir(root.join(sub))? {
        let e = item?;
        let name = format!(
            "{sub}/{}",
            e.file_name().into_string().ok().context("name")?
        );
        if e.file_type()?.is_dir() {
            sources(root, &name, set)?
        } else if name.ends_with(".rs") {
            set.insert(name);
        }
    }
    Ok(())
}
fn lcov(root: &Path, data: &str, rust: bool) -> Result<String> {
    let mut required = BTreeSet::new();
    if rust {
        sources(root, "rust/src", &mut required)?
    } else {
        required.insert("app/static/token.js".to_string());
    }
    ensure!(!required.is_empty());
    let mut covered = false;
    let mut current = None;
    let mut lines = BTreeSet::new();
    let mut totals = BTreeSet::new();
    let mut out = String::new();
    for line in data.lines() {
        ensure!(!line.contains(['\r', '\0']));
        if let Some(path) = line.strip_prefix("SF:") {
            ensure!(current.is_none());
            let p = path.strip_prefix("file://").unwrap_or(path);
            let p = p
                .strip_prefix("/app/")
                .or_else(|| p.strip_prefix("/build/"))
                .unwrap_or(p);
            let name = if rust && p.starts_with("src/") {
                format!("rust/{p}")
            } else {
                p.to_owned()
            };
            ensure!(required.remove(&name));
            let src = root.join(&name);
            regular(&src, 16 * MB)?;
            current = Some(fs::read_to_string(src)?.lines().count());
            lines.clear();
            totals.clear();
            out.push_str(&format!("SF:{name}\n"));
            continue;
        }
        if let Some(da) = line.strip_prefix("DA:") {
            let mut f = da.split(',');
            let n = f.next().context("line")?.parse::<usize>()?;
            let hits = f.next().context("count")?;
            ensure!(
                !hits.is_empty()
                    && hits.bytes().all(|b| b.is_ascii_digit())
                    && n > 0
                    && n <= current.context("record")?
                    && lines.insert(n)
            );
            covered |= hits.parse::<u64>()? > 0;
        } else if line == "end_of_record" {
            ensure!(current.take().is_some() && !lines.is_empty())
        } else if let Some((k, x)) = line.split_once(':') {
            if matches!(k, "LF" | "LH" | "FNF" | "FNH" | "BRF" | "BRH") {
                ensure!(
                    current.is_some() && totals.insert(k) && x.bytes().all(|b| b.is_ascii_digit())
                );
                x.parse::<u64>()?;
            } else {
                ensure!(matches!(k, "TN" | "FN" | "FNDA" | "BRDA" | "VER"))
            }
        } else {
            ensure!(line.is_empty())
        }
        out.push_str(line);
        out.push('\n');
    }
    ensure!(covered && current.is_none() && required.is_empty());
    Ok(out)
}
fn smoke() -> Result<()> {
    dock(&["run", "-d", "--name", "gateway", "-p", "8000:8000", IMAGE])?;
    let result = (|| -> Result<()> {
        let c = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        std::thread::sleep(Duration::from_secs(8));
        let h = c.get("http://docker:8000/health").send()?;
        ensure!(h.status() == 200 && h.json::<V>()? == json!({"ok":true}));
        let post = || {
            c.post("http://docker:8000/prompt")
                .json(&json!({"customer":"acme","product_name":"Hello","product_idea":"hello"}))
        };
        ensure!(
            post().send()?.status() == 401
                && matches!(
                    post().bearer_auth("not-a-jwt").send()?.status().as_u16(),
                    401 | 403
                )
        );
        ensure!(
            c.get("http://docker:8000/status/does-not-exist")
                .send()?
                .status()
                == 401
        );
        Ok(())
    })();
    dock(&["rm", "-f", "gateway"])?;
    result
}
pub fn build(src: &Path, id: &V, mr: bool) -> Result<()> {
    println!("Prompt stage: coverage-build");
    fs::create_dir(OUT)?;
    let ctx = src.to_str().context("path")?;
    let label = format!("org.opencontainers.image.revision={}", field(id, "head")?);
    dock(&[
        "build",
        "--target",
        "security-coverage",
        "-t",
        "prompt-coverage",
        ctx,
    ])?;
    println!("Prompt stage: coverage-reports");
    dock(&["create", "--name", "coverage", "prompt-coverage", "/unused"])?;
    for n in ["lcov.info", "rust.lcov"] {
        dock(&["cp", &format!("coverage:/{n}"), &format!("{OUT}/{n}")])?;
    }
    dock(&["rm", "coverage"])?;
    println!("Prompt stage: release-build");
    dock(&["build", "--label", &label, "-t", IMAGE, ctx])?;
    println!("Prompt stage: runtime-smoke");
    smoke()?;
    println!("Prompt stage: runtime-sbom");
    let raw = dock(&[
        "run",
        "--rm",
        "--network",
        "host",
        "-e",
        "DOCKER_HOST=tcp://127.0.0.1:2375",
        SYFT,
        IMAGE,
        "-o",
        "cyclonedx-json",
    ])?;
    println!("Prompt stage: cargo-sbom");
    let mut bom: V = serde_json::from_slice(&raw)?;
    ensure!(components(&mut bom)?.iter().any(|x| {
        x["purl"]
            .as_str()
            .is_some_and(|p| p.starts_with("pkg:cargo/"))
    }));
    augment(&mut bom, &fs::read_to_string(src.join("rust/Cargo.lock"))?)?;
    fs::write("security-output/bom.json", serde_json::to_vec(&bom)?)?;
    if !mr {
        dock(&["save", "-o", TAR, IMAGE])?;
    }
    println!("Prompt stage: coverage-verify");
    let (_, receipt) = artifacts(src, id, mr, false)?;
    fs::write(
        "security-output/receipt.json",
        serde_json::to_vec(&receipt)?,
    )?;
    Ok(())
}
pub fn artifacts(src: &Path, id: &V, mr: bool, verify: bool) -> Result<(Vec<u8>, V)> {
    check(Path::new(OUT), src, id, mr, verify)
}
fn check(out: &Path, src: &Path, id: &V, mr: bool, verify: bool) -> Result<(Vec<u8>, V)> {
    ensure!(out.symlink_metadata()?.is_dir());
    let load = |name: &str, max: u64| -> Result<Vec<u8>> {
        let p = out.join(name);
        regular(&p, max)?;
        Ok(fs::read(p)?)
    };
    let raw = load("bom.json", 16 * MB)?;
    let mut bom: V = serde_json::from_slice(&raw)?;
    let count = components(&mut bom)?.len();
    augment(&mut bom, &fs::read_to_string(src.join("rust/Cargo.lock"))?)?;
    ensure!(components(&mut bom)?.len() == count);
    let mut expected = id.clone();
    expected["bom_sha256"] = json!(digest(&raw));
    if !mr {
        expected["runtime_sha256"] = json!(image_hash()?)
    }
    for name in ["lcov.info", "rust.lcov"] {
        let data = load(name, 2 * MB)?;
        let report = lcov(src, std::str::from_utf8(&data)?, name == "rust.lcov")?;
        expected["coverage"][name] = json!({"sha256":digest(&data),"size":data.len()});
        if verify {
            fs::create_dir_all(src.join("coverage"))?;
            fs::write(src.join("coverage").join(name), report)?
        }
    }
    if verify {
        ensure!(serde_json::from_slice::<V>(&load("receipt.json", 65536)?)? == expected)
    }
    Ok((raw, expected))
}
pub fn publish(c: &Client, src: &Path, id: &V) -> Result<()> {
    artifacts(src, id, false, true)?;
    let head = field(id, "head")?;
    let tag = repo::tag(&fs::read_to_string(src.join("VERSION"))?, head)?;
    let remote = format!("registry.downops.win/downops/prompt-gateway:{tag}");
    dock(&["load", "-i", TAR])?;
    let label = dock(&[
        "inspect",
        "--format",
        r#"{{index .Config.Labels "org.opencontainers.image.revision"}}"#,
        IMAGE,
    ])?;
    ensure!(std::str::from_utf8(&label)?.trim() == head);
    dock(&["tag", IMAGE, &remote])?;
    let t = var("VAULT_TOKEN")?;
    let robot = read(c, &t, HARBOR)?;
    let name = field(&robot, "HARBOR_ROBOT_NAME")?;
    let secret = field(&robot, "HARBOR_ROBOT_SECRET")?;
    // Docker Engine accepts registry auth in memory; no docker login/config file.
    let auth = base64::engine::general_purpose::URL_SAFE.encode(serde_json::to_vec(
        &json!({"username":name,"password":secret,"serveraddress":"registry.downops.win"}),
    )?);
    let response=Client::builder().no_proxy().timeout(Duration::from_secs(600)).build()?.post(format!("http://docker:2375/v1.47/images/registry.downops.win/downops/prompt-gateway/push?tag={tag}")).header("X-Registry-Auth",auth).send()?;
    ensure!(response.status() == 200);
    let mut done = false;
    for msg in serde_json::Deserializer::from_reader(response).into_iter::<V>() {
        let v = msg?;
        ensure!(v.get("error").is_none() && v.get("errorDetail").is_none());
        if let Some(d) = v["aux"]["Digest"].as_str() {
            ensure!(
                d.starts_with("sha256:")
                    && d.len() == 71
                    && d[7..].bytes().all(|b| b.is_ascii_hexdigit())
            );
            println!("{remote} {d}");
            done = true
        }
    }
    ensure!(done);
    Ok(())
}

#[cfg(test)]
#[path = "evidence_tests.rs"]
mod tests;
