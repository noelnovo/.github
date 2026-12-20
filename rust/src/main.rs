use anyhow::{Context, Result, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use reqwest::blocking::{Client, RequestBuilder};
use serde_json::{Value as V, json};
use std::{
    env, fs,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};
mod evidence;
mod repo;
mod scan;
const VAULT: &str = "https://vault.int.downops.win/v1";
const HARBOR: &str = "downops/data/services/harbor/ci/shared-infra";
const PROJECT: &str = "downops/prompt-gateway";
const ROLE: &str = "security-ci-prompt-deploy";
const AUD: &str = "https://vault.downops.win/prompt-gitops";
fn var(k: &str) -> Result<String> {
    let s = env::var(k)?;
    ensure!(!s.is_empty());
    Ok(s)
}
fn field<'a>(v: &'a V, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .filter(|s| !s.is_empty())
        .context("missing field")
}
fn number(s: &str) -> bool {
    (1..=16).contains(&s.len()) && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit())
}
fn sha(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn password(s: &str) -> bool {
    (20..=4096).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}
fn client() -> Result<Client> {
    let mut c = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(60))
        .user_agent("Mozilla/5.0 DownOps-Security-CI");
    for name in ["vault.int.downops.win", "gitlab.int.downops.win"] {
        c = c.resolve(name, "10.2.0.10:443".parse()?)
    }
    Ok(c.build()?)
}
fn request(q: RequestBuilder) -> Result<V> {
    let r = q.send()?;
    ensure!(r.status().is_success());
    let mut b = vec![];
    r.take(16_777_217).read_to_end(&mut b)?;
    ensure!(b.len() <= 16_777_216);
    if b.is_empty() {
        Ok(V::Null)
    } else {
        Ok(serde_json::from_slice(&b)?)
    }
}
fn read(c: &Client, t: &str, path: &str) -> Result<V> {
    let r = request(c.get(format!("{VAULT}/{path}")).header("X-Vault-Token", t))?;
    ensure!(r["data"]["data"].is_object());
    Ok(r["data"]["data"].clone())
}
fn lease<T>(c: &Client, role: &str, jwt: &str, f: impl FnOnce(&str, &V) -> Result<T>) -> Result<T> {
    let login = request(
        c.post(format!("{VAULT}/auth/gitlab-ci/login"))
            .json(&json!({"role":role,"jwt":jwt})),
    )?;
    let auth = &login["auth"];
    let token = field(auth, "client_token")?;
    ensure!(password(token));
    let outcome = f(token, auth);
    request(
        c.post(format!("{VAULT}/auth/token/revoke-self"))
            .header("X-Vault-Token", token)
            .json(&json!({})),
    )?;
    println!("vault lease revoked");
    outcome
}
fn claims(jwt: &str) -> Result<()> {
    ensure!(jwt.len() < 65536);
    let parts: Vec<_> = jwt.split('.').collect();
    ensure!(parts.len() == 3);
    let v: V = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1])?)?;
    ensure!(v["aud"] == AUD || v["aud"] == json!([AUD]));
    ensure!(v["ref_protected"] == true || v["ref_protected"] == "true");
    for (k, x) in [
        ("project_id", "10"),
        ("project_path", PROJECT),
        ("namespace_id", "4"),
        ("namespace_path", "downops"),
        ("pipeline_source", "push"),
        ("ref_type", "branch"),
        ("ref", "main"),
        ("ref_path", "refs/heads/main"),
    ] {
        ensure!(v[k] == x || v[k].as_u64().is_some_and(|n| n.to_string() == x))
    }
    Ok(())
}
fn authority(a: &V) -> Result<()> {
    ensure!(
        a["policies"] == json!([ROLE])
            && (a.get("token_policies").is_none() || a["token_policies"] == json!([ROLE]))
            && (a["identity_policies"].is_null() || a["identity_policies"] == json!([]))
            && a["token_type"] == "service"
            && matches!(a["lease_duration"].as_u64(), Some(1..=300))
    );
    Ok(())
}
fn renew(c: &Client) -> Result<()> {
    let t = var("VAULT_TOKEN")?;
    ensure!(
        t.split_once('.')
            .is_some_and(|(kind, rest)| kind == "hvs" && !rest.is_empty())
            && password(&t)
    );
    let lookup = || {
        request(
            c.get(format!("{VAULT}/auth/token/lookup-self"))
                .header("X-Vault-Token", &t),
        )
    };
    lookup()?;
    request(
        c.post(format!("{VAULT}/auth/token/renew-self"))
            .header("X-Vault-Token", &t)
            .json(&json!({})),
    )?;
    let after = lookup()?;
    let ttl = after["data"]["ttl"].as_u64().context("ttl")?;
    ensure!(
        ttl > 0
            && ttl
                >= after["data"]["period"]
                    .as_u64()
                    .unwrap_or_default()
                    .saturating_sub(120)
    );
    read(c, &t, HARBOR)?;
    println!("VAULT_RENEW_RESULT={{\"verified\":true,\"ttl_after\":{ttl}}}");
    Ok(())
}
// Explicit child environment: never forward CI variables to build tools.
fn cmd(program: &str, timeout: u32) -> Command {
    let mut q = Command::new("timeout");
    q.env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .args(["-k", "5", &timeout.to_string(), program]);
    q
}
fn run(q: &mut Command, input: &[u8]) -> Result<Vec<u8>> {
    let mut child = q
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let sent = child.stdin.take().context("stdin")?.write_all(input);
    let o = child.wait_with_output()?;
    sent?;
    if !o.status.success() {
        // Never forward raw command output, candidate prose or environment values.
        let text = String::from_utf8_lossy(&o.stderr).to_ascii_lowercase();
        let category = [
            "no space left",
            "timeout",
            "connection refused",
            "no such host",
            "failed to resolve",
            "error: could not compile",
            "checksum",
            "exit code: 137",
            "certificate",
            "failed to solve",
            "failed to fetch",
            "unauthorized",
            "not found",
        ]
        .into_iter()
        .find(|item| text.contains(*item))
        .unwrap_or("unclassified");
        eprintln!("Command failed: {category}");
    }
    ensure!(o.status.success() && o.stdout.len() <= 16 * 1024 * 1024);
    Ok(o.stdout)
}
fn docker(args: &[&str]) -> Command {
    let mut q = cmd("docker", 1800);
    q.env("DOCKER_HOST", "tcp://docker:2375").args(args);
    q
}
fn dock(args: &[&str]) -> Result<Vec<u8>> {
    run(&mut docker(args), &[])
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("controller failure")));
    if let Err(e) = execute() {
        eprintln!(
            "Prompt CI refused operation ({} contexts)",
            e.chain().count()
        );
        std::process::exit(1)
    }
}
fn execute() -> Result<()> {
    let action = env::args().nth(1).context("operation")?;
    let c = client()?;
    for (k, x) in [
        ("CI_PROJECT_ID", "10"),
        ("CI_PROJECT_PATH", PROJECT),
        ("CI_PROJECT_NAMESPACE_ID", "4"),
        ("CI_PROJECT_NAMESPACE", "downops"),
    ] {
        ensure!(var(k)? == x)
    }
    if action == "renew" {
        ensure!(var("VAULT_RENEW_ONLY")? == "1" && var("CI_COMMIT_REF_PROTECTED")? == "true");
        return renew(&c);
    }
    ensure!(
        env::var("VAULT_RENEW_ONLY").as_deref() != Ok("1")
            && env::var("CI_COMMIT_TAG").unwrap_or_default().is_empty()
    );
    let head = var("CI_COMMIT_SHA")?;
    let pipeline = var("CI_PIPELINE_ID")?;
    ensure!(sha(&head) && head[..8] == var("CI_COMMIT_SHORT_SHA")? && number(&pipeline));
    let mr = var("CI_PIPELINE_SOURCE")? == "merge_request_event";
    if mr {
        ensure!(
            matches!(action.as_str(), "build" | "scan")
                && var("CI_MERGE_REQUEST_SOURCE_PROJECT_ID")? == "10"
                && var("CI_MERGE_REQUEST_TARGET_BRANCH_NAME")? == "main"
        )
    } else {
        ensure!(
            var("CI_PIPELINE_SOURCE")? == "push"
                && var("CI_COMMIT_BRANCH")? == "main"
                && var("CI_COMMIT_REF_NAME")? == "main"
                && var("CI_COMMIT_REF_PROTECTED")? == "true"
        )
    }
    let dir = tempfile::tempdir()?;
    if action == "deploy" {
        let jwt = var("VAULT_GITOPS_ID_TOKEN")?;
        claims(&jwt)?;
        let pass = lease(&c, ROLE, &jwt, |token, a| {
            authority(a)?;
            let record = read(
                &c,
                token,
                "downops/data/services/gitlab/gitops/instance-010",
            )?;
            let pass = field(&record, "GITOPS_PUSH_TOKEN")?;
            ensure!(record.as_object().is_some_and(|m| m.len() == 1) && password(pass));
            Ok(pass.to_owned())
        })?;
        return repo::Git::new(dir.path(), &pass, true)?.deploy(&c, &head, &pipeline);
    }
    let job = var("CI_JOB_TOKEN")?;
    let git = repo::Git::new(dir.path(), &job, false)?;
    let identity = || git.candidate(&c, &head, &pipeline, mr, &job);
    let id = identity()?;
    let source = dir.path().join("data");
    git.extract(&head, &source, action != "build")?;
    match action.as_str() {
        "build" => evidence::build(&source, &id, mr)?,
        "scan" => scan::scan(&c, &source, &id, mr)?,
        "publish" => evidence::publish(&c, &source, &id)?,
        _ => bail!("operation"),
    }
    ensure!(identity()? == id);
    println!("{action} verified {head}");
    Ok(())
}

#[cfg(test)]
mod tests;
