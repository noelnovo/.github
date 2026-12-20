use super::*;
use regex::Regex;
const MANIFEST: &str = "k8s/app.yaml";
const IMAGE: &str = "registry.int.downops.win/downops/prompt-gateway:";
pub fn tag(raw: &str, head: &str) -> Result<String> {
    let s = raw.strip_suffix('\n').unwrap_or(raw);
    ensure!(raw.len() <= 64 && Regex::new(r"^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}$")?.is_match(s));
    Ok(format!("{s}-{}", &head[..8]))
}
fn rewrite(text: &str, desired: &str) -> Result<String> {
    ensure!(text.len() <= 512 * 1024 && !text.contains('\0'));
    let line =
        Regex::new(r#"^[ \t]*image:[ \t]*(["']?)([^\s"']+)(["']?)[ \t]*(?:#[^\r\n]*)?\r?\n?$"#)?;
    let valid = Regex::new(r"^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}-[a-f0-9]{8}$")?;
    ensure!(valid.is_match(desired.strip_prefix(IMAGE).context("image")?));
    let mut found = false;
    let mut out = String::new();
    for s in text.split_inclusive('\n') {
        if s.trim_start().starts_with("image:") {
            let m = line.captures(s).context("image line")?;
            ensure!(m[1] == m[3]);
            if let Some(old) = m[2].strip_prefix(IMAGE) {
                ensure!(!found && valid.is_match(old));
                found = true;
                out.push_str(&s.replacen(&m[2], desired, 1));
                continue;
            }
        }
        out.push_str(s)
    }
    ensure!(found);
    Ok(out)
}
pub struct Git<'a> {
    root: &'a Path,
    pass: &'a str,
    deploy: bool,
}
impl<'a> Git<'a> {
    pub fn new(root: &'a Path, pass: &'a str, deploy: bool) -> Result<Self> {
        let g = Self { root, pass, deploy };
        g.get(&["init", "-q", "--template="])?;
        g.get(&[
            "remote",
            "add",
            "origin",
            "https://gitlab.int.downops.win/downops/prompt-gateway.git",
        ])?;
        Ok(g)
    }
    fn call(&self, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
        let mut q = cmd("git", 45);
        q.current_dir(self.root).env("HOME",self.root).env("GIT_CONFIG_GLOBAL","/dev/null").env("GIT_CONFIG_NOSYSTEM","1").env("GIT_TERMINAL_PROMPT","0").env("GIT_ALLOW_PROTOCOL","https").env("GIT_INDEX_FILE",self.root.join("index"))
 .env("USER_NAME",if self.deploy{"oauth2"}else{"gitlab-ci-token"}).env("CI_PASS",self.pass)
 .args(["-c","user.name=prompt-gateway-ci","-c","user.email=ci@downops.win","-c","core.hooksPath=/dev/null","-c","core.fsmonitor=false","-c","core.attributesFile=/dev/null","-c","http.sslVerify=true","-c","http.followRedirects=false","-c","fetch.recurseSubmodules=false","-c","submodule.recurse=false","-c","commit.gpgsign=false","-c","credential.helper=","-c",r#"credential.helper=!f() { if [ "$1" = get ]; then printf 'username=%s\npassword=%s\n' "$USER_NAME" "$CI_PASS"; fi; }; f"#]).args(args);
        run(&mut q, input)
    }
    fn get(&self, args: &[&str]) -> Result<String> {
        Ok(String::from_utf8(self.call(args, &[])?)?)
    }
    fn oid(&self, args: &[&str], input: &[u8]) -> Result<String> {
        let s = String::from_utf8(self.call(args, input)?)?
            .trim()
            .to_owned();
        ensure!(sha(&s));
        Ok(s)
    }
    fn fetch(&self, r: &str) -> Result<String> {
        self.get(&["fetch", "--no-tags", "-q", "origin", r])?;
        self.oid(&["rev-parse", "FETCH_HEAD"], &[])
    }
    pub fn candidate(
        &self,
        c: &Client,
        head: &str,
        pipeline: &str,
        mr: bool,
        job: &str,
    ) -> Result<V> {
        if mr {
            let iid = var("CI_MERGE_REQUEST_IID")?;
            ensure!(number(&iid));
            let m = request(
                c.get(format!(
                    "https://gitlab.int.downops.win/api/v4/projects/10/merge_requests/{iid}"
                ))
                .header("JOB-TOKEN", job),
            )?;
            ensure!(
                m["state"] == "opened"
                    && m["sha"] == head
                    && m["target_branch"] == "main"
                    && m["source_project_id"] == 10
                    && m["target_project_id"] == 10
            );
            ensure!(self.fetch(&format!("refs/merge-requests/{iid}/head"))? == head)
        }
        let base = self.fetch("refs/heads/main")?;
        if mr {
            self.get(&["merge-base", "--is-ancestor", &base, head])?;
        } else {
            ensure!(base == head)
        }
        Ok(
            json!({"project":"10","event":var("CI_PIPELINE_SOURCE")?,"pipeline":pipeline,"head":head,"base":base,"target":"main"}),
        )
    }
    // Read immutable Git objects, never honor export-ignore, hooks, filters or source symlinks.
    pub fn extract(&self, head: &str, dest: &Path, scanner: bool) -> Result<()> {
        fs::create_dir(dest)?;
        let mut total = 0;
        for (i, row) in self
            .get(&["ls-tree", "-rz", head])?
            .split_terminator('\0')
            .enumerate()
        {
            let (meta, name) = row.split_once('\t').context("tree")?;
            let (mode, oid) = meta.split_once(" blob ").context("blob")?;
            ensure!(
                i < 20000
                    && matches!(mode, "100644" | "100755")
                    && sha(oid)
                    && !name.contains('\\')
                    && name
                        .split('/')
                        .all(|x| !matches!(x, "" | "." | ".." | ".git"))
            );
            let root = name.split('/').next().context("path")?;
            ensure!(root != "security-output");
            if scanner
                && matches!(
                    root,
                    ".scannerwork"
                        | "sonar-project.properties"
                        | "coverage"
                        | "bom.json"
                        | ".cargo"
                )
            {
                continue;
            }
            if scanner
                && (name.ends_with("/build.rs")
                    || (name.ends_with("Cargo.toml") && name != "rust/Cargo.toml")
                    || name.split('/').any(|x| x == ".cargo"))
            {
                bail!("unexpected project build configuration")
            }
            let data = self.call(&["cat-file", "blob", oid], &[])?;
            total += data.len();
            ensure!(total <= 128 * 1024 * 1024);
            let p = dest.join(name);
            fs::create_dir_all(p.parent().context("parent")?)?;
            fs::File::create_new(&p)?.write_all(&data)?;
            #[cfg(unix)]
            if !scanner && mode == "100755" {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(p, fs::Permissions::from_mode(0o755))?
            }
        }
        Ok(())
    }
    fn blob(&self, rev: &str, path: &str) -> Result<String> {
        let line = self.get(&["ls-tree", "-z", rev, "--", path])?;
        ensure!(
            line.starts_with("100644 blob ")
                && line.ends_with(&format!("\t{path}\0"))
                && line.matches('\0').count() == 1
        );
        self.get(&["cat-file", "blob", &format!("{rev}:{path}")])
    }
    fn guard(&self, head: &str, current: &str) -> Result<()> {
        self.get(&["merge-base", "--is-ancestor", head, current])?;
        let range = self.get(&[
            "rev-list",
            "--parents",
            "--max-count=51",
            &format!("{head}..{current}"),
        ])?;
        ensure!((1..=50).contains(&range.lines().count()));
        for row in range.lines() {
            let p: Vec<_> = row.split_whitespace().collect();
            ensure!(
                p.len() == 2
                    && self.get(&[
                        "diff-tree",
                        "--no-commit-id",
                        "--name-only",
                        "-r",
                        "-z",
                        p[0]
                    ])? == "k8s/app.yaml\0"
            )
        }
        Ok(())
    }
    pub fn deploy(&self, c: &Client, head: &str, pipeline: &str) -> Result<()> {
        ensure!(self.fetch(head)? == head);
        let tag = tag(&self.blob(head, "VERSION")?, head)?;
        let desired = format!("{IMAGE}{tag}");
        for attempt in 1..=3 {
            let current = self.fetch("refs/heads/main")?;
            let old = self.blob(&current, MANIFEST)?;
            let new = rewrite(&old, &desired)?;
            ensure!(rewrite(&new, &desired)? == new);
            if current != head {
                self.guard(head, &current)?;
                ensure!(old == new)
            }
            let revision = if old == new {
                current
            } else {
                self.get(&["read-tree", &current])?;
                let blob = self.oid(
                    &["hash-object", "-w", "--stdin", "--no-filters"],
                    new.as_bytes(),
                )?;
                self.get(&[
                    "update-index",
                    "--cacheinfo",
                    &format!("100644,{blob},{MANIFEST}"),
                ])?;
                let tree = self.oid(&["write-tree"], &[])?;
                let commit = self.oid(
                    &["commit-tree", &tree, "-p", &current],
                    format!("deploy: {tag} [skip ci]\n\nPipeline {pipeline}\n").as_bytes(),
                )?;
                if self
                    .get(&[
                        "push",
                        "--porcelain",
                        "origin",
                        &format!("{commit}:refs/heads/main"),
                    ])
                    .is_err()
                {
                    continue;
                }
                commit
            };
            let payload = json!({"object_kind":"push","ref":"refs/heads/main","after":revision,"project":{"web_url":"https://10.2.0.11/downops/prompt-gateway"},"repository":{"url":"ssh://git@10.2.0.11:2222/downops/prompt-gateway.git"}});
            ensure!(
                c.post("https://argocd.int.downops.win/api/webhook")
                    .header("X-Gitlab-Event", "Push Hook")
                    .json(&payload)
                    .send()?
                    .status()
                    == 200
            );
            println!(
                "{}",
                json!({"revision":revision,"desired_image":desired,"attempts":attempt,"gitops_updated":old!=new,"already_desired":old==new,"argocd_refresh_accepted":true})
            );
            return Ok(());
        }
        bail!("push failed")
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_image() {
        let desired = format!("{IMAGE}1.0.0-abcd1234");
        let old = format!(" image: '{IMAGE}0.2.1-12345678' # note\r\n");
        let changed = rewrite(&old, &desired).unwrap();
        assert_eq!(changed, format!(" image: '{desired}' # note\r\n"));
        assert_eq!(rewrite(&changed, &desired).unwrap(), changed);
        for bad in [
            old.repeat(2),
            old.replace(IMAGE, "legacy:"),
            old.replace("12345678", "latest"),
            old.replace("' #", " #"),
        ] {
            assert!(rewrite(&bad, &desired).is_err())
        }
    }
    #[test]
    fn strict_version() {
        for bad in ["1.0", "01.0.0", "1.0.0\n\n", "1.0.0 "] {
            assert!(tag(bad, "12345678").is_err())
        }
    }
}
