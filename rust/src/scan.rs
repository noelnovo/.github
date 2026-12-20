use super::*;
use uuid::Uuid;
const SCANNER: &str = "sonarsource/sonar-scanner-cli@sha256:38207bba3d98c8ce6f6c051ea2b9f05a24480da78c9ee5945ceafc3d9de02b88";
fn dt(c: &Client, creds: &V, raw: &[u8]) -> Result<()> {
    let project = Uuid::parse_str(field(creds, "DT_PROJECT_UUID")?)?;
    let url = field(creds, "DT_URL")?.trim_end_matches('/');
    let key = field(creds, "DT_API_KEY")?;
    let get = |path: &str| {
        request(
            c.get(format!("{url}/api/v1/{path}"))
                .header("X-Api-Key", key),
        )
    };
    let result = request(
        c.put(format!("{url}/api/v1/bom"))
            .header("X-Api-Key", key)
            .json(&json!({"project":project.to_string(),"bom":STANDARD.encode(raw)})),
    )?;
    let token = Uuid::parse_str(field(&result, "token")?)?;
    for i in 0..120 {
        let s = get(&format!("event/token/{token}"))?;
        if s["processing"] == false {
            break;
        }
        ensure!(i < 119 && s["processing"] == true);
        std::thread::sleep(Duration::from_secs(5))
    }
    let mut offset = 0;
    loop {
        let rows = get(&format!(
            "finding/project/{project}?suppressed=false&offset={offset}&limit=100"
        ))?;
        let list = rows.as_array().context("findings")?;
        for item in list {
            field(&item["vulnerability"], "severity")?;
        }
        offset += list.len();
        if list.len() < 100 {
            break;
        }
        ensure!(offset < 1_000_000)
    }
    let m = get(&format!("metrics/project/{project}/current"))?;
    let failures = m["policyViolationsFail"].as_u64().context("metrics")?;
    println!("DT completed: {offset} findings, {failures} policy failures");
    Ok(())
}
fn scanner(src: &Path, sq: &V) -> Result<String> {
    let key = field(sq, "SONAR_PROJECT_KEY")?;
    let mut q = docker(&[
        "create",
        "--name",
        "scanner",
        "--entrypoint",
        "sonar-scanner",
        "-e",
        "SONAR_TOKEN",
        "-e",
        "SONAR_HOST_URL",
        "-e",
        "SONAR_USER_HOME=/tmp/sonar",
        SCANNER,
        &format!("-Dsonar.projectKey={key}"),
        "-Dsonar.qualitygate.wait=true",
        "-Dsonar.qualitygate.timeout=300",
    ]);
    run(
        q.env("SONAR_TOKEN", field(sq, "SONAR_TOKEN")?)
            .env("SONAR_HOST_URL", field(sq, "SONAR_HOST_URL")?),
        &[],
    )?;
    let result = (|| -> Result<String> {
        dock(&["cp", &format!("{}/.", src.display()), "scanner:/usr/src/"])?;
        dock(&["start", "--attach", "scanner"])?;
        let report = src.join("report-task.txt");
        ensure!(!report.exists());
        dock(&[
            "cp",
            "scanner:/usr/src/.scannerwork/report-task.txt",
            report.to_str().context("report")?,
        ])?;
        let m = report.symlink_metadata()?;
        ensure!(m.is_file() && m.len() < 65536);
        let data = fs::read_to_string(report)?;
        let mut ids = data.lines().filter_map(|s| s.strip_prefix("ceTaskId="));
        let id = ids.next().context("task")?;
        ensure!(!id.is_empty() && ids.next().is_none());
        Ok(id.to_string())
    })();
    dock(&["rm", "-f", "scanner"])?;
    result
}
fn gate(expected: &V, status: &V) -> Result<()> {
    ensure!(status["status"] == "OK");
    let actual = status["conditions"].as_array().context("conditions")?;
    let mut seen = std::collections::BTreeSet::new();
    for e in expected["conditions"].as_array().context("gate")? {
        let k = field(e, "metric")?;
        if !k.starts_with("new_dependencytrack_") && !k.starts_with("dependencytrack_") {
            continue;
        }
        ensure!(seen.insert(k));
        let mut matches = actual.iter().filter(|x| x["metricKey"] == k);
        let a = matches.next().context("metric")?;
        ensure!(
            matches.next().is_none()
                && a["status"] == "OK"
                && field(a, "comparator")? == field(e, "op")?
        );
        let value = field(a, "actualValue")?.parse::<u64>()?;
        let threshold = field(a, "errorThreshold")?.parse::<u64>()?;
        ensure!(threshold == field(e, "error")?.parse::<u64>()?);
        println!("{k}={value} threshold={threshold}");
    }
    ensure!(!seen.is_empty());
    Ok(())
}
fn endpoint(v: &V, key: &str) -> Result<()> {
    let u = reqwest::Url::parse(field(v, key)?)?;
    ensure!(
        u.scheme() == "https"
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none()
    );
    Ok(())
}
// A server without the Rust analyzer could otherwise return a JS-only green gate.
// The measures endpoint is latest-only: bracket it with the exact CE analysis.
fn measured(src: &Path, result: &V) -> Result<()> {
    let files = result["components"].as_array().context("file measures")?;
    ensure!(result["paging"]["total"].as_u64() == Some(files.len() as u64));
    for report in ["rust.lcov", "lcov.info"] {
        let data = fs::read_to_string(src.join("coverage").join(report))?;
        let mut covered = 0u64;
        for path in data.lines().filter_map(|x| x.strip_prefix("SF:")) {
            let file = files
                .iter()
                .find(|f| f["path"] == path)
                .context("unindexed source")?;
            let measures = file["measures"].as_array().context("measures")?;
            let value = |metric: &str| -> Result<u64> {
                let m = measures
                    .iter()
                    .find(|m| m["metric"] == metric)
                    .context("missing coverage")?;
                Ok(field(m, "value")?.parse()?)
            };
            let total = value("lines_to_cover")?;
            let missed = value("uncovered_lines")?;
            ensure!(total > 0 && missed <= total);
            covered = covered
                .checked_add(total - missed)
                .context("coverage total")?;
        }
        ensure!(covered > 0);
    }
    Ok(())
}
pub fn scan(c: &Client, src: &Path, id: &V, mr: bool) -> Result<()> {
    let (raw, _) = evidence::artifacts(src, id, mr, true)?;
    let head = field(id, "head")?;
    // No Cargo workspace, candidate scanner configuration or build scripts in scanner.
    for p in ["rust/Cargo.toml", "rust/Cargo.lock"] {
        fs::remove_file(src.join(p))?;
    }
    fs::write(
        src.join("sonar-project.properties"),
        format!(
            "sonar.sources=rust/src,app/static,Dockerfile\nsonar.tests=rust/tests,tests\nsonar.sourceEncoding=UTF-8\nsonar.scm.disabled=true\nsonar.scm.revision={head}\nsonar.javascript.lcov.reportPaths=coverage/lcov.info\nsonar.rust.lcov.reportPaths=coverage/rust.lcov\n"
        ),
    )?;
    let role = if mr {
        "security-ci-prompt-mr"
    } else {
        "security-ci-prompt-push-generic"
    };
    let (upload, sq, reader, settings) = lease(c, role, &var("VAULT_ID_TOKEN")?, |t, _| {
        let get = |s: &str| read(c, t, &format!("downops/data/services/{s}/instance-004"));
        Ok((
            get("dependency-track/clients")?,
            get("sonarqube/clients")?,
            get("dependency-track/sonarqube")?,
            get("sonarqube/project-settings")?,
        ))
    })?;
    endpoint(&upload, "DT_URL")?;
    endpoint(&sq, "SONAR_HOST_URL")?;
    for k in ["DT_PROJECT_UUID", "DT_URL"] {
        ensure!(field(&upload, k)? == field(&reader, k)?)
    }
    for k in ["SONAR_PROJECT_KEY", "SONAR_HOST_URL"] {
        ensure!(field(&sq, k)? == field(&settings, k)?)
    }
    let key = field(&settings, "SONAR_PROJECT_KEY")?;
    ensure!(key == "prompt-gateway");
    let url = field(&settings, "SONAR_HOST_URL")?.trim_end_matches('/');
    let auth = field(&settings, "SONAR_SETTINGS_TOKEN")?;
    dt(c, &upload, &raw)?;
    for (k, v) in [
        ("url", "DT_URL"),
        ("project.uuid", "DT_PROJECT_UUID"),
        ("api.key", "DT_API_KEY"),
    ] {
        request(
            c.post(format!("{url}/api/settings/set"))
                .basic_auth(auth, Some(""))
                .form(&[
                    ("component", key),
                    ("key", &format!("sonar.dependencytrack.{k}")),
                    ("value", field(&reader, v)?),
                ]),
        )?;
    }
    let get = |p: &str, k: &str, v: &str| {
        request(
            c.get(format!("{url}/api/{p}"))
                .basic_auth(auth, Some(""))
                .query(&[(k, v)]),
        )
    };
    let assigned = get("qualitygates/get_by_project", "project", key)?;
    let expected = get(
        "qualitygates/show",
        "name",
        field(&assigned["qualityGate"], "name")?,
    )?;
    let task = get("ce/task", "id", &scanner(src, &sq)?)?;
    let task = &task["task"];
    ensure!(task["status"] == "SUCCESS" && task["componentKey"] == key);
    let status = get(
        "qualitygates/project_status",
        "analysisId",
        field(task, "analysisId")?,
    )?;
    gate(&expected, &status["projectStatus"])?;
    let latest = || -> Result<()> {
        let history = get("project_analyses/search", "project", key)?;
        let last = &history["analyses"][0];
        ensure!(last["key"] == task["analysisId"] && last["revision"] == head);
        Ok(())
    };
    latest()?;
    let measures = request(
        c.get(format!("{url}/api/measures/component_tree"))
            .basic_auth(auth, Some(""))
            .query(&[
                ("component", key),
                ("qualifiers", "FIL"),
                ("metricKeys", "lines_to_cover,uncovered_lines"),
                ("ps", "500"),
            ]),
    )?;
    measured(src, &measures)?;
    latest()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_languages_must_be_measured() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        fs::create_dir(root.join("coverage")).unwrap();
        let mut response = json!({"paging":{"total":2},"components":[]});
        for (report, path) in [
            ("rust.lcov", "rust/src/main.rs"),
            ("lcov.info", "app/static/token.js"),
        ] {
            fs::write(root.join("coverage").join(report), format!("SF:{path}\n")).unwrap();
            response["components"].as_array_mut().unwrap().push(json!({"path":path,"measures":[{"metric":"lines_to_cover","value":"4"},{"metric":"uncovered_lines","value":"1"}]}));
        }
        measured(root, &response).unwrap();
        response["components"][0]["measures"][1]["value"] = json!("4");
        assert!(measured(root, &response).is_err());
        response["components"].as_array_mut().unwrap().remove(0);
        response["paging"]["total"] = json!(1);
        assert!(measured(root, &response).is_err());
    }
    #[test]
    fn required_metrics() {
        let mut expected = json!({"conditions":[]});
        let mut status = json!({"status":"OK","conditions":[]});
        assert!(gate(&expected, &status).is_err());
        for k in [
            "dependencytrack_fixed_high",
            "new_dependencytrack_fixed_high",
        ] {
            expected["conditions"]
                .as_array_mut()
                .unwrap()
                .push(json!({"metric":k,"op":"GT","error":"0"}));
            assert!(gate(&expected, &status).is_err());
            status["conditions"].as_array_mut().unwrap().push(json!({"metricKey":k,"comparator":"GT","status":"OK","errorThreshold":"0","actualValue":"0"}));
            assert!(gate(&expected, &status).is_ok())
        }
        for (k, x) in [
            ("status", "ERROR"),
            ("actualValue", "NaN"),
            ("errorThreshold", "1"),
            ("comparator", "LT"),
        ] {
            let mut bad = status.clone();
            bad["conditions"][0][k] = json!(x);
            assert!(gate(&expected, &bad).is_err())
        }
    }
}
