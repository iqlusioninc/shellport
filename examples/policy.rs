//! Reproduce the checked-in policies or verify the complete Kani suite.
//! Run from the Shellport root. See policy/README.md.

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{collections::BTreeMap, env, fs, path::Path, process::Command};

const POLICIES: [&str; 12] = [
    "request",
    "reply",
    "sign",
    "input",
    "paste",
    "reserve",
    "focus",
    "ticket",
    "review",
    "lease",
    "destination",
    "resolution",
];
const GATES: [(&str, u64); 10] = [
    ("journal_identity", 4),
    ("observer_limits", 8),
    ("launch_limits", 6),
    ("job_signature", 7),
    ("shell_signature", 6),
    ("disclosure", 7),
    ("stable_resolution", 4),
    ("input_and_paste", 4),
    ("listener_exclusion", 3),
    ("selected_pane_only", 4),
];

fn run(cmd: &mut Command) -> Result<()> {
    ensure!(cmd.status()?.success(), "command failed: {cmd:?}");
    Ok(())
}

fn generate(repo: &Path, write: bool) -> Result<()> {
    let git = |args: &[&str]| -> Result<String> {
        let result = Command::new("git").current_dir(repo).args(args).output()?;
        ensure!(result.status.success(), "git {args:?} failed");
        Ok(String::from_utf8(result.stdout)?.trim().to_owned())
    };
    let pin = fs::read_to_string("policy/shikaku.rev")?;
    ensure!(
        git(&["rev-parse", "HEAD"])? == pin.trim(),
        "wrong Shikaku revision"
    );
    ensure!(
        git(&["status", "--porcelain", "--", "lean"])?.is_empty(),
        "dirty Shikaku compiler"
    );

    let policy = Path::new("policy").canonicalize()?;
    for file in fs::read_dir(&policy)? {
        let path = file?.path();
        if matches!(
            path.extension().and_then(|x| x.to_str()),
            Some("shk" | "shkc" | "rs")
        ) {
            let name = path
                .file_stem()
                .unwrap()
                .to_str()
                .context("invalid policy name")?;
            ensure!(POLICIES.contains(&name), "unregistered policy {name}");
        }
    }
    let lean = repo.join("lean");
    let output = tempfile::tempdir()?;
    run(Command::new("lake").current_dir(&lean).arg("build"))?;
    for name in POLICIES {
        let source = policy.join(format!("{name}.shk"));
        let bytecode = output.path().join(format!("{name}.shkc"));
        let rust = output.path().join(format!("{name}.rs"));
        for (op, from, to) in [
            ("compile", &source, &bytecode),
            ("specialize", &bytecode, &rust),
        ] {
            run(Command::new("lake")
                .current_dir(&lean)
                .args([
                    "env",
                    "lean",
                    "-DwarningAsError=true",
                    "--run",
                    "Main.lean",
                    op,
                ])
                .arg(from)
                .arg(to))?;
        }
        for path in [bytecode, rust] {
            let stored = policy.join(path.file_name().unwrap());
            if write {
                fs::copy(path, stored)?;
            } else {
                ensure!(
                    fs::read(&stored)? == fs::read(path)?,
                    "stale {}",
                    stored.display()
                );
            }
        }
        println!("{name} OK");
    }
    Ok(())
}

// Kani can exit successfully with unreachable cover statements. Require
// every expected harness by name, including both polarities of each VM check.
fn check_report(report: &Value) -> Result<()> {
    let mut expected = BTreeMap::new();
    for name in POLICIES {
        expected.insert(format!("authority::{name}::matches_vm"), 2);
    }
    for (name, count) in GATES {
        expected.insert(format!("authority::proofs::{name}"), count);
    }
    expected.insert("clipboard::ticket_uses_both_identities".to_owned(), 5);
    expected.insert("observe::gap_is_monotone".to_owned(), 3);
    expected.insert("authority::review_lifetime".to_owned(), 4);
    expected.insert("authority::service_lifetime".to_owned(), 4);
    expected.insert("authority::command::command_limits".to_owned(), 6);
    let total = expected.len();
    let covers = expected.values().sum::<u64>();
    let summary = &report["verification_results"]["summary"];
    ensure!(
        summary["status"] == "completed"
            && summary["executed"] == total
            && summary["successful"] == total
            && summary["total_harnesses"] == total
            && summary["failed"] == 0,
        "incomplete Kani run {summary}"
    );
    for row in report["property_details"]
        .as_array()
        .context("missing property details")?
    {
        let id = row["harness_id"].as_str().context("missing harness name")?;
        let count = expected
            .remove(id)
            .with_context(|| format!("unexpected harness {id}"))?;
        let p = &row["property_details"];
        ensure!(
            p["passed"].as_u64().is_some_and(|n| n > 0)
                && p["failed"] == 0
                && p["solver_error"] == 0
                && p["undetermined"] == 0
                && p["satisfied"] == count
                && p["unsatisfiable"] == 0,
            "expected successful verification and {count} reachable covers for {id}, got {p}"
        );
    }
    ensure!(expected.is_empty(), "missing harnesses {expected:?}");
    println!("{total} harnesses verified, all {covers} cover properties reachable");
    Ok(())
}

fn prove() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("results.json");
    // A VM proof and the disclosure proof can each consume several GiB.
    // Run one solver at a time, independent of Cargo's build parallelism.
    run(Command::new("cargo")
        .args([
            "kani",
            "--lib",
            "--no-default-features",
            "--output-format",
            "terse",
            "-Z",
            "unstable-options",
            "--export-json",
        ])
        .arg(&path))?;
    check_report(&serde_json::from_slice(&fs::read(path)?)?)
}

fn main() -> Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [cmd, repo] if cmd == "check" || cmd == "write" => {
            generate(Path::new(repo), cmd == "write")
        }
        [cmd] if cmd == "prove" => prove(),
        _ => bail!("use check PATH_TO_SHIKAKU, write PATH_TO_SHIKAKU, or prove"),
    }
}
