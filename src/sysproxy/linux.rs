use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::process::Command;

const ROOT: &str = "org.gnome.system.proxy";

#[derive(Serialize, Deserialize)]
struct Change {
    schema: String,
    field: String,
    before: String,
    after: String,
}

#[derive(Serialize, Deserialize)]
pub struct Snapshot(Vec<Change>);

fn call(args: &[&str]) -> Result<String> {
    let output = Command::new("gsettings").args(args).output()?;
    ensure!(
        output.status.success() && output.stderr.is_empty(),
        "系统代理需要可用的 GNOME 代理设置服务"
    );
    Ok(String::from_utf8_lossy(&output.stdout).trim().into())
}

pub fn capture(port: u16) -> Result<Snapshot> {
    let mut changes = Vec::new();
    for protocol in ["http", "https", "socks"] {
        let schema = format!("{ROOT}.{protocol}");
        for (field, after) in [("host", "'127.0.0.1'".into()), ("port", port.to_string())] {
            let before = call(&["get", &schema, field])?;
            changes.push(Change {
                schema: schema.clone(),
                field: field.into(),
                before,
                after,
            });
        }
    }
    changes.push(Change {
        schema: ROOT.into(),
        field: "mode".into(),
        before: call(&["get", ROOT, "mode"])?,
        after: "'manual'".into(),
    });
    Ok(Snapshot(changes))
}

pub fn activate(snapshot: &Snapshot) -> Result<()> {
    for change in &snapshot.0 {
        call(&["set", &change.schema, &change.field, &change.after])?;
    }
    Ok(())
}

pub fn restore(snapshot: &Snapshot) -> Result<()> {
    let mut result = Ok(());
    for change in snapshot.0.iter().rev() {
        let restore = || -> Result<()> {
            let current = call(&["get", &change.schema, &change.field])?;
            if current == change.after {
                call(&["set", &change.schema, &change.field, &change.before])?;
            }
            Ok(())
        };
        if let Err(error) = restore() {
            result = Err(error);
        }
    }
    result
}
