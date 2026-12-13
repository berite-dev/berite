// Test cases for berite.rust.shell-command-built (opengrep --test). AGPL-3.0, see LICENSE.
use std::process::Command;

fn backup(dir: &str, dest: &str) {
    // ruleid: berite.rust.shell-command-built
    Command::new("sh").arg("-c").arg(format!("tar czf {} {}", dest, dir)).status().unwrap();
    // ruleid: berite.rust.shell-command-built
    Command::new("/bin/bash").args(["-c", &format!("du -sh {dir}/cache")]).status().unwrap();
    // ok: berite.rust.shell-command-built
    Command::new("tar").args(["czf", dest, dir]).status().unwrap();
    // ok: berite.rust.shell-command-built
    Command::new("sh").arg("-c").arg("tar czf \"$1\" \"$2\"").arg("sh").arg(dest).arg(dir).status().unwrap();
}

fn windows(name: &str) {
    let mut c = Command::new("cmd");
    // ruleid: berite.rust.shell-command-built
    c.arg("/C").arg("del ".to_string() + name);
    // ok: berite.rust.shell-command-built
    c.arg("/C").arg(format!("dir"));
}

// request data is command-injection's finding; a value from elsewhere in the same handler is still this rule's
async fn axum_backup(Query(p): Query<Backup>, State(cfg): State<Config>) -> String {
    // ok: berite.rust.shell-command-built
    Command::new("sh").arg("-c").arg(format!("tar czf /tmp/b.tgz {}", p.dir)).status().unwrap();
    // ruleid: berite.rust.shell-command-built
    Command::new("sh").arg("-c").arg(format!("tar czf /tmp/b.tgz {}", cfg.dir)).status().unwrap();
    String::new()
}
