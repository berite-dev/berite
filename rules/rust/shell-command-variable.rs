// Test cases for berite.rust.shell-command-variable (opengrep --test). AGPL-3.0, see LICENSE.
use std::process::Command;

const SCRIPT: &str = "make clean";

fn post_process(job: &Job, artifact: &str) {
    // ruleid: berite.rust.shell-command-variable
    Command::new("/bin/sh").arg("-c").arg(&job.settings.post_command).env("ARTIFACT", artifact).status().unwrap();
    // ok: berite.rust.shell-command-variable
    Command::new("/bin/sh").arg("-c").arg(SCRIPT).status().unwrap();
    // ok: berite.rust.shell-command-variable
    Command::new("/bin/sh").arg("-c").arg("make clean").status().unwrap();
}

fn hook(cmd_line: String) {
    let mut c = Command::new("cmd");
    // ruleid: berite.rust.shell-command-variable
    c.args(["/C", &cmd_line]);
    // ok: berite.rust.shell-command-variable
    Command::new(&cmd_line).status().unwrap();
}

// request data is command-injection's finding; a value from elsewhere in the same handler is still this rule's
async fn axum_hook(Query(p): Query<Hook>, State(cfg): State<Config>) -> String {
    // ok: berite.rust.shell-command-variable
    Command::new("/bin/sh").arg("-c").arg(&p.command).status().unwrap();
    // ruleid: berite.rust.shell-command-variable
    Command::new("/bin/sh").arg("-c").arg(&cfg.post_command).status().unwrap();
    String::new()
}
