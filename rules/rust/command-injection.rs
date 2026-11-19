// Test cases for berite.rust.command-injection (opengrep --test). AGPL-3.0, see LICENSE.
use std::process::Command;

async fn axum_ping(Query(p): Query<Ping>) -> String {
    // ruleid: berite.rust.command-injection
    let out = Command::new("sh").arg("-c").arg(format!("ping -c 1 {}", p.host)).output().unwrap();
    // ok: berite.rust.command-injection
    let out = Command::new("ping").arg("-c").arg("1").arg("--").arg(&p.host).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

async fn actix_tool(path: web::Path<String>) -> HttpResponse {
    let tool = path.into_inner();
    // ruleid: berite.rust.command-injection
    let out = std::process::Command::new(&tool).output().unwrap();
    HttpResponse::Ok().body(out.stdout)
}

async fn actix_win(req: HttpRequest) -> HttpResponse {
    let q = req.query_string();
    let mut c = tokio::process::Command::new("cmd");
    // ruleid: berite.rust.command-injection
    c.args(["/C", q]);
    HttpResponse::Ok().finish()
}

#[post("/convert", data = "<form>")]
async fn rocket_convert(form: Form<Convert>) -> String {
    let script = format!("convert {} out.png", form.file);
    // ruleid: berite.rust.command-injection
    Command::new("bash").args(["-c", &script]).status().unwrap();
    // ok: berite.rust.command-injection
    Command::new("bash").args(["-c", "convert in.png out.png"]).status().unwrap();
    String::new()
}

fn startup(cfg: &Config) {
    // ok: berite.rust.command-injection
    Command::new(&cfg.helper).arg("--version").status().unwrap();
}

// QA-D67-02: Axum's raw body extractor
async fn axum_run_body(State(st): State<AppState>, body: String) -> String {
    // ruleid: berite.rust.command-injection
    let out = Command::new(body).output().unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

async fn spawn_helper(cfg: &Config, name: String) {
    // ok: berite.rust.command-injection
    Command::new(name).status().unwrap();
}

// D67-09: a fixed program from a constant format!, the request value only as an argument
#[get("/i/{user}")]
async fn actix_report(user: web::Path<String>) -> HttpResponse {
    // ok: berite.rust.command-injection
    let out = Command::new(format!("{}/bin/report", ROOT)).args(["--user", user.trim()]).output().unwrap();
    HttpResponse::Ok().body(out.stdout)
}

// D67-10: a Rocket parameter with a lifetime
#[get("/run/<name>")]
fn rocket_run<'r>(name: &'r str) -> String {
    // ruleid: berite.rust.command-injection
    let o = Command::new(name).output().unwrap();
    String::from_utf8_lossy(&o.stdout).into_owned()
}
