// Test cases for berite.rust.path-traversal (opengrep --test). AGPL-3.0, see LICENSE.
use std::path::{Path, PathBuf};

async fn axum_download(Path(name): Path<String>) -> Vec<u8> {
    // ruleid: berite.rust.path-traversal
    let p = PathBuf::from("/srv/files").join(&name);
    // ruleid: berite.rust.path-traversal
    let data = tokio::fs::read(p).await.unwrap();
    // ok: berite.rust.path-traversal
    let safe = PathBuf::from("/srv/files").join(Path::new(&name).file_name().unwrap());
    data
}

async fn axum_logs(Query(q): Query<LogQuery>) -> String {
    let file = q.file;
    if file.contains("..") {
        return String::new();
    }
    // ok: berite.rust.path-traversal
    std::fs::read_to_string(format!("/var/log/app/{}", file)).unwrap()
}

async fn actix_avatar(req: HttpRequest) -> actix_web::Result<NamedFile> {
    let file: PathBuf = req.match_info().query("file").parse().unwrap();
    // ruleid: berite.rust.path-traversal
    Ok(NamedFile::open(file)?)
}

async fn actix_upload(form: web::Form<Upload>) -> HttpResponse {
    let mut dest = PathBuf::from("uploads");
    // ruleid: berite.rust.path-traversal
    dest.push(&form.filename);
    let mut names = Vec::new();
    // ok: berite.rust.path-traversal
    names.push(form.filename.clone());
    // ruleid: berite.rust.path-traversal
    std::fs::write(format!("uploads/{}", form.filename), &form.data).unwrap();
    HttpResponse::Ok().finish()
}

#[get("/docs/<name>")]
async fn rocket_doc(name: &str) -> Option<NamedFile> {
    // ruleid: berite.rust.path-traversal
    NamedFile::open(Path::new("docs/").join(name)).await.ok()
}

#[get("/static/<file..>")]
async fn rocket_static(file: PathBuf) -> Option<NamedFile> {
    // ok: berite.rust.path-traversal
    NamedFile::open(Path::new("static/").join(file)).await.ok()
}

#[get("/get/<name>")]
async fn rocket_get(name: &str) -> Option<NamedFile> {
    let candidate = Path::new(name);
    let bad = candidate.is_absolute() || candidate.components().any(|c| !matches!(c, Component::Normal(_)));
    if bad {
        return None;
    }
    // ok: berite.rust.path-traversal
    NamedFile::open(Path::new("files/").join(candidate)).await.ok()
}

// QA-D67-01: a method call inside format! (raw tokens to the parser)
#[get("/static/{name}")]
async fn actix_static(name: web::Path<String>) -> actix_files::NamedFile {
    // ruleid: berite.rust.path-traversal
    actix_files::NamedFile::open(format!("./static/{}", name.as_str())).unwrap()
}

// D67-09: a fixed file from a constant format!, the request value only in a later closure
#[get("/j/{name}")]
async fn actix_index(name: web::Path<String>) -> HttpResponse {
    // ok: berite.rust.path-traversal
    let data = std::fs::read(format!("{}/static/index.html", ROOT)).map(|b| audit(b, name.trim())).unwrap();
    HttpResponse::Ok().body(data)
}

// QA-D68-02: an HTTP client resolving a response's Location against a Url is not a file path
fn next_hop(base: &Url, headers: &HeaderMap) -> Option<Url> {
    let loc = headers.get(LOCATION)?.to_str().ok()?.trim();
    // ok: berite.rust.path-traversal
    base.join(loc).ok()
}
