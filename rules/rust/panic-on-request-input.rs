// Test cases for berite.rust.panic-on-request-input (opengrep --test). AGPL-3.0, see LICENSE.

async fn axum_page(Query(q): Query<HashMap<String, String>>) -> String {
    let raw = q.get("page").cloned().unwrap_or_default();
    // ruleid: berite.rust.panic-on-request-input
    let page: u32 = raw.parse().unwrap();
    // ok: berite.rust.panic-on-request-input
    let page: u32 = raw.parse().unwrap_or(1);
    page.to_string()
}

async fn actix_id(req: HttpRequest) -> HttpResponse {
    // ruleid: berite.rust.panic-on-request-input
    let id = Uuid::parse_str(req.match_info().get("id").unwrap_or("")).unwrap();
    HttpResponse::Ok().finish()
}

async fn actix_body(body: web::Bytes, req: HttpRequest) -> HttpResponse {
    // ruleid: berite.rust.panic-on-request-input
    let v: Value = serde_json::from_slice(&body).unwrap();
    HttpResponse::Ok().finish()
}

// D68: path-qualified types (Opengrep 2 binds `actix_web::HttpRequest`, 1.x bound `HttpRequest`)
fn actix_n(req: &actix_web::HttpRequest) -> u32 {
    // ruleid: berite.rust.panic-on-request-input
    req.match_info().query("n").parse::<u32>().unwrap()
}

async fn axum_uuid(Path(id): Path<uuid::Uuid>) -> String {
    // ok: berite.rust.panic-on-request-input
    let n: u128 = id.to_string().replace('-', "").parse().unwrap();
    n.to_string()
}

#[get("/n/<n>")]
fn rocket_n(n: &str) -> String {
    // ruleid: berite.rust.panic-on-request-input
    let k = n.parse::<i64>().expect("number");
    // ok: berite.rust.panic-on-request-input
    let k = n.parse::<i64>().map_err(|_| Status::BadRequest);
    String::new()
}

fn config(port: &str) -> u16 {
    // ok: berite.rust.panic-on-request-input
    port.parse().unwrap()
}

#[get("/v?<n>")]
fn rocket_checked(n: &str) -> String {
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) || n.len() > 19 {
        return String::from("bad");
    }
    // ok: berite.rust.panic-on-request-input
    let v: u64 = n.parse().unwrap();
    v.to_string()
}

// QA-D68-02: test code is not a sink
#[cfg(test)]
mod tests {
    fn page_of(req: HttpRequest) -> u32 {
        // ok: berite.rust.panic-on-request-input
        req.match_info().get("page").unwrap_or("").parse().unwrap()
    }

    #[test]
    fn parses() {}
}
