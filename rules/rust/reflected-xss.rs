// Test cases for berite.rust.reflected-xss (opengrep --test). AGPL-3.0, see LICENSE.

async fn axum_hello(Query(p): Query<Hello>) -> Html<String> {
    // ruleid: berite.rust.reflected-xss
    Html(format!("<h1>Hello {}</h1>", p.name))
}

async fn axum_hello_safe(Query(p): Query<Hello>) -> Html<String> {
    // ok: berite.rust.reflected-xss
    Html(format!("<h1>Hello {}</h1>", html_escape::encode_text(&p.name)))
}

async fn actix_search(q: web::Query<Search>) -> HttpResponse {
    let page = format!("<p>No results for {}</p>", q.term);
    // ruleid: berite.rust.reflected-xss
    HttpResponse::Ok().content_type("text/html; charset=utf-8").body(page)
}

async fn actix_json(q: web::Query<Search>) -> HttpResponse {
    // ok: berite.rust.reflected-xss
    HttpResponse::Ok().content_type("application/json").body(serde_json::to_string(&q.term).unwrap())
}

#[get("/greet/<name>")]
fn rocket_greet(name: &str) -> RawHtml<String> {
    // ruleid: berite.rust.reflected-xss
    RawHtml(format!("<b>{}</b>", name))
}

#[get("/page/<name>")]
fn rocket_page(name: &str, tera: &State<Tera>) -> RawHtml<String> {
    let mut ctx = tera::Context::new();
    ctx.insert("name", name);
    // ok: berite.rust.reflected-xss
    RawHtml(tera.render("page.html", &ctx).unwrap())
}

// QA-D67-03: a qualified route attribute
#[rocket::get("/hi/<name>")]
fn rocket_hi(name: &str) -> RawHtml<String> {
    // ruleid: berite.rust.reflected-xss
    RawHtml(format!("<i>{}</i>", name))
}
