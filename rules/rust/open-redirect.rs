// Test cases for berite.rust.open-redirect (opengrep --test). AGPL-3.0, see LICENSE.

async fn axum_login_done(Query(p): Query<Next>) -> Redirect {
    // ruleid: berite.rust.open-redirect
    Redirect::to(&p.next)
}

async fn axum_item(Path(id): Path<String>) -> Redirect {
    // ok: berite.rust.open-redirect
    Redirect::permanent(&format!("/items/{}", id))
}

async fn axum_slash(Query(p): Query<Next>) -> Redirect {
    // ruleid: berite.rust.open-redirect
    Redirect::temporary(&format!("/{}", p.next))
}

async fn actix_back(req: HttpRequest) -> HttpResponse {
    let back = req.headers().get("Referer").and_then(|v| v.to_str().ok()).unwrap_or("/");
    // ruleid: berite.rust.open-redirect
    HttpResponse::Found().insert_header((header::LOCATION, back)).finish()
}

#[get("/go?<to>")]
fn rocket_go(to: String) -> Redirect {
    // ruleid: berite.rust.open-redirect
    Redirect::to(to)
}

#[get("/home/<lang>")]
fn rocket_home(lang: String) -> Redirect {
    // ok: berite.rust.open-redirect
    Redirect::to(uri!(index(lang)))
}

#[get("/sso/done?<state>")]
async fn rocket_sso(state: String, conn: DbConn) -> Redirect {
    let flow = SsoFlow::find_by_state(&state, &conn).await.unwrap();
    // ok: berite.rust.open-redirect
    Redirect::to(flow.return_url)
}
