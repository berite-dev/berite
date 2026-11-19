// Test cases for berite.rust.ssrf (opengrep --test). AGPL-3.0, see LICENSE.

async fn axum_preview(Query(p): Query<Preview>, State(st): State<AppState>) -> String {
    // ruleid: berite.rust.ssrf
    let body = reqwest::get(&p.url).await.unwrap().text().await.unwrap();
    // ruleid: berite.rust.ssrf
    let r = st.client.get(&p.url).send().await.unwrap();
    // ok: berite.rust.ssrf
    let r = st.client.get(format!("https://api.example.org/items/{}", p.id)).send().await.unwrap();
    body
}

async fn actix_hook(body: web::Json<Hook>, client: web::Data<reqwest::Client>) -> HttpResponse {
    let target = body.callback.clone();
    // ruleid: berite.rust.ssrf
    client.post(target).json(&body.payload).send().await.unwrap();
    HttpResponse::Ok().finish()
}

#[get("/fetch?<url>")]
fn rocket_fetch(url: String) -> String {
    // ruleid: berite.rust.ssrf
    ureq::get(&url).call().unwrap().into_string().unwrap()
}

#[get("/item/<id>")]
async fn rocket_item(id: String, map: &State<HashMap<String, String>>) -> Option<String> {
    // ok: berite.rust.ssrf
    map.get(&id).cloned()
}

// D67-09: the request value only in a header after a constant format! URL
#[get("/h/{id}")]
async fn actix_item_header(id: web::Path<String>, client: web::Data<reqwest::Client>) -> HttpResponse {
    // ok: berite.rust.ssrf
    let r = client.get(format!("{}/v1/items", BASE)).header("X-Item", id.as_str()).send().await;
    HttpResponse::Ok().finish()
}

// QA-D67-02 shape: a raw-body handler (no wrapper type, the name decides)
async fn axum_raw(body: String) -> String {
    // ruleid: berite.rust.ssrf
    reqwest::get(body.trim()).await.unwrap().text().await.unwrap()
}

// QA-D68-02: a client method's (&self) body is the caller's data, not a raw request body
impl Upstream {
    async fn send(&self, body: Bytes) -> Result<u16, Error> {
        let target = String::from_utf8(body.to_vec())?;
        // ok: berite.rust.ssrf
        let resp = self.http.post(target).send().await?;
        Ok(resp.status().as_u16())
    }
}
