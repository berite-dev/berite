// Test cases for berite.rust.template-injection (opengrep --test). AGPL-3.0, see LICENSE.
use tera::{Context, Tera};

async fn axum_preview(Json(body): Json<Preview>) -> String {
    // ruleid: berite.rust.template-injection
    Tera::one_off(&body.template, &Context::new(), true).unwrap()
}

async fn actix_card(form: web::Form<Card>, hb: web::Data<Handlebars<'_>>) -> HttpResponse {
    // ruleid: berite.rust.template-injection
    let out = hb.render_template(&form.layout, &json!({"name": "x"})).unwrap();
    // ok: berite.rust.template-injection
    let out = hb.render("card", &json!({ "name": form.name })).unwrap();
    HttpResponse::Ok().body(out)
}

#[post("/mail", data = "<form>")]
fn rocket_mail(form: Form<Mail>, env: &State<minijinja::Environment<'static>>) -> String {
    // ruleid: berite.rust.template-injection
    env.render_str(&form.body, minijinja::context! {}).unwrap()
}
