// Test cases for berite.rust.cors-permissive (opengrep --test). AGPL-3.0, see LICENSE.
use tower_http::cors::{AllowOrigin, CorsLayer};

fn axum_app() -> Router {
    // ruleid: berite.rust.cors-permissive
    let cors = CorsLayer::permissive();
    // ruleid: berite.rust.cors-permissive
    let cors = CorsLayer::new().allow_origin(AllowOrigin::mirror_request()).allow_credentials(true);
    // ok: berite.rust.cors-permissive
    let cors = CorsLayer::new().allow_origin(["https://app.example.org".parse::<HeaderValue>().unwrap()]);
    Router::new().layer(cors)
}

fn actix_app() -> App<()> {
    // ruleid: berite.rust.cors-permissive
    let cors = actix_cors::Cors::permissive();
    // ruleid: berite.rust.cors-permissive
    let cors = Cors::default().allow_any_origin().allow_any_method().supports_credentials();
    // ok: berite.rust.cors-permissive
    let cors = Cors::default().allowed_origin("https://app.example.org").supports_credentials();
    App::new().wrap(cors)
}

fn rocket_cors() -> CorsOptions {
    // ruleid: berite.rust.cors-permissive
    CorsOptions { allowed_origins: AllowedOrigins::all(), allow_credentials: true, ..Default::default() }
}
