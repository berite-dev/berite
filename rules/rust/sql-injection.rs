// Test cases for berite.rust.sql-injection (opengrep --test). AGPL-3.0, see LICENSE.
use axum::extract::{Path, Query};
use diesel::prelude::*;

async fn axum_users(Query(p): Query<Search>, State(pool): State<PgPool>) -> String {
    let q = format!("SELECT * FROM users WHERE name = '{}'", p.name);
    // ruleid: berite.rust.sql-injection
    let rows = sqlx::query(&q).fetch_all(&pool).await;
    // ok: berite.rust.sql-injection
    let rows = sqlx::query("SELECT * FROM users WHERE name = $1").bind(&p.name).fetch_all(&pool).await;
    // ok: berite.rust.sql-injection
    let rows = sqlx::query!("SELECT * FROM users WHERE name = $1", p.name).fetch_all(&pool).await;
    String::new()
}

async fn axum_by_id(Path(id): Path<i64>, State(pool): State<PgPool>) -> String {
    // ok: berite.rust.sql-injection
    let n = sqlx::query_scalar::<_, i64>(&format!("SELECT count(*) FROM t WHERE id = {}", id)).fetch_one(&pool).await;
    String::new()
}

async fn actix_items(q: web::Query<Filter>, pool: web::Data<DbPool>) -> HttpResponse {
    let mut conn = pool.get().unwrap();
    // ruleid: berite.rust.sql-injection
    let items = diesel::sql_query(format!("SELECT * FROM items ORDER BY {}", q.sort)).load::<Item>(&mut conn);
    // ok: berite.rust.sql-injection
    let items = items::table.filter(items::name.eq(&q.sort)).load::<Item>(&mut conn);
    HttpResponse::Ok().finish()
}

async fn actix_raw(req: HttpRequest, db: web::Data<Connection>) -> HttpResponse {
    let name = req.match_info().get("name").unwrap_or("");
    // ruleid: berite.rust.sql-injection
    db.execute(&("DELETE FROM notes WHERE owner = '".to_string() + name + "'"), []).unwrap();
    // ok: berite.rust.sql-injection
    db.execute("DELETE FROM notes WHERE owner = ?1", params![name]).unwrap();
    HttpResponse::Ok().finish()
}

#[get("/search?<term>")]
async fn rocket_search(term: String, db: DbConn) -> String {
    let stmt = format!("SELECT id FROM posts WHERE title LIKE '%{}%'", term);
    // ruleid: berite.rust.sql-injection
    db.run(move |pg| pg.batch_execute(&stmt)).await.ok();
    String::new()
}

fn not_a_handler(name: String, c: &mut PgConnection) {
    // ok: berite.rust.sql-injection
    diesel::sql_query(format!("SELECT * FROM {}", name)).execute(c).unwrap();
}

// QA-D67-01: a method call or an index inside format! (raw tokens to the parser)
#[delete("/notes/{owner}")]
async fn actix_drop_notes(pool: web::Data<Pool>, owner: web::Path<String>) -> HttpResponse {
    let stmt = format!("DELETE FROM notes WHERE owner = '{}'", owner.into_inner());
    // ruleid: berite.rust.sql-injection
    diesel::sql_query(stmt).execute(&mut pool.get().unwrap()).unwrap();
    HttpResponse::Ok().finish()
}

async fn axum_by_tag(Query(p): Query<HashMap<String, String>>, State(pool): State<PgPool>) -> String {
    let stmt = format!("SELECT id FROM posts WHERE tag = '{}' AND n > {}", LIMIT, p["tag"].to_lowercase());
    // ruleid: berite.rust.sql-injection
    sqlx::query(&stmt).execute(&pool).await.ok();
    let fixed = format!("SELECT id FROM posts WHERE tag = '{}'", DEFAULT_TAG.trim());
    // ok: berite.rust.sql-injection
    sqlx::query(&fixed).execute(&pool).await.ok();
    String::new()
}

async fn axum_by_owner(Path(owner): Path<String>, State(pool): State<PgPool>) -> String {
    let stmt = format!("DELETE FROM notes WHERE owner = '{}'", owner.trim());
    // ruleid: berite.rust.sql-injection
    sqlx::query(&stmt).execute(&pool).await.ok();
    // ok: berite.rust.sql-injection
    sqlx::query("DELETE FROM notes WHERE owner = $1").bind(owner.trim()).execute(&pool).await.ok();
    // ok: berite.rust.sql-injection
    sqlx::query!("DELETE FROM notes WHERE owner = $1", owner.trim()).execute(&pool).await.ok();
    String::new()
}

// D67-09: a constant format! with the request value bound later in the same call is no source
#[get("/a/{id}")]
async fn actix_rename(id: web::Path<String>, conn: web::Data<Connection>) -> HttpResponse {
    // ok: berite.rust.sql-injection
    conn.execute(&format!("UPDATE t SET {} = ?1 WHERE id = ?2", "name"), params!["x", id.trim()]).unwrap();
    HttpResponse::Ok().finish()
}
