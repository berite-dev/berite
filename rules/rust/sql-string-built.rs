// Test cases for berite.rust.sql-string-built (opengrep --test). AGPL-3.0, see LICENSE.
use rusqlite::{params, Connection};

fn purge(conn: &mut PgConnection, table: &str, days: i32) {
    // ruleid: berite.rust.sql-string-built
    diesel::sql_query(format!("DELETE FROM {} WHERE age > {}", table, days)).execute(conn).unwrap();
    // ok: berite.rust.sql-string-built
    diesel::sql_query("DELETE FROM events WHERE age > $1").bind::<Integer, _>(days).execute(conn).unwrap();
}

async fn rename(pool: &PgPool, old: &str, new: &str) {
    let sql = format!("UPDATE tags SET name = '{new}' WHERE name = '{old}'");
    // ruleid: berite.rust.sql-string-built
    sqlx::query(&sql).execute(pool).await.unwrap();
    // ok: berite.rust.sql-string-built
    sqlx::query!("UPDATE tags SET name = $1 WHERE name = $2", new, old).execute(pool).await.unwrap();
    // ok: berite.rust.sql-string-built
    sqlx::query(&format!("SELECT 1")).execute(pool).await.unwrap();
}

fn lookup(db: &Connection, user: &str) {
    let q = "SELECT id FROM users WHERE login = '".to_string() + user + "'";
    // ruleid: berite.rust.sql-string-built
    let id: i64 = db.query_row(&q, [], |r| r.get(0)).unwrap();
    // ok: berite.rust.sql-string-built
    let id: i64 = db.query_row("SELECT id FROM users WHERE login = ?1", params![user], |r| r.get(0)).unwrap();
    // ok: berite.rust.sql-string-built
    db.execute_batch("PRAGMA foreign_keys = ON").unwrap();
}

fn search(store: &Store, name: &str) -> Vec<Row> {
    let q = format!("SELECT id FROM items WHERE name = '{}'", name);
    // ruleid: berite.rust.sql-string-built
    store.query_rows(&q)
}

fn greet(log: &Logger, name: &str) {
    let msg = format!("hello {}", name);
    // ok: berite.rust.sql-string-built
    log.execute_hook(&msg);
}

fn by_owner(conn: &mut PgConnection, owner: &Owner) {
    let q = format!("DELETE FROM notes WHERE owner = '{}'", owner.name.trim());
    // ruleid: berite.rust.sql-string-built
    diesel::sql_query(q).execute(conn).unwrap();
}

fn find(store: &Store, name: &Name) -> Vec<Row> {
    // ruleid: berite.rust.sql-string-built
    store.query_rows(&format!("SELECT id FROM items WHERE name = '{}'", name.as_str()))
}

// request data is sql-injection's finding; a value from elsewhere in the same handler is still this rule's
async fn axum_rename(Query(p): Query<Rename>, State(pool): State<PgPool>) -> String {
    let theirs = format!("UPDATE tags SET name = '{}'", p.name);
    // ok: berite.rust.sql-string-built
    sqlx::query(&theirs).execute(&pool).await.unwrap();
    let tag = load_default_tag();
    let ours = format!("UPDATE tags SET name = '{}'", tag);
    // ruleid: berite.rust.sql-string-built
    sqlx::query(&ours).execute(&pool).await.unwrap();
    String::new()
}
