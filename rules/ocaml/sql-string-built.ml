let find_user db name =
  (* ruleid: berite.ocaml.sql-string-built *)
  Sqlite3.exec db ~cb:print_row ("SELECT * FROM users WHERE name = '" ^ name ^ "'")

let delete_user conn name =
  let sql = Printf.sprintf "DELETE FROM users WHERE name = '%s'" name in
  (* ruleid: berite.ocaml.sql-string-built *)
  conn#exec sql

let order_by conn column =
  (* ruleid: berite.ocaml.sql-string-built *)
  conn#exec ~expect:[Postgresql.Tuples_ok] ("SELECT * FROM users ORDER BY " ^ column)

let find_user_ok db name =
  let stmt = Sqlite3.prepare db "SELECT * FROM users WHERE name = ?" in
  ignore (Sqlite3.bind_text stmt 1 name);
  (* ok: berite.ocaml.sql-string-built *)
  Sqlite3.exec db "DELETE FROM sessions WHERE expired = 1"

let delete_user_ok conn name =
  (* ok: berite.ocaml.sql-string-built *)
  conn#exec ~params:[| name |] "DELETE FROM users WHERE name = $1"

let constant conn =
  (* ok: berite.ocaml.sql-string-built *)
  conn#exec ("SELECT id, name " ^ "FROM users")
