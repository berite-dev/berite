register <- function(con, name, password) {
  # ruleid: berite.r.weak-hash
  h <- digest::digest(password, serialize = FALSE)
  # ruleid: berite.r.weak-hash
  h2 <- openssl::sha1(password)
  # ok: berite.r.weak-hash
  h3 <- sodium::password_store(password)
  dbExecute(con, "INSERT INTO users VALUES (?, ?)", params = list(name, h3))
}

hash_password <- function(pw) {
  # ruleid: berite.r.weak-hash
  digest(pw, algo = "md5", serialize = FALSE)
}

cache_key <- function(x) {
  # ok: berite.r.weak-hash
  digest::digest(x)
}

hash_password_ok <- function(pw) {
  # ok: berite.r.weak-hash
  digest(pw, algo = "sha256", serialize = FALSE)
}
