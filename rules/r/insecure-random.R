new_session <- function(user) {
  # ruleid: berite.r.insecure-random
  session_id <- paste(sample(c(letters, 0:9), 32, replace = TRUE), collapse = "")
  # ruleid: berite.r.insecure-random
  user$reset_code <- sprintf("%06d", sample.int(999999, 1))
  # ok: berite.r.insecure-random
  user$api_key <- sodium::bin2hex(openssl::rand_bytes(32))
  # ok: berite.r.insecure-random
  idx <- sample(nrow(df), 10)
  user
}

make_token <- function() {
  # ruleid: berite.r.insecure-random
  stringi::stri_rand_strings(1, 32)
}

bootstrap <- function(x) {
  # ok: berite.r.insecure-random
  mean(sample(x, replace = TRUE))
}
