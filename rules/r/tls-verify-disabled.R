fetch <- function(url) {
  # ruleid: berite.r.tls-verify-disabled
  httr::GET(url, httr::config(ssl_verifypeer = FALSE))
}

fetch2 <- function(url) {
  h <- curl::new_handle()
  # ruleid: berite.r.tls-verify-disabled
  curl::handle_setopt(h, ssl_verifypeer = 0L, ssl_verifyhost = 0L)
  curl::curl_fetch_memory(url, handle = h)
}

fetch3 <- function(url) {
  # ruleid: berite.r.tls-verify-disabled
  RCurl::getURL(url, .opts = list(ssl.verifypeer = FALSE))
}

fetch4 <- function(url) {
  # ok: berite.r.tls-verify-disabled
  httr::GET(url, httr::config(ssl_verifypeer = TRUE, cainfo = "/etc/app/ca.pem"))
}
