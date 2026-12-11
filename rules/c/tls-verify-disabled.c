#include <curl/curl.h>
#include <openssl/ssl.h>

SSL_CTX *client_ctx(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  // ruleid: berite.c.tls-verify-disabled
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  return ctx;
}

SSL_CTX *client_ctx_ok(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  // ok: berite.c.tls-verify-disabled
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  return ctx;
}

SSL_CTX *server_ctx(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  // ok: berite.c.tls-verify-disabled
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  return ctx;
}

int serve(SSL *ssl) {
  // ok: berite.c.tls-verify-disabled
  SSL_set_verify(ssl, SSL_VERIFY_NONE, NULL);
  return SSL_accept(ssl);
}

void fetch(const char *url, int insecure) {
  CURL *c = curl_easy_init();
  curl_easy_setopt(c, CURLOPT_URL, url);
  // ruleid: berite.c.tls-verify-disabled
  curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0L);
  // ruleid: berite.c.tls-verify-disabled
  curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 0);
  // ok: berite.c.tls-verify-disabled
  curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);
  // ok: berite.c.tls-verify-disabled
  curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L);
  // ok: berite.c.tls-verify-disabled
  curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, insecure ? 0L : 1L);
  curl_easy_perform(c);
}
