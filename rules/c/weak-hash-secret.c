#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/sha.h>
#include <string.h>

void store(const char *password, const unsigned char *salt) {
  unsigned char out[MD5_DIGEST_LENGTH];
  // ruleid: berite.c.weak-hash-secret
  MD5((const unsigned char *)password, strlen(password), out);
  SHA_CTX c;
  SHA1_Init(&c);
  // ruleid: berite.c.weak-hash-secret
  SHA1_Update(&c, salt, 16);
  SHA1_Final(out, &c);
}

void evp(const char *api_token) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  unsigned char out[EVP_MAX_MD_SIZE];
  unsigned int n;
  EVP_DigestInit_ex(ctx, EVP_sha1(), NULL);
  // ruleid: berite.c.weak-hash-secret
  EVP_DigestUpdate(ctx, api_token, strlen(api_token));
  EVP_DigestFinal_ex(ctx, out, &n);
}

void evp_ok(const char *api_token) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
  // ok: berite.c.weak-hash-secret
  EVP_DigestUpdate(ctx, api_token, strlen(api_token));
}

void checksum(const unsigned char *file_data, size_t len) {
  unsigned char out[MD5_DIGEST_LENGTH];
  // ok: berite.c.weak-hash-secret
  MD5(file_data, len, out);
  // ok: berite.c.weak-hash-secret
  SHA256((const unsigned char *)"password", 8, out);
}
