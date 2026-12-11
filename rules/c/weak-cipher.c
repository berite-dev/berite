#include <openssl/des.h>
#include <openssl/evp.h>
#include <openssl/rc4.h>

void encrypt(EVP_CIPHER_CTX *ctx, const unsigned char *key, const unsigned char *iv) {
  // ruleid: berite.c.weak-cipher
  EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, iv);
  // ruleid: berite.c.weak-cipher
  EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL);
  // ruleid: berite.c.weak-cipher
  EVP_EncryptInit_ex(ctx, EVP_rc4(), NULL, key, NULL);
  // ruleid: berite.c.weak-cipher
  const EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, "DES-EDE3-CBC", NULL);
  // ok: berite.c.weak-cipher
  EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
  // ok: berite.c.weak-cipher
  const EVP_CIPHER *g = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
  (void)c;
  (void)g;
}

void legacy(const unsigned char *data, unsigned char *out, long len) {
  RC4_KEY k;
  // ruleid: berite.c.weak-cipher
  RC4_set_key(&k, 16, data);
  DES_cblock key;
  DES_key_schedule ks;
  // ruleid: berite.c.weak-cipher
  DES_set_key_checked(&key, &ks);
}
