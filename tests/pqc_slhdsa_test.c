/* LibTomCrypt, modular cryptographic library -- Tom St Denis */
/* SPDX-License-Identifier: Unlicense */
#include "tomcrypt_test.h"

#ifdef LTC_SLHDSA

/* OpenSSL 4.0.0 test vectors from test/slh_dsa.inc */
static const char slh_dsa_sha2_128s_0_keygen_priv_hex[] =
   "aa9cc7dca491fc86bcb15a709a15e9b3905c800b6e2fb9b54b6b050ee5e4de9afa5464d1c661fed38b2a51ca3eae71bacae3d1865215e3d3850e8c1b8292bf42";

static const char slh_dsa_sha2_128f_0_keygen_priv_hex[] =
   "e2bdaa37c8cffe5e8d5676c23267890c31441758f573285881cdc82ab911dd8472dc8d26df6ef708f4c41af9fd04b65a8927927229891d47a60d67ecef3d2c17";

static const char slh_dsa_sha2_192s_0_keygen_priv_hex[] =
   "442e446e73330afb98704656328f4dd7334f8a9ab4d92cbe790f91c2e92a81afee0a7ec45a3d609346276f5a328755a17dd41608f59e492668d81d03441394fe"
   "7a8e7e58705d7632ba8bc66d04c99ee5c721e4ff4bbe7815ccf923e81e10c475";

static const char slh_dsa_sha2_192f_0_keygen_priv_hex[] =
   "942dd588b0e0636060b1023baf1df36002b9d3c7256904f948596f0f2f17505585f022423433b3a3ef50977b98b01e8e3e1d7dcf880c2ea3c8872122a996d5d6"
   "233bdfbd57fa641fad3c81bbe6778b1f788195131b3fca91854ff3b075bf0009";

static const char slh_dsa_sha2_256s_0_keygen_priv_hex[] =
   "ae6ca8664ec0b9179d4e33c4defe01fcd589f60ba4502fe7416f2acd96e139f13fda2069147f44eabd5bbf29c74a20cb0f0cc2a12bab5834b773530af504900a"
   "134d5ed3c60b46344a84a45d4683b1ac55fb22886ba9478ea9ca93f27b9aa2c27c5c9908f086e57956f85de84b438ef1f082cd176dff3c5b8be710bc8699a143";

static const char slh_dsa_sha2_256f_0_keygen_priv_hex[] =
   "37d1806dd090353064a982276aebd20e7318f36b17ec5209d4006651760ca043896630d51c45a8f7c1da31192f41204deb71bbc4fb47700a91ec47bb4acf3a38"
   "dabbd00112520e60061da23f4c83a5c475a0ad3ab75f59e5c7b8ce2430deb480c07849dd9f8d993dce5685d0840134bd11592055f74cde3aa9e7d25b33c31067";

static const char slh_dsa_shake_128s_0_keygen_priv_hex[] =
   "ecd0a05696c2ec6bfe85b8b1b2022486bfd8732b1a42cea236e9822aa9e724e637d664792198176c12e8121ccf69e684fcf6ffe2a04243dc3e8ed3ee6e44cdef";

static const char slh_dsa_shake_128f_0_keygen_priv_hex[] =
   "bbc74306f75dc2daf7372b3c9841a4d6852c17b459f1692b8e9a1a0dace5ba26380c99304a0ddd32f344b95144e1fdef60bbc2340e08770fb41a80a76cb08e34";

static const char slh_dsa_shake_192s_0_keygen_priv_hex[] =
   "2d5748b1acda8299e2e905545d2e66dfcec02461bc3673dd9d830416b1b82a665dd435a3f3a8e2124df59a0e2bc2ec73633ff65c724ae17045c094617549081c"
   "940f2ef4d4a10e7559c7503fe1e96fb67b0e32acdcf712fbef610f8d21daac86";

static const char slh_dsa_shake_192f_0_keygen_priv_hex[] =
   "3b7889d254f5ad87882dacbf3c58495667401601ec4739797e935cbc27f3d7cd627b611cbef7546c7f27751e18155cc4266b6fb56bd0d922e0482700a4280cc1"
   "f07052804a8f46fded3954ba0a9da45d0d18867437777f60211bb9cd03a60d4b";

static const char slh_dsa_shake_256s_0_keygen_priv_hex[] =
   "a653918fa557b5250d11e96a74f5d8c62b5ff67152acf227aaf4bf5211aa600e961b4e679ceb9d4e24df86ed22f405d8ede5623672f4737fc2fb65f8bf3b556c"
   "315a5e795b701676e6b8309c89cc6ad0c3d69ff4f7f432dc61329fbb1be6069f0887b1a8f1b3a8b9770a0871630e46dd0479c5bd123e8eeb6be70f2999c466a1";

static const char slh_dsa_shake_256f_0_keygen_priv_hex[] =
   "d50f77713cf59193fe5f10b8aaf1876b0d3e7e4181ed3fae346876269801758436c22b81940403157446d44f04c09fd28df72c6d4021b271544055783081b7c0"
   "46d2ac50751a0c71ec850bb7d16a679a66901eee05389d4615940efd89c0182fdebcfbf3527cc768c5ec6cb5b6cc10a674390745d8612d0920187df658d3b7ef";

static int s_decode_hex(const char *hex, unsigned char *buf, unsigned long *len)
{
   return base16_decode(hex, XSTRLEN(hex), buf, len);
}

static int s_slhdsa_sign_verify(int alg)
{
   slhdsa_key key, pubkey, imported_priv, imported_pub;
   const unsigned char msg[] = "test message for SLH-DSA";
   unsigned char *sig, *pk_buf, *sk_buf, *std_buf, *cmp_buf;
   unsigned long siglen, sig_sz, pklen, pk_sz, sklen, sk_sz, stdlen, std_sz, cmplen;
   int stat, prng_idx;

   prng_idx = find_prng("yarrow");

   DO(slhdsa_get_sizes(alg, &pk_sz, &sk_sz, &sig_sz, NULL, NULL));

   sig = XMALLOC(sig_sz);
   pk_buf = XMALLOC(pk_sz);
   sk_buf = XMALLOC(sk_sz);
   std_sz = sk_sz + 128uL;
   std_buf = XMALLOC(std_sz);
   cmp_buf = XMALLOC(sk_sz);
   ENSURE(sig != NULL && pk_buf != NULL && sk_buf != NULL && std_buf != NULL && cmp_buf != NULL);
   XMEMSET(&key, 0, sizeof(key));
   XMEMSET(&pubkey, 0, sizeof(pubkey));
   XMEMSET(&imported_priv, 0, sizeof(imported_priv));
   XMEMSET(&imported_pub, 0, sizeof(imported_pub));

   /* keygen */
   DO(slhdsa_make_key(&yarrow_prng, prng_idx, alg, &key));
   ENSURE(key.type == PK_PRIVATE);

   /* export/import private key in PKCS#8 format */
   stdlen = std_sz;
   DO(slhdsa_export(std_buf, &stdlen, PK_PRIVATE | PK_STD, &key));
   DO(slhdsa_import_pkcs8(std_buf, stdlen, NULL, &imported_priv));

   /* sign */
   siglen = sig_sz;
   DO(slhdsa_sign(msg, sizeof(msg), sig, &siglen, NULL, 0,
                  &yarrow_prng, prng_idx, &key));
   ENSURE(siglen == sig_sz);

   sklen = sk_sz;
   DO(slhdsa_export_raw(sk_buf, &sklen, PK_PRIVATE, &key));
   cmplen = sk_sz;
   DO(slhdsa_export_raw(cmp_buf, &cmplen, PK_PRIVATE, &imported_priv));
   COMPARE_TESTVECTOR(cmp_buf, cmplen, sk_buf, sklen, "SLH-DSA private std round-trip", alg);

   /* export/import public key */
   pklen = pk_sz;
   DO(slhdsa_export_raw(pk_buf, &pklen, PK_PUBLIC, &key));
   DO(slhdsa_import_raw(pk_buf, pklen, PK_PUBLIC, alg, &pubkey));

   cmplen = pk_sz;
   DO(slhdsa_export_raw(cmp_buf, &cmplen, PK_PUBLIC, &imported_priv));
   COMPARE_TESTVECTOR(cmp_buf, cmplen, pk_buf, pklen, "SLH-DSA public from imported private", alg);

   /* export/import public key in SubjectPublicKeyInfo format */
   stdlen = std_sz;
   DO(slhdsa_export(std_buf, &stdlen, PK_PUBLIC | PK_STD, &key));
   DO(slhdsa_import(std_buf, stdlen, &imported_pub));
   cmplen = pk_sz;
   DO(slhdsa_export_raw(cmp_buf, &cmplen, PK_PUBLIC, &imported_pub));
   COMPARE_TESTVECTOR(cmp_buf, cmplen, pk_buf, pklen, "SLH-DSA public std round-trip", alg);

   /* sign/verify with exported/imported std keys */
   siglen = sig_sz;
   DO(slhdsa_sign(msg, sizeof(msg), sig, &siglen, NULL, 0,
                  &yarrow_prng, prng_idx, &imported_priv));
   stat = 0;
   DO(slhdsa_verify(sig, siglen, msg, sizeof(msg), NULL, 0, &stat, &imported_pub));
   ENSURE(stat == 1);

   /* verify */
   stat = 0;
   DO(slhdsa_verify(sig, siglen, msg, sizeof(msg), NULL, 0, &stat, &pubkey));
   ENSURE(stat == 1);

   /* corrupted sig must fail */
   sig[0] ^= 1;
   stat = 1;
   DO(slhdsa_verify(sig, siglen, msg, sizeof(msg), NULL, 0, &stat, &pubkey));
   ENSURE(stat == 0);

   /* export/import private key round-trip */
   sklen = sk_sz;
   DO(slhdsa_export_raw(sk_buf, &sklen, PK_PRIVATE, &key));
   slhdsa_free(&key);
   DO(slhdsa_import_raw(sk_buf, sklen, PK_PRIVATE, alg, &key));

   /* sign again after reimport */
   sig[0] ^= 1;
   siglen = sig_sz;
   DO(slhdsa_sign(msg, sizeof(msg), sig, &siglen, NULL, 0,
                  &yarrow_prng, prng_idx, &key));
   stat = 0;
   DO(slhdsa_verify(sig, siglen, msg, sizeof(msg), NULL, 0, &stat, &pubkey));
   ENSURE(stat == 1);

   slhdsa_free(&key);
   slhdsa_free(&pubkey);
   slhdsa_free(&imported_priv);
   slhdsa_free(&imported_pub);
   XFREE(sig);
   XFREE(pk_buf);
   XFREE(sk_buf);
   XFREE(std_buf);
   XFREE(cmp_buf);
   return CRYPT_OK;
}

static int s_slhdsa_sizes_test(void)
{
   unsigned long pk, sk, sig, opt, seed;

   /* SHA-2 variants */
   DO(slhdsa_get_sizes(LTC_SLHDSA_SHA2_128S, &pk, &sk, &sig, &opt, &seed));
   ENSURE(pk == 32 && sk == 64 && sig == 7856 && opt == 16 && seed == 48);
   DO(slhdsa_get_sizes(LTC_SLHDSA_SHA2_128F, &pk, &sk, &sig, &opt, &seed));
   ENSURE(pk == 32 && sk == 64 && sig == 17088 && opt == 16 && seed == 48);
   DO(slhdsa_get_sizes(LTC_SLHDSA_SHA2_192S, &pk, &sk, &sig, &opt, &seed));
   ENSURE(pk == 48 && sk == 96 && sig == 16224 && opt == 24 && seed == 72);
   DO(slhdsa_get_sizes(LTC_SLHDSA_SHA2_192F, &pk, &sk, &sig, &opt, &seed));
   ENSURE(pk == 48 && sk == 96 && sig == 35664 && opt == 24 && seed == 72);
   DO(slhdsa_get_sizes(LTC_SLHDSA_SHA2_256S, &pk, &sk, &sig, &opt, &seed));
   ENSURE(pk == 64 && sk == 128 && sig == 29792 && opt == 32 && seed == 96);
   DO(slhdsa_get_sizes(LTC_SLHDSA_SHA2_256F, &pk, &sk, &sig, &opt, &seed));
   ENSURE(pk == 64 && sk == 128 && sig == 49856 && opt == 32 && seed == 96);

   /* SHAKE variants */
   DO(slhdsa_get_sizes(LTC_SLHDSA_SHAKE_128S, &pk, &sk, &sig, &opt, &seed));
   ENSURE(pk == 32 && sk == 64 && sig == 7856 && opt == 16 && seed == 48);
   DO(slhdsa_get_sizes(LTC_SLHDSA_SHAKE_128F, &pk, &sk, &sig, &opt, &seed));
   ENSURE(pk == 32 && sk == 64 && sig == 17088 && opt == 16 && seed == 48);
   DO(slhdsa_get_sizes(LTC_SLHDSA_SHAKE_192S, &pk, &sk, &sig, &opt, &seed));
   ENSURE(pk == 48 && sk == 96 && sig == 16224 && opt == 24 && seed == 72);
   DO(slhdsa_get_sizes(LTC_SLHDSA_SHAKE_192F, &pk, &sk, &sig, &opt, &seed));
   ENSURE(pk == 48 && sk == 96 && sig == 35664 && opt == 24 && seed == 72);
   DO(slhdsa_get_sizes(LTC_SLHDSA_SHAKE_256S, &pk, &sk, &sig, &opt, &seed));
   ENSURE(pk == 64 && sk == 128 && sig == 29792 && opt == 32 && seed == 96);
   DO(slhdsa_get_sizes(LTC_SLHDSA_SHAKE_256F, &pk, &sk, &sig, &opt, &seed));
   ENSURE(pk == 64 && sk == 128 && sig == 49856 && opt == 32 && seed == 96);

   SHOULD_FAIL(slhdsa_get_sizes(99, &pk, &sk, &sig, &opt, &seed));

   return CRYPT_OK;
}

static int s_slhdsa_openssl_keygen_test(void)
{
   static const struct {
      int alg;
      const char *priv_hex;
   } vectors[] = {
      { LTC_SLHDSA_SHA2_128S,  slh_dsa_sha2_128s_0_keygen_priv_hex  },
      { LTC_SLHDSA_SHA2_128F,  slh_dsa_sha2_128f_0_keygen_priv_hex  },
      { LTC_SLHDSA_SHA2_192S,  slh_dsa_sha2_192s_0_keygen_priv_hex  },
      { LTC_SLHDSA_SHA2_192F,  slh_dsa_sha2_192f_0_keygen_priv_hex  },
      { LTC_SLHDSA_SHA2_256S,  slh_dsa_sha2_256s_0_keygen_priv_hex  },
      { LTC_SLHDSA_SHA2_256F,  slh_dsa_sha2_256f_0_keygen_priv_hex  },
      { LTC_SLHDSA_SHAKE_128S, slh_dsa_shake_128s_0_keygen_priv_hex },
      { LTC_SLHDSA_SHAKE_128F, slh_dsa_shake_128f_0_keygen_priv_hex },
      { LTC_SLHDSA_SHAKE_192S, slh_dsa_shake_192s_0_keygen_priv_hex },
      { LTC_SLHDSA_SHAKE_192F, slh_dsa_shake_192f_0_keygen_priv_hex },
      { LTC_SLHDSA_SHAKE_256S, slh_dsa_shake_256s_0_keygen_priv_hex },
      { LTC_SLHDSA_SHAKE_256F, slh_dsa_shake_256f_0_keygen_priv_hex }
   };
   unsigned char sk[128], pk[64], expected[128];
   unsigned long sklen, pklen, explen;
   unsigned long n;

   for (n = 0; n < sizeof(vectors) / sizeof(vectors[0]); n++) {
      slhdsa_key key;
      XMEMSET(&key, 0, sizeof(key));

      explen = sizeof(expected);
      DO(s_decode_hex(vectors[n].priv_hex, expected, &explen));

      DO(slhdsa_import_raw(expected, explen, PK_PRIVATE, vectors[n].alg, &key));

      sklen = sizeof(sk);
      DO(slhdsa_export_raw(sk, &sklen, PK_PRIVATE, &key));
      COMPARE_TESTVECTOR(sk, sklen, expected, explen, "SLH-DSA OpenSSL private key", vectors[n].alg);

      pklen = sizeof(pk);
      DO(slhdsa_export_raw(pk, &pklen, PK_PUBLIC, &key));
      COMPARE_TESTVECTOR(pk, pklen, expected + explen / 2, explen / 2, "SLH-DSA OpenSSL public key", vectors[n].alg);

      slhdsa_free(&key);
   }

   return CRYPT_OK;
}

int pqc_slhdsa_test(void)
{
   if (ltc_mp.name == NULL) return CRYPT_NOP;

   DO(s_slhdsa_sizes_test());
   DO(s_slhdsa_openssl_keygen_test());
   /* All 6 fast variants (covers both SHA-2 and SHAKE at all security levels) */
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_SHA2_128F));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_SHA2_192F));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_SHA2_256F));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_SHAKE_128F));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_SHAKE_192F));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_SHAKE_256F));
   /* One small variant to verify S-parameter code paths */
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_SHAKE_128S));
   /* HashSLH-DSA fast variants cover SHA-256, SHA-512, SHAKE128, and SHAKE256 pre-hash paths */
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_HASH_SHA2_128F_WITH_SHA256));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_HASH_SHA2_192F_WITH_SHA512));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_HASH_SHA2_256F_WITH_SHA512));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_HASH_SHAKE_128F_WITH_SHAKE128));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_HASH_SHAKE_192F_WITH_SHAKE256));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_HASH_SHAKE_256F_WITH_SHAKE256));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_HASH_SHAKE_128S_WITH_SHAKE128));
#ifdef LTC_SLHDSA_TEST_SLOW
   /* Remaining small variants (very slow) */
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_SHA2_128S));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_SHA2_192S));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_SHA2_256S));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_SHAKE_192S));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_SHAKE_256S));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_HASH_SHA2_128S_WITH_SHA256));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_HASH_SHA2_192S_WITH_SHA512));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_HASH_SHA2_256S_WITH_SHA512));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_HASH_SHAKE_192S_WITH_SHAKE256));
   DO(s_slhdsa_sign_verify(LTC_SLHDSA_HASH_SHAKE_256S_WITH_SHAKE256));
#endif
   return CRYPT_OK;
}

#else

int pqc_slhdsa_test(void)
{
   return CRYPT_NOP;
}

#endif
