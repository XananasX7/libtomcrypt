/* LibTomCrypt, modular cryptographic library -- Tom St Denis */
/* SPDX-License-Identifier: Unlicense */
/* test the ciphers and hashes using their built-in self-tests */

#include <tomcrypt_test.h>

static int do_hash_test(const struct ltc_hash_descriptor *desc, hash_state *md, hash_state *md2, unsigned long n)
{
   hash_state md3_, *md3 = &md3_;
   char pt[] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
   unsigned long ptlen = sizeof(pt);
   unsigned long ptlen_part1 = (ptlen*2)/3;
   unsigned long ptlen_part2 = (ptlen - ptlen_part1) / 2;
   unsigned char buf[2][MAXBLOCKSIZE];
   void *pt0 = pt, *pt1 = (pt + ptlen_part1);
   void *pt2 = (pt + ptlen_part1 + ptlen_part2);

   desc->init(md);
   desc->process(md, pt0, ptlen_part1);
   XMEMCPY(md2, md, sizeof(*md));
   desc->process(md, pt1, ptlen_part2);
   desc->process(md2, pt1, ptlen_part2);
   XMEMCPY(md3, md2, sizeof(*md2));
   desc->process(md, pt2, ptlen - ptlen_part1 - ptlen_part2);
   desc->process(md3, pt2, ptlen - ptlen_part1 - ptlen_part2);
   desc->done(md, buf[0]);
   desc->done(md3, buf[1]);
   if (ltc_compare_testvector(buf[1], desc->hashsize, buf[0], desc->hashsize, desc->name, n)) {
      return CRYPT_FAIL_TESTVECTOR;
   }
   return CRYPT_OK;
}

static int unaligned_hash_md_tests(void)
{
   unsigned char md_buf[sizeof(hash_state) + 16];
   unsigned long n;
   hash_state md;
   for (n = 0; n < 16; n+=8) {
      hash_state *md2 = (void*)&md_buf[n];
      int x;
      for (x = 0; x < TAB_SIZE && hash_descriptor[x].name != NULL; x++) {
         DO(do_hash_test(&hash_descriptor[x], &md, md2, n));
      }

      if (shani_is_supported()) {
#if defined(LTC_SHA256) && defined(LTC_SHA256_X86)
         DO(do_hash_test(&sha256_x86_desc, &md, md2, n));
#endif
#if defined(LTC_SHA224) && defined(LTC_SHA224_X86)
         DO(do_hash_test(&sha224_x86_desc, &md, md2, n));
#endif
#if defined(LTC_SHA1) && defined(LTC_SHA1_X86)
         DO(do_hash_test(&sha1_x86_desc, &md, md2, n));
#endif
      }
   }
   return CRYPT_OK;
}

int cipher_hash_test(void)
{
   int           x;

   /* test block ciphers */
   for (x = 0; x < TAB_SIZE && cipher_descriptor[x].name != NULL; x++) {
      DOX(cipher_descriptor[x].test(), cipher_descriptor[x].name);
   }

   /* explicit AES-NI test */
#if defined(LTC_AES_NI)
   if (aesni_is_supported()) {
      DO(aesni_test());
   }
   DO(rijndael_test());
#endif
#if defined(LTC_RIJNDAEL)
#ifndef ENCRYPT_ONLY
   DO(aes_test());
#else
   DO(aes_enc_test());
#endif
#endif

   /* test stream ciphers */
#ifdef LTC_CHACHA
   DO(chacha_test());
#endif
#ifdef LTC_XCHACHA20
   DO(xchacha20_test());
#endif
#ifdef LTC_SALSA20
   DO(salsa20_test());
#endif
#ifdef LTC_XSALSA20
   DO(xsalsa20_test());
#endif
#ifdef LTC_SOSEMANUK
   DO(sosemanuk_test());
#endif
#ifdef LTC_RABBIT
   DO(rabbit_test());
#endif
#ifdef LTC_RC4_STREAM
   DO(rc4_stream_test());
#endif
#ifdef LTC_SOBER128_STREAM
   DO(sober128_stream_test());
#endif

   /* test hashes */
   for (x = 0; x < TAB_SIZE && hash_descriptor[x].name != NULL; x++) {
      DOX(hash_descriptor[x].test(), hash_descriptor[x].name);
   }

   /* explicit SHA-NI + portable implementations tests */
   if (shani_is_supported()) {
#if defined(LTC_SHA256) && defined(LTC_SHA256_X86)
      DO(sha256_x86_test());
#endif
#if defined(LTC_SHA224) && defined(LTC_SHA224_X86)
      DO(sha224_x86_test());
#endif
#if defined(LTC_SHA1) && defined(LTC_SHA1_X86)
      DO(sha1_x86_test());
#endif
   }
#if defined(LTC_SHA256)
   DO(sha256_c_test());
#endif
#if defined(LTC_SHA224)
   DO(sha224_c_test());
#endif
#if defined(LTC_SHA1)
   DO(sha1_c_test());
#endif
#ifdef LTC_SHA3
   /* SHAKE128 + SHAKE256 tests are a bit special */
   DOX(sha3_shake_test(), "sha3_shake");
#endif
#ifdef LTC_TURBO_SHAKE
   DO(turbo_shake_test());
#endif
#ifdef LTC_KANGAROO_TWELVE
   DO(kangaroo_twelve_test());
#endif

   DO(unaligned_hash_md_tests());

   return 0;
}
