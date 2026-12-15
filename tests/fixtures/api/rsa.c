#include <openssl/rsa.h>  /* @expect PQ001 */
int main(void) {
    RSA_generate_key_ex(rsa, 1024, e, NULL); /* @expect PQ001 PQ301 */
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); /* @expect PQ002 */
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL); /* @expect PQ002 */
    DH *dh = DH_new(); /* @expect PQ005 */
    const EVP_CIPHER *c = EVP_aes_128_ecb(); /* @expect PQ006 PQ303 */
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 512); /* @expect PQ001 PQ301 */
    return 0;
}
