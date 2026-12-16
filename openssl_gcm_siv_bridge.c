#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <openssl/evp.h>

int bridge_aes_gcm_siv_encrypt(const uint8_t *key, size_t key_len,
                                const uint8_t *nonce, size_t nonce_len,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *plaintext, size_t pt_len,
                                uint8_t *ciphertext, size_t *ct_len) {
    const EVP_CIPHER *cipher = (key_len == 16) 
        ? EVP_aes_128_gcm_siv() 
        : EVP_aes_256_gcm_siv();
    
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    
    int len = 0;
    int ret = EVP_EncryptInit_ex(ctx, cipher, NULL, key, nonce);
    if (ret != 1) goto err;
    
    ret = EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len);
    if (ret != 1) goto err;
    
    int out_len = 0;
    ret = EVP_EncryptUpdate(ctx, ciphertext, &out_len, plaintext, (int)pt_len);
    if (ret != 1) goto err;
    
    int final_len = 0;
    ret = EVP_EncryptFinal_ex(ctx, ciphertext + out_len, &final_len);
    if (ret != 1) goto err;
    
    *ct_len = out_len + final_len;
    
    EVP_CIPHER_CTX_free(ctx);
    return 0;
    
err:
    EVP_CIPHER_CTX_free(ctx);
    return -1;
}

int bridge_aes_gcm_siv_decrypt(const uint8_t *key, size_t key_len,
                                const uint8_t *nonce, size_t nonce_len,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *ciphertext, size_t ct_len,
                                uint8_t *plaintext, size_t *pt_len) {
    const EVP_CIPHER *cipher = (key_len == 16) 
        ? EVP_aes_128_gcm_siv() 
        : EVP_aes_256_gcm_siv();
    
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    
    int len = 0;
    int ret = EVP_DecryptInit_ex(ctx, cipher, NULL, key, nonce);
    if (ret != 1) goto err;
    
    ret = EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len);
    if (ret != 1) goto err;
    
    int out_len = 0;
    ret = EVP_DecryptUpdate(ctx, plaintext, &out_len, ciphertext, (int)ct_len);
    if (ret != 1) goto err;
    
    int final_len = 0;
    ret = EVP_DecryptFinal_ex(ctx, plaintext + out_len, &final_len);
    if (ret != 1) goto err;
    
    *pt_len = out_len + final_len;
    
    EVP_CIPHER_CTX_free(ctx);
    return 0;
    
err:
    EVP_CIPHER_CTX_free(ctx);
    return -1;
}
