/*
 * Benchmark: AES-256-GCM vs AES-256-GCM-SIV
 * Requires: OpenSSL 3.2+ (AES-GCM-SIV added in 3.2)
 * Compile:
 *   gcc -O3 -o benchmark_aes benchmark_aes.c \
 *       -I/opt/homebrew/opt/openssl@3/include \
 *       -L/opt/homebrew/opt/openssl@3/lib \
 *       -lcrypto -lssl
 * Run:
 *   ./benchmark_aes
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>

#define WARMUP_ITERATIONS 10000
#define BENCHMARK_ITERATIONS 100000
#define KEY_SIZE 32
#define IV_SIZE 12
#define TAG_SIZE 16

static double get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e9 + ts.tv_nsec;
}

static int benchmark_cipher(EVP_CIPHER *cipher,
                            const unsigned char *key,
                            const unsigned char *iv,
                            const unsigned char *plaintext,
                            unsigned char *ciphertext,
                            size_t msg_len,
                            int iterations,
                            double *out_time_ns)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return 0;

    unsigned char tag[TAG_SIZE];
    int len, ciphertext_len;
    double start, end;

    /* Warm-up to cache-align */
    for (int i = 0; i < WARMUP_ITERATIONS; i++) {
        if (!EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL)) goto err;
        if (!EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, (int)msg_len)) goto err;
        if (!EVP_EncryptFinal_ex(ctx, ciphertext + len, &ciphertext_len)) goto err;
        if (EVP_CIPHER_CTX_get_tag_length(ctx) == TAG_SIZE) {
            if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag)) goto err;
        }
    }

    /* Timed benchmark */
    start = get_time_ns();
    for (int i = 0; i < iterations; i++) {
        if (!EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL)) goto err;
        if (!EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, (int)msg_len)) goto err;
        if (!EVP_EncryptFinal_ex(ctx, ciphertext + len, &ciphertext_len)) goto err;
        if (EVP_CIPHER_CTX_get_tag_length(ctx) == TAG_SIZE) {
            if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag)) goto err;
        }
    }
    end = get_time_ns();

    *out_time_ns = (end - start) / iterations;
    EVP_CIPHER_CTX_free(ctx);
    return 1;

err:
    EVP_CIPHER_CTX_free(ctx);
    ERR_print_errors_fp(stderr);
    return 0;
}

static void print_results(const char *name, size_t msg_len, double time_ns)
{
    double bytes_per_sec = (double)msg_len / (time_ns / 1e9);
    double mb_per_sec = bytes_per_sec / (1024.0 * 1024.0);

    printf("%-20s | %7zu B | %10.2f ns | %10.2f MB/s\n",
           name, msg_len, time_ns, mb_per_sec);
}

int main(void)
{
    /* OpenSSL 3.x: fetch ciphers from the default provider by name */
    EVP_CIPHER *cipher_gcm = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
    EVP_CIPHER *cipher_gcm_siv = EVP_CIPHER_fetch(NULL, "AES-256-GCM-SIV", NULL);

    if (!cipher_gcm) {
        fprintf(stderr, "ERROR: AES-256-GCM not available in default provider.\n");
        return 1;
    }

    if (!cipher_gcm_siv) {
        fprintf(stderr, "ERROR: AES-256-GCM-SIV not available.\n");
        fprintf(stderr, "Ensure OpenSSL 3.2+ is installed and the default provider is loaded.\n");
        ERR_print_errors_fp(stderr);
        return 1;
    }

    /* Key and IV */
    unsigned char key[KEY_SIZE];
    unsigned char iv[IV_SIZE];
    if (!RAND_bytes(key, KEY_SIZE)) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    if (!RAND_bytes(iv, IV_SIZE)) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    /* Message sizes to test */
    size_t msg_sizes[] = {64, 1024, 16384, 1048576, 16777216};
    const char *size_labels[] = {"64 B", "1 KB", "16 KB", "1 MB", "16 MB"};
    int num_sizes = sizeof(msg_sizes) / sizeof(msg_sizes[0]);

    printf("AES-256-GCM vs AES-256-GCM-SIV Benchmark\n");
    printf("Iterations per size: %d (after %d warmup)\n\n",
           BENCHMARK_ITERATIONS, WARMUP_ITERATIONS);
    printf("%-20s | %7s | %12s | %12s\n",
           "Algorithm", "Size", "Time/op", "Throughput");
    printf("-------------------------------------------------------------------\n");

    for (int i = 0; i < num_sizes; i++) {
        size_t msg_len = msg_sizes[i];
        int iterations = (msg_len >= 1048576) ? 1000 : BENCHMARK_ITERATIONS;

        unsigned char *plaintext = malloc(msg_len);
        unsigned char *ciphertext = malloc(msg_len + TAG_SIZE);
        if (!plaintext || !ciphertext) {
            perror("malloc");
            return 1;
        }

        for (size_t j = 0; j < msg_len; j++) {
            plaintext[j] = (unsigned char)(j & 0xFF);
        }

        double time_gcm, time_gcm_siv;

        if (!benchmark_cipher(cipher_gcm, key, iv, plaintext, ciphertext,
                              msg_len, iterations, &time_gcm)) {
            fprintf(stderr, "AES-256-GCM benchmark failed\n");
            free(plaintext);
            free(ciphertext);
            return 1;
        }
        print_results("AES-256-GCM", msg_len, time_gcm);

        if (!benchmark_cipher(cipher_gcm_siv, key, iv, plaintext, ciphertext,
                              msg_len, iterations, &time_gcm_siv)) {
            fprintf(stderr, "AES-256-GCM-SIV benchmark failed\n");
            free(plaintext);
            free(ciphertext);
            return 1;
        }
        print_results("AES-256-GCM-SIV", msg_len, time_gcm_siv);

        double overhead = ((time_gcm_siv - time_gcm) / time_gcm) * 100.0;
        printf("%-20s | %7s | Overhead: %+.2f%% vs AES-256-GCM\n\n",
               "", size_labels[i], overhead);

        free(plaintext);
        free(ciphertext);
    }

    /* Free fetched ciphers */
    EVP_CIPHER_free(cipher_gcm);
    EVP_CIPHER_free(cipher_gcm_siv);

    printf("\nNote: AES-GCM-SIV is ~2-pass (compute hash then encrypt).\n");
    printf("      AES-GCM is ~1-pass (interleaved). Expect ~1.5-2x overhead.\n");
    return 0;
}