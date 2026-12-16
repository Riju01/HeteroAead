/*
 * Full Benchmark: AES-256-GCM, AES-256-GCM-SIV, ChaCha20-Poly1305
 * Library:        BoringSSL
 * Compile:
 *   gcc -O3 -o benchmark_full benchmark_full.c \
 *       -I$HOME/boringssl/include \
 *       -L$HOME/boringssl/build/crypto \
 *       -L$HOME/boringssl/build/ssl \
 *       -lcrypto -lssl -lpthread
 * Run:
 *   ./benchmark_full
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <openssl/aead.h>
#include <openssl/rand.h>

#define WARMUP_ITERATIONS 10000
#define BENCHMARK_ITERATIONS 100000
#define KEY_SIZE 32
#define NONCE_SIZE 12
#define TAG_SIZE 16

static double get_time_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e9 + ts.tv_nsec;
}

static int benchmark_aead(const EVP_AEAD *aead,
                            const uint8_t *key,
                            const uint8_t *nonce,
                            const uint8_t *plaintext,
                            uint8_t *ciphertext,
                            size_t msg_len,
                            int iterations,
                            double *out_time_ns)
{
    EVP_AEAD_CTX ctx;

    if (!EVP_AEAD_CTX_init(&ctx, aead, key, KEY_SIZE, TAG_SIZE, NULL)) {
        fprintf(stderr, "EVP_AEAD_CTX_init failed\n");
        return 0;
    }

    size_t out_len;
    double start, end;

    for (int i = 0; i < WARMUP_ITERATIONS; i++) {
        if (!EVP_AEAD_CTX_seal(&ctx, ciphertext, &out_len, msg_len + TAG_SIZE,
                               nonce, NONCE_SIZE, plaintext, msg_len, NULL, 0)) {
            fprintf(stderr, "Seal failed during warmup\n");
            EVP_AEAD_CTX_cleanup(&ctx);
            return 0;
        }
    }

    start = get_time_ns();
    for (int i = 0; i < iterations; i++) {
        if (!EVP_AEAD_CTX_seal(&ctx, ciphertext, &out_len, msg_len + TAG_SIZE,
                               nonce, NONCE_SIZE, plaintext, msg_len, NULL, 0)) {
            fprintf(stderr, "Seal failed during benchmark\n");
            EVP_AEAD_CTX_cleanup(&ctx);
            return 0;
        }
    }
    end = get_time_ns();

    *out_time_ns = (end - start) / iterations;
    EVP_AEAD_CTX_cleanup(&ctx);
    return 1;
}

static void print_results(const char *name, size_t msg_len, double time_ns)
{
    double bytes_per_sec = (double)msg_len / (time_ns / 1e9);
    double mb_per_sec = bytes_per_sec / (1024.0 * 1024.0);

    printf("%-22s | %7zu B | %10.2f ns | %10.2f MB/s\n",
           name, msg_len, time_ns, mb_per_sec);
}

int main(void)
{
    const EVP_AEAD *aead_gcm      = EVP_aead_aes_256_gcm();
    const EVP_AEAD *aead_gcm_siv  = EVP_aead_aes_256_gcm_siv();
    const EVP_AEAD *aead_chacha   = EVP_aead_chacha20_poly1305();

    if (!aead_gcm_siv) {
        fprintf(stderr, "ERROR: AES-256-GCM-SIV not available in BoringSSL.\n");
        return 1;
    }
    if (!aead_chacha) {
        fprintf(stderr, "ERROR: ChaCha20-Poly1305 not available in BoringSSL.\n");
        return 1;
    }

    uint8_t key[KEY_SIZE];
    uint8_t nonce[NONCE_SIZE];
    if (!RAND_bytes(key, KEY_SIZE)) {
        fprintf(stderr, "RAND_bytes failed\n");
        return 1;
    }
    if (!RAND_bytes(nonce, NONCE_SIZE)) {
        fprintf(stderr, "RAND_bytes failed\n");
        return 1;
    }

    size_t msg_sizes[] = {64, 1024, 16384, 1048576, 16777216};
    const char *size_labels[] = {"64 B", "1 KB", "16 KB", "1 MB", "16 MB"};
    int num_sizes = sizeof(msg_sizes) / sizeof(msg_sizes[0]);

    printf("BoringSSL Full Benchmark: AES-GCM | AES-GCM-SIV | ChaCha20-Poly1305\n");
    printf("Iterations per size: %d (after %d warmup)\n\n",
           BENCHMARK_ITERATIONS, WARMUP_ITERATIONS);
    printf("%-22s | %7s | %12s | %12s\n",
           "Algorithm", "Size", "Time/op", "Throughput");
    printf("----------------------------------------------------------------------\n");

    for (int i = 0; i < num_sizes; i++) {
        size_t msg_len = msg_sizes[i];
        int iterations = (msg_len >= 1048576) ? 1000 : BENCHMARK_ITERATIONS;

        uint8_t *plaintext = malloc(msg_len);
        uint8_t *ciphertext = malloc(msg_len + TAG_SIZE);
        if (!plaintext || !ciphertext) {
            perror("malloc");
            return 1;
        }

        for (size_t j = 0; j < msg_len; j++) {
            plaintext[j] = (uint8_t)(j & 0xFF);
        }

        double time_gcm, time_gcm_siv, time_chacha;

        if (!benchmark_aead(aead_gcm, key, nonce, plaintext, ciphertext,
                            msg_len, iterations, &time_gcm)) {
            fprintf(stderr, "AES-256-GCM benchmark failed\n");
            free(plaintext); free(ciphertext);
            return 1;
        }
        print_results("AES-256-GCM", msg_len, time_gcm);

        if (!benchmark_aead(aead_gcm_siv, key, nonce, plaintext, ciphertext,
                            msg_len, iterations, &time_gcm_siv)) {
            fprintf(stderr, "AES-256-GCM-SIV benchmark failed\n");
            free(plaintext); free(ciphertext);
            return 1;
        }
        print_results("AES-256-GCM-SIV", msg_len, time_gcm_siv);

        if (!benchmark_aead(aead_chacha, key, nonce, plaintext, ciphertext,
                            msg_len, iterations, &time_chacha)) {
            fprintf(stderr, "ChaCha20-Poly1305 benchmark failed\n");
            free(plaintext); free(ciphertext);
            return 1;
        }
        print_results("ChaCha20-Poly1305", msg_len, time_chacha);

        double siv_overhead = ((time_gcm_siv - time_gcm) / time_gcm) * 100.0;
        double chacha_overhead = ((time_chacha - time_gcm) / time_gcm) * 100.0;

        printf("%-22s | %7s | SIV overhead: %+.1f%% | ChaCha overhead: %+.1f%%\n\n",
               "", size_labels[i], siv_overhead, chacha_overhead);

        free(plaintext);
        free(ciphertext);
    }

    printf("\nNotes:\n");
    printf("  - AES-GCM-SIV is ~2-pass (hash then encrypt). Expect ~1.5-2x overhead.\n");
    printf("  - ChaCha20-Poly1305 is stream-based, no AES-NI.\n");
    printf("  - All three use identical BoringSSL AEAD API for fair comparison.\n");
    return 0;
}
