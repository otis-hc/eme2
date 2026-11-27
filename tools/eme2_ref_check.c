/* Checks tests/kat/vectors.txt against eme2-ref.c, the IEEE 1619.2 reference code
 * by Halevi and Finney (https://github.com/rfjakob/crypto1619, commit a4f3e4c).
 *
 * gcc -O1 -Wno-deprecated-declarations -o eme2_ref_check \
 *     tools/eme2_ref_check.c crypto1619/eme2/src/eme2-ref.c -lcrypto
 * ./eme2_ref_check tests/kat/vectors.txt
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int eme2_encrypt(const unsigned char pt[], unsigned char ct[], unsigned int pt_len,
                 const unsigned char ad[], unsigned int ad_len,
                 const unsigned char key[], unsigned int key_len);
int eme2_decrypt(const unsigned char ct[], unsigned char pt[], unsigned int pt_len,
                 const unsigned char ad[], unsigned int ad_len,
                 const unsigned char key[], unsigned int key_len);

static size_t unhex(const char *s, unsigned char *out) {
    if (strcmp(s, "-") == 0) return 0;
    size_t n = strlen(s) / 2;
    for (size_t i = 0; i < n; i++) sscanf(s + 2 * i, "%2hhx", &out[i]);
    return n;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    FILE *f = fopen(argv[1], "r");
    if (!f) return 2;
    char *line = NULL;
    size_t cap = 0;
    int lines = 0, bad = 0;
    while (getline(&line, &cap, f) > 0) {
        line[strcspn(line, "\r\n")] = 0;
        char *fields[4];
        char *save = NULL;
        for (int i = 0; i < 4; i++) fields[i] = strtok_r(i ? NULL : line, " ", &save);
        if (!fields[3]) return 3;
        size_t cap_b = strlen(fields[2]) / 2 + 16;
        unsigned char *key = malloc(64), *ad = malloc(strlen(fields[1]) + 1);
        unsigned char *pt = malloc(cap_b), *ct = malloc(cap_b), *out = malloc(cap_b);
        size_t kl = unhex(fields[0], key), al = unhex(fields[1], ad);
        size_t pl = unhex(fields[2], pt), cl = unhex(fields[3], ct);
        if (cl != pl) return 3;

        eme2_encrypt(pt, out, pl, ad, al, key, kl);
        int enc_ok = memcmp(out, ct, pl) == 0;
        eme2_decrypt(ct, out, pl, ad, al, key, kl);
        int dec_ok = memcmp(out, pt, pl) == 0;
        printf("line %2d key=%zu pt=%zu ad=%zu enc=%s dec=%s\n", ++lines, kl, pl, al,
               enc_ok ? "ok" : "MISMATCH", dec_ok ? "ok" : "MISMATCH");
        bad += !enc_ok + !dec_ok;
        free(key), free(ad), free(pt), free(ct), free(out);
    }
    printf("%d lines, %d mismatches\n", lines, bad);
    return bad != 0;
}
