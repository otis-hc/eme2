use aes_gcm::{Aes256Gcm, KeyInit, aead::AeadInPlace};
use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};

// Adjust this import to match your library name
use aes_eme2_blake3::Cipher;

fn bench_aead(c: &mut Criterion) {
    // We use 64 bytes key for Encryption and SIV
    let key_bytes = [0x42u8; 64];
    // AES-GCM only uses 32 bytes for the key
    let key_gcm = [0x42u8; 32];

    let nonce_siv = [0x11u8; 16];
    let nonce_gcm = [0x11u8; 12];
    let ad = b"Benchmark_Context";

    // Initialize engines ONCE (Fair comparison of throughput)
    // SIV: Key Expansion + Hash Key setup
    let cipher = Cipher::new(&key_bytes).unwrap();
    // GCM: Key Expansion + Ghash setup
    let gcm_cipher = Aes256Gcm::new(&key_gcm.into());

    // Added 64KB and 1MB to test the Rayon parallel logic
    let sizes = [
        32,               // 32 Bytes (Standard key)
        64,               // 64 Bytes
        1024,             // 1 KB
        64 * 1024,        // 64 KB
        512 * 1024,       // 512 KB
        1024 * 1024,      // 1 MB
        10 * 1024 * 1024, // 10 MB
    ];

    let mut group = c.benchmark_group("AEAD Throughput");

    for &size in &sizes {
        let plaintext = vec![0xABu8; size];
        group.throughput(Throughput::Bytes(size as u64));

        // ======================================================================
        // 1. AES-EME2 + BLAKE3 (SIV) - Encrypt In-Place
        // ======================================================================
        group.bench_with_input(
            BenchmarkId::new("AES-EME2-BLAKE3-SIV Encrypt", size),
            &size,
            |b, &s| {
                // Setup buffer layout for SIV: [ 24B IV | Plaintext ]
                // We do this prep inside the batch setup (not measured)
                b.iter_batched(
                    || {
                        let mut buf = vec![0u8; 24 + s];
                        buf[24..].copy_from_slice(&plaintext);
                        buf
                    },
                    |mut buf| {
                        // MEASURED CODE
                        cipher
                            .encrypt_in_place(&mut buf, s, &nonce_siv, ad)
                            .unwrap();
                    },
                    BatchSize::SmallInput,
                );
            },
        );

        // ======================================================================
        // 2. AES-GCM - Encrypt In-Place
        // ======================================================================
        group.bench_with_input(BenchmarkId::new("AES-GCM Encrypt", size), &size, |b, _| {
            b.iter_batched(
                || {
                    let mut buf = plaintext.clone();
                    // GCM appends tag to end, so ensure capacity
                    buf.reserve(24);
                    buf
                },
                |mut buf| {
                    // MEASURED CODE
                    // AES-GCM uses AeadInPlace trait
                    gcm_cipher
                        .encrypt_in_place(&nonce_gcm.into(), ad, &mut buf)
                        .unwrap();
                },
                BatchSize::SmallInput,
            );
        });

        // ======================================================================
        // PREPARE CIPHERTEXTS FOR DECRYPTION
        // ======================================================================

        // SIV Ciphertext
        let mut ct_siv_buf = vec![0u8; 24 + size];
        ct_siv_buf[24..].copy_from_slice(&plaintext);
        cipher
            .encrypt_in_place(&mut ct_siv_buf, size, &nonce_siv, ad)
            .unwrap();
        // The buffer is now [IV | Ciphertext]
        let ct_siv_final = ct_siv_buf.clone();

        // GCM Ciphertext
        let mut ct_gcm_buf = plaintext.clone();
        gcm_cipher
            .encrypt_in_place(&nonce_gcm.into(), ad, &mut ct_gcm_buf)
            .unwrap();
        // The buffer is now [Ciphertext | Tag]
        let ct_gcm_final = ct_gcm_buf.clone();

        // ======================================================================
        // 3. AES-EME2 + BLAKE3 (SIV) - Decrypt In-Place
        // ======================================================================
        group.bench_with_input(
            BenchmarkId::new("AES-EME2-BLAKE3-SIV Decrypt", size),
            &ct_siv_final,
            |b, input_ct| {
                b.iter_batched(
                    || input_ct.clone(), // Clone to ensure fresh CT every iter
                    |mut buf| {
                        cipher.decrypt_in_place(&mut buf, &nonce_siv, ad).unwrap();
                    },
                    BatchSize::SmallInput,
                );
            },
        );

        // ======================================================================
        // 4. AES-GCM - Decrypt In-Place
        // ======================================================================
        group.bench_with_input(
            BenchmarkId::new("AES-GCM Decrypt", size),
            &ct_gcm_final,
            |b, input_ct| {
                b.iter_batched(
                    || input_ct.clone(),
                    |mut buf| {
                        gcm_cipher
                            .decrypt_in_place(&nonce_gcm.into(), ad, &mut buf)
                            .unwrap();
                    },
                    BatchSize::SmallInput,
                );
            },
        );
    }

    group.finish();
}

criterion_group!(benches, bench_aead);
criterion_main!(benches);
