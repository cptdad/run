# ML-KEM-768 test fixtures

Used by `shared/src/androidUnitTest/kotlin/com/vg/run/MlKem768AcvpKatTest.kt`.

## mlkem768-acvp.txt (NIST ACVP, FIPS 203 final)

Source: https://github.com/usnistgov/ACVP-Server, commit
`3adf0837732eab0f801b387692b2db2166687208` (master on 2026-12-22), files fetched from
`https://raw.githubusercontent.com/usnistgov/ACVP-Server/<commit>/gen-val/json-files/<dir>/<file>`:

| file | SHA-256 |
|---|---|
| ML-KEM-keyGen-FIPS203/prompt.json | `41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec` |
| ML-KEM-keyGen-FIPS203/expectedResults.json | `f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f` |
| ML-KEM-keyGen-FIPS203/internalProjection.json | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| ML-KEM-encapDecap-FIPS203/prompt.json | `ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d` |
| ML-KEM-encapDecap-FIPS203/expectedResults.json | `47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122` |
| ML-KEM-encapDecap-FIPS203/internalProjection.json | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |

Only the `ML-KEM-768` test groups were kept, taken from `internalProjection.json`; every output
value (ek, dk, c, k, testPassed) was checked equal to `expectedResults.json` during extraction.
Contents: keyGen 25 (d, z → ek, dk), encapsulation 25 (ek, m → c, k), decapsulation 10
(dk, c → k; 5 valid, 5 modified ciphertext = implicit rejection), encapsulationKeyCheck 10,
decapsulationKeyCheck 10. Format: `[section]` lines, then `name = lowercase hex` records
separated by blank lines.

## kyber768-round3-count0.txt (round-3 Kyber, must NOT match)

Source: the NIST PQC round-3 submission package
https://csrc.nist.gov/CSRC/media/Projects/post-quantum-cryptography/documents/round-3/submissions/Kyber-Round3.zip
(SHA-256 `a68b152c7cf70a32bab1abaf2ab5a21423f33b0ac11ca8db9b9dd4864007319b`), file
`NIST-PQ-Submission-Kyber-20201001/KAT/kyber768/PQCkemKAT_2400.rsp`
(SHA-256 `a1e122cad3c24bc51622e4c242d8b8acbcd3f618fee4220400605ca8f9ea02c2`), record `count = 0`:
seed, pk, ct, ss, and the last 64 bytes of sk (H(pk) ‖ z).

## mlkem768-interop-bc.json (interop vectors for the iOS implementation)

Produced by this repository's Android implementation (BouncyCastle bcprov-jdk18on 1.87 behind
`shared/src/commonMain/kotlin/com/vg/run/MlKem768.kt`) from fixed inputs derived from SHA-256 of
labels (described in the file). `MlKem768AcvpKatTest.interopFixture_isExactlyWhatThisImplementationProduces`
regenerates it on every JVM test run and fails if the file differs; to rewrite it on purpose:

    RUN_MLKEM_WRITE_INTEROP=1 ./gradlew :shared:testDebugUnitTest --tests "com.vg.run.MlKem768AcvpKatTest"

Contents: 3 × (seed → ek), 3 × (ek, m → c, k), 6 × (seed, c → k): 3 valid, 3 implicit rejection.
