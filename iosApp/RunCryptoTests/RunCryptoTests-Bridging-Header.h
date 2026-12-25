//
//  RunCryptoTests-Bridging-Header.h
//  Test target only. Declares the two hash functions of the vendored mlkem-native
//  (internal symbols, prefixed RUN_MLKEM768_, see ../MlKem/src/fips202/fips202.h) that
//  MlKem768Tests uses to replay the round-3 Kyber record. The public ML-KEM API
//  (keypair_derand / enc_derand / dec / check_pk / check_sk) comes from the app's own
//  bridging header (../Tor/Run-Bridging-Header.h) through `@testable import Run`.
//
#include <stddef.h>
#include <stdint.h>

void RUN_MLKEM768_sha3_256(uint8_t *output, const uint8_t *input, size_t inlen);
void RUN_MLKEM768_shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen);
