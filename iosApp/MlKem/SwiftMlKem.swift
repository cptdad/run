import Foundation
import shared

// ---------------------------------------------------------------------------
// SwiftMlKem — MlKemBridge over the vendored mlkem-native (ML-KEM-768, FIPS 203
// final; portable C, symbols prefixed RUN_MLKEM768_, exposed through
// Run-Bridging-Header.h). See README-VENDOR.md for the build configuration.
//
// Registered in AppState.registerBridges() before IosAppController is created, like
// every other bridge. Called only by the iOS actuals in
// shared/src/iosMain/kotlin/com/vg/run/MlKem768.ios.kt, which sit behind the common
// layer (MlKem768.kt: length checks, the FIPS 203 modulus check, refusals as values).
//
// All three calls are DETERMINISTIC (KeyGen_internal / Encaps_internal /
// Decaps_internal): the Kotlin side draws d ‖ z and m from SecRandomCopyBytes and
// passes them in. The vendored library is built without its randomized API, so it
// has no randombytes() and no randomness source of its own.
//
// Every call returns nil on any failure (wrong length, a C error code) and never
// traps: no force-unwrap is reached before the length guards, and no Swift error is
// thrown across the bridge.
//
// SECRET BUFFERS. The expanded decapsulation key (2400 bytes: s, ek, H(ek), z), the
// shared secret K and the joined ciphertext ‖ K live only in buffers allocated by
// `withSecretBuffer` below: raw heap memory this file allocates, owns alone and
// never wraps in a Swift value type. There is therefore exactly ONE copy of those
// bytes — no Array/Data storage that copy-on-write could fork behind our back — and
// the memset_s in its defer zeros the real bytes on every exit path (success, C
// error, early return) before the memory goes back to the allocator. memset_s (not a
// loop or plain memset) survives -O dead-store elimination, as in SwiftArgon2 and
// SwiftDatabaseBridge. The library also zeroes its own stack temporaries
// (mlk_zeroize, FIPS 203 section 3.3).
//
// INPUTS are read in place through withUnsafeBytes and never copied here. The seed
// and m arrive as Data bridged from the NSData the Kotlin actual minted for this call
// (toNSData()); Foundation bridges an immutable NSData of more than 14 bytes without
// copying its bytes (RunCryptoTests pins that), so the Kotlin actual's
// secureWipeBytes() after the call zeros the same bytes the C code read.
//
// Irreducible residual, as in SwiftArgon2/SwiftX25519: a value-returning bridge
// cannot wipe its own return value. The Data returned by encapsulate (ciphertext ‖ K)
// and decapsulate (K) is an independent heap copy made by Data(bytes:count:) from the
// buffer that is wiped here; it holds K until the Kotlin actual has copied it out and
// zeroed it with secureWipeBytes (category 2 of that contract in Platform.ios.kt:
// minted per call, aliases no input, 32 bytes or more and therefore heap-backed).
// ---------------------------------------------------------------------------

final class SwiftMlKem: NSObject, MlKemBridge {

    // FIPS 203 sizes for ML-KEM-768 (mlkem_native.h: MLKEM768_*).
    static let seedBytes = 64                              // d ‖ z
    static let encapsulationKeyBytes = Int(MLKEM768_PUBLICKEYBYTES)    // 1184
    static let decapsulationKeyBytes = Int(MLKEM768_SECRETKEYBYTES)    // 2400 (never leaves this file)
    static let ciphertextBytes = Int(MLKEM768_CIPHERTEXTBYTES)         // 1088
    static let sharedSecretBytes = Int(MLKEM768_BYTES)                 // 32
    static let randomnessBytes = Int(MLKEM768_SYMBYTES)                // 32 (m)

    func keyGenFromSeed(seed: Data) -> Data? {
        guard seed.count == Self.seedBytes else { return nil }
        return Self.withSecretBuffer(Self.decapsulationKeyBytes) { dk in
            Self.withSecretBuffer(Self.encapsulationKeyBytes) { ek -> Data? in
                let rc = seed.withUnsafeBytes { s -> Int32 in
                    guard let coins = s.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                    return RUN_MLKEM768_keypair_derand(ek, dk, coins)
                }
                guard rc == 0 else { return nil }
                // ek is public; dk (holding z and s) is wiped by withSecretBuffer.
                return Data(bytes: ek, count: Self.encapsulationKeyBytes)
            }
        }
    }

    func encapsulate(encapsulationKey: Data, randomness: Data) -> Data? {
        guard encapsulationKey.count == Self.encapsulationKeyBytes,
              randomness.count == Self.randomnessBytes else { return nil }
        // ciphertext (1088) ‖ K (32) in ONE wiped buffer, returned as one Data.
        let joinedBytes = Self.ciphertextBytes + Self.sharedSecretBytes
        return Self.withSecretBuffer(joinedBytes) { joined -> Data? in
            let rc = encapsulationKey.withUnsafeBytes { e -> Int32 in
                randomness.withUnsafeBytes { m -> Int32 in
                    guard let pk = e.bindMemory(to: UInt8.self).baseAddress,
                          let coins = m.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                    // enc_derand runs the FIPS 203 section 7.2 modulus check itself and
                    // returns MLK_ERR_INVALID_PK for a key that fails it, so this bridge
                    // refuses such a key even without the common layer's check.
                    return RUN_MLKEM768_enc_derand(joined, joined + Self.ciphertextBytes, pk, coins)
                }
            }
            guard rc == 0 else { return nil }
            // RETURN-BUFFER CONTRACT (MlKemBridge KDoc; wiped by MlKem768.ios.kt): a FRESH
            // per-call heap copy (1120 bytes, never inline), aliasing no input and no buffer
            // of this file, held by no cache or singleton; nothing references it once returned.
            return Data(bytes: joined, count: joinedBytes)
        }
    }

    func decapsulate(seed: Data, ciphertext: Data) -> Data? {
        guard seed.count == Self.seedBytes, ciphertext.count == Self.ciphertextBytes else { return nil }
        // Rebuild the expanded key from the seed (KeyGen_internal), decapsulate with it,
        // and wipe it: the expanded key exists only for the length of this call.
        return Self.withSecretBuffer(Self.decapsulationKeyBytes) { dk in
            Self.withSecretBuffer(Self.encapsulationKeyBytes) { ek in
                Self.withSecretBuffer(Self.sharedSecretBytes) { k -> Data? in
                    let rcKey = seed.withUnsafeBytes { s -> Int32 in
                        guard let coins = s.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                        return RUN_MLKEM768_keypair_derand(ek, dk, coins)
                    }
                    guard rcKey == 0 else { return nil }
                    // dec runs the FIPS 203 section 7.3 hash check on dk (always passes
                    // for a key made just above) and implicit rejection: a tampered
                    // ciphertext gives a pseudorandom K, rc 0, never an error.
                    let rc = ciphertext.withUnsafeBytes { c -> Int32 in
                        guard let ct = c.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                        return RUN_MLKEM768_dec(k, ct, dk)
                    }
                    guard rc == 0 else { return nil }
                    // RETURN-BUFFER CONTRACT (MlKemBridge KDoc; wiped by MlKem768.ios.kt): a
                    // FRESH per-call heap copy (32 bytes, above the 14-byte inline limit),
                    // aliasing no input and no buffer of this file; nothing references it
                    // once returned.
                    return Data(bytes: k, count: Self.sharedSecretBytes)
                }
            }
        }
    }

    /// Runs [body] with a zero-filled heap buffer of [count] bytes that this function
    /// allocates and owns alone, then zeros it with memset_s and frees it on every exit
    /// path. The buffer is raw memory, not a Swift value, so no copy of it can exist
    /// that the wipe would miss. [body] must not let the pointer escape.
    private static func withSecretBuffer<R>(_ count: Int, _ body: (UnsafeMutablePointer<UInt8>) -> R) -> R {
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: count)
        buffer.initialize(repeating: 0, count: count)
        defer {
            _ = memset_s(buffer, count, 0, count)
            buffer.deinitialize(count: count)
            buffer.deallocate()
        }
        return body(buffer)
    }
}
