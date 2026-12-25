import XCTest
import CommonCrypto
import Foundation
import shared
@testable import Run

// ---------------------------------------------------------------------------
// MlKem768Tests — known-answer and interop gate for the iOS ML-KEM-768 (the vendored
// mlkem-native behind SwiftMlKem), run as part of the Run-hosted RunCryptoTests
// target. The fixtures are the SAME files the Android JVM suite reads
// (MlKem768AcvpKatTest): shared/src/androidUnitTest/resources/mlkem/, referenced in
// place by the Xcode project as the folder resource "mlkem" of this test bundle
// (never copied into a second checked-in location).
//
//  (a) NIST ACVP (FIPS 203 final): keyGen d ‖ z → ek (and the expanded dk the
//      library rebuilds inside every decapsulation), encapsulation (ek, m → c, K),
//      decapsulation with the vector's expanded dk straight through the vendored C
//      (the app API takes only the seed form) including the 5 implicit-rejection
//      cases, the encapsulation-key modulus check and the decapsulation-key hash check.
//  (b) The round-3 Kyber record must NOT match.
//  (c) The BouncyCastle interop file reproduced exactly: every seed → ek,
//      (ek, m) → (c, K) and (seed, c) → K, implicit rejection included. Identical
//      outputs from identical inputs of a deterministic KEM: what either side makes,
//      the other opens.
//  (d) The registered bridge is SwiftMlKem (the Kotlin actual's routing through
//      MlKemBridgeHolder and its wipes are pinned by shared/src/iosTest
//      MlKemBridgeRoutingTest).
//  (e) Wrong lengths → nil; a tampered ciphertext → a different K, never a failure.
// ---------------------------------------------------------------------------

final class MlKem768Tests: XCTestCase {

    private let kem = SwiftMlKem()

    // MARK: - fixtures

    private func fixtureURL(_ name: String) throws -> URL {
        let bundle = Bundle(for: MlKem768Tests.self)
        let dir = try XCTUnwrap(bundle.url(forResource: "mlkem", withExtension: nil),
                                "the fixture folder must be a resource of the test bundle")
        return dir.appendingPathComponent(name)
    }

    private func fixtureText(_ name: String) throws -> String {
        try String(contentsOf: fixtureURL(name), encoding: .utf8)
    }

    /// `[section]` headers, then `name = hex` records separated by blank lines.
    private func acvp() throws -> [String: [[String: String]]] {
        var out: [String: [[String: String]]] = [:]
        var section: String?
        var current: [String: String]?
        func flush() {
            if let c = current, let s = section { out[s, default: []].append(c) }
            current = nil
        }
        for raw in try fixtureText("mlkem768-acvp.txt").components(separatedBy: "\n") {
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.hasPrefix("#") { continue }
            if line.isEmpty { flush(); continue }
            if line.hasPrefix("[") { flush(); section = String(line.dropFirst().dropLast()); continue }
            guard let r = line.range(of: " = ") else { XCTFail("bad line \(line)"); continue }
            if current == nil { current = [:] }
            current![String(line[..<r.lowerBound])] = String(line[r.upperBound...])
        }
        flush()
        return out
    }

    private func flat(_ name: String) throws -> [String: String] {
        var out: [String: String] = [:]
        for raw in try fixtureText(name).components(separatedBy: "\n") {
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if let r = line.range(of: " = ") { out[String(line[..<r.lowerBound])] = String(line[r.upperBound...]) }
        }
        return out
    }

    private struct FixtureError: Error, CustomStringConvertible { let description: String }

    /// Expected byte length of each fixture field, stated once (FIPS 203, ML-KEM-768).
    private static let fieldBytes: [String: Int] = [
        "d": 32, "z": 32, "m": 32, "k": 32,
        "ek": 1184, "pk": 1184, "c": 1088, "ct": 1088, "dk": 2400,
        "skTail": 64, "ss": 32,
    ]

    /// Decodes a hex fixture field and checks its length BEFORE it can reach a C call that
    /// reads a fixed number of bytes. Throws (failing the test) on a missing field, bad hex
    /// or a wrong length. [bytes] overrides the table above (the seed is 64 bytes in the
    /// interop file, 48 in the round-3 record).
    private func field(_ record: [String: String], _ key: String, bytes: Int? = nil) throws -> Data {
        guard let want = bytes ?? Self.fieldBytes[key] else { throw FixtureError(description: "no length known for field \(key)") }
        guard let s = record[key] else { throw FixtureError(description: "missing field \(key)") }
        guard s.count == 2 * want else {
            throw FixtureError(description: "field \(key): \(s.count / 2) bytes, want \(want)")
        }
        var d = Data(capacity: want)
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            guard let b = UInt8(s[i..<j], radix: 16) else { throw FixtureError(description: "field \(key): bad hex") }
            d.append(b)
            i = j
        }
        return d
    }

    private func hexString(_ d: Data?) -> String { (d ?? Data()).map { String(format: "%02x", $0) }.joined() }

    // MARK: - direct calls into the vendored C (the app API never takes an expanded key)

    private func cKeypair(_ seed: Data) -> (ek: Data, dk: Data)? {
        var ek = [UInt8](repeating: 0, count: 1184), dk = [UInt8](repeating: 0, count: 2400)
        let rc = seed.withUnsafeBytes { RUN_MLKEM768_keypair_derand(&ek, &dk, $0.bindMemory(to: UInt8.self).baseAddress) }
        return rc == 0 ? (Data(ek), Data(dk)) : nil
    }

    private func cDec(dk: Data, c: Data) -> Data? {
        var k = [UInt8](repeating: 0, count: 32)
        let rc = dk.withUnsafeBytes { d in
            c.withUnsafeBytes { RUN_MLKEM768_dec(&k, $0.bindMemory(to: UInt8.self).baseAddress, d.bindMemory(to: UInt8.self).baseAddress) }
        }
        return rc == 0 ? Data(k) : nil
    }

    private func cCheckPk(_ ek: Data) -> Bool {
        ek.withUnsafeBytes { RUN_MLKEM768_check_pk($0.bindMemory(to: UInt8.self).baseAddress) } == 0
    }

    private func cCheckSk(_ dk: Data) -> Bool {
        dk.withUnsafeBytes { RUN_MLKEM768_check_sk($0.bindMemory(to: UInt8.self).baseAddress) } == 0
    }

    private func sha3_256(_ input: Data) -> Data {
        var out = [UInt8](repeating: 0, count: 32)
        input.withUnsafeBytes { RUN_MLKEM768_sha3_256(&out, $0.bindMemory(to: UInt8.self).baseAddress, input.count) }
        return Data(out)
    }

    private func shake256(_ input: Data, _ outLen: Int) -> Data {
        var out = [UInt8](repeating: 0, count: outLen)
        input.withUnsafeBytes { RUN_MLKEM768_shake256(&out, outLen, $0.bindMemory(to: UInt8.self).baseAddress, input.count) }
        return Data(out)
    }

    // MARK: - (a) NIST ACVP

    func test_acvp_keyGen_seedGivesTheExpectedKeys() throws {
        let cases = try XCTUnwrap(try acvp()["keyGen"])
        XCTAssertEqual(cases.count, 25)
        for tc in cases {
            let seed = try field(tc, "d") + field(tc, "z")
            XCTAssertEqual(hexString(kem.keyGenFromSeed(seed: seed)), tc["ek"], "ek, tcId \(tc["tcId"] ?? "?")")
            // The expanded key decapsulate() rebuilds from the seed is the vector's dk.
            XCTAssertEqual(hexString(cKeypair(seed)?.dk), tc["dk"], "dk, tcId \(tc["tcId"] ?? "?")")
        }
    }

    func test_acvp_encapsulation_givesTheExpectedCiphertextAndSecret() throws {
        let cases = try XCTUnwrap(try acvp()["encapsulation"])
        XCTAssertEqual(cases.count, 25)
        for tc in cases {
            let joined = try XCTUnwrap(kem.encapsulate(encapsulationKey: field(tc, "ek"), randomness: field(tc, "m")),
                                       "tcId \(tc["tcId"] ?? "?")")
            XCTAssertEqual(joined.count, 1120)
            XCTAssertEqual(hexString(joined.prefix(1088)), tc["c"], "c, tcId \(tc["tcId"] ?? "?")")
            XCTAssertEqual(hexString(joined.suffix(32)), tc["k"], "k, tcId \(tc["tcId"] ?? "?")")
        }
    }

    func test_acvp_decapsulation_validAndImplicitRejection() throws {
        let cases = try XCTUnwrap(try acvp()["decapsulation"])
        XCTAssertEqual(cases.count, 10)
        var rejected = 0
        for tc in cases {
            XCTAssertEqual(hexString(cDec(dk: try field(tc, "dk"), c: try field(tc, "c"))), tc["k"],
                           "k, tcId \(tc["tcId"] ?? "?") (\(tc["reason"] ?? "?"))")
            if tc["reason"] == "modified_ciphertext" { rejected += 1 }
        }
        XCTAssertEqual(rejected, 5, "the five implicit-rejection cases")
    }

    func test_acvp_encapsulationKeyCheck_cAndBridgeAgreeWithTheVectors() throws {
        let cases = try XCTUnwrap(try acvp()["encapsulationKeyCheck"])
        XCTAssertEqual(cases.count, 10)
        var invalid = 0
        let m = Data(repeating: 0x5a, count: 32)
        for tc in cases {
            let valid = tc["valid"] == "true"
            let ek = try field(tc, "ek")
            XCTAssertEqual(cCheckPk(ek), valid, "check_pk, tcId \(tc["tcId"] ?? "?")")
            // The bridge contract: a key that fails the modulus check gives nil.
            XCTAssertEqual(kem.encapsulate(encapsulationKey: ek, randomness: m) != nil, valid, "encapsulate, tcId \(tc["tcId"] ?? "?")")
            if !valid { invalid += 1 }
        }
        XCTAssertGreaterThan(invalid, 0)
    }

    func test_acvp_decapsulationKeyCheck_hashCheckAgreesWithTheVectors() throws {
        let cases = try XCTUnwrap(try acvp()["decapsulationKeyCheck"])
        XCTAssertEqual(cases.count, 10)
        for tc in cases {
            let dk = try field(tc, "dk")
            let valid = tc["valid"] == "true"
            XCTAssertEqual(cCheckSk(dk), valid, "check_sk, tcId \(tc["tcId"] ?? "?")")
            // dec runs the same check first and refuses a key that fails it.
            if !valid { XCTAssertNil(cDec(dk: dk, c: Data(count: 1088)), "dec must refuse, tcId \(tc["tcId"] ?? "?")") }
        }
    }

    // MARK: - (b) round-3 Kyber must not match

    func test_round3Kyber768_doesNotMatchTheFinalStandard() throws {
        let v = try flat("kyber768-round3-count0.txt")
        var drbg = NistKatDrbg(seed: try field(v, "seed", bytes: 48))
        let d = drbg.randomBytes(32), z = drbg.randomBytes(32), mPrime = drbg.randomBytes(32)
        let r3Pk = try field(v, "pk"), r3SkTail = try field(v, "skTail")
        // The DRBG is reproduced correctly (and the vendored SHA3-256 agrees with round 3's H):
        // the round-3 secret key ends in H(pk) ‖ z.
        XCTAssertEqual(hexString(z), hexString(r3SkTail.suffix(32)))
        XCTAssertEqual(hexString(sha3_256(r3Pk)), hexString(r3SkTail.prefix(32)))

        // Key generation: FIPS 203 hashes d ‖ k where round 3 hashed d alone.
        let ek = try XCTUnwrap(kem.keyGenFromSeed(seed: d + z))
        XCTAssertNotEqual(hexString(ek), v["pk"])

        // Encapsulation: round 3 used m = H(m') and K = KDF(K̄ ‖ H(c)); FIPS 203 dropped both.
        // With m = H(m') the ciphertext is the same, the shared secret is not...
        let joined = try XCTUnwrap(kem.encapsulate(encapsulationKey: r3Pk, randomness: sha3_256(mPrime)))
        let c = joined.prefix(1088), k = joined.suffix(32)
        XCTAssertEqual(hexString(c), v["ct"])
        XCTAssertNotEqual(hexString(k), v["ss"])
        // ...and the difference is exactly the draft's extra KDF step.
        XCTAssertEqual(hexString(shake256(Data(k) + sha3_256(Data(c)), 32)), v["ss"])
    }

    // MARK: - (c) BouncyCastle interop, both directions

    func test_interop_bouncyCastleFixtureIsReproducedExactly() throws {
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: fixtureURL("mlkem768-interop-bc.json"))) as? [String: Any])
        let keyGen = try XCTUnwrap(json["keyGen"] as? [[String: String]])
        let encaps = try XCTUnwrap(json["encaps"] as? [[String: String]])
        let decaps = try XCTUnwrap(json["decaps"] as? [[String: String]])
        XCTAssertEqual(keyGen.count, 3); XCTAssertEqual(encaps.count, 3); XCTAssertEqual(decaps.count, 6)

        for (i, tc) in keyGen.enumerated() {
            XCTAssertEqual(hexString(kem.keyGenFromSeed(seed: try field(tc, "seed", bytes: 64))), tc["ek"], "keyGen \(i)")
        }
        for (i, tc) in encaps.enumerated() {
            let joined = try XCTUnwrap(kem.encapsulate(encapsulationKey: field(tc, "ek"), randomness: field(tc, "m")), "encaps \(i)")
            XCTAssertEqual(hexString(joined.prefix(1088)), tc["c"], "encaps \(i) c")
            XCTAssertEqual(hexString(joined.suffix(32)), tc["k"], "encaps \(i) k")
        }
        var rejection = 0
        for (i, tc) in decaps.enumerated() {
            XCTAssertEqual(hexString(kem.decapsulate(seed: try field(tc, "seed", bytes: 64), ciphertext: try field(tc, "c"))), tc["k"],
                           "decaps \(i) (\(tc["case"] ?? "?"))")
            if tc["case"] != "valid" { rejection += 1 }
        }
        XCTAssertEqual(rejection, 3, "three implicit-rejection cases")
    }

    // MARK: - (d) the registered bridge

    /// The holder as the HOST APP left it: these tests run inside Run.app, whose
    /// RunApp.init() called AppState.registerBridges() at launch. Nothing here registers
    /// anything first, so this fails if start-up stops registering the bridge.
    func test_hostApp_registeredSwiftMlKemAtLaunch() {
        XCTAssertTrue(MlKemBridgeHolder.shared.bridge is SwiftMlKem,
                      "app start-up must leave SwiftMlKem in MlKemBridgeHolder")
    }

    /// A second registerBridges() changes nothing: the instance start-up installed stays.
    @MainActor
    func test_registerBridges_isIdempotent() throws {
        let before = try XCTUnwrap(MlKemBridgeHolder.shared.bridge as? SwiftMlKem,
                                   "app start-up must leave SwiftMlKem in MlKemBridgeHolder")
        AppState.registerBridges()
        XCTAssertTrue((MlKemBridgeHolder.shared.bridge as? SwiftMlKem) === before, "re-registration must be a no-op")
    }

    /// The wipe argument in SwiftMlKem.swift / MlKem768.ios.kt relies on Foundation bridging
    /// an immutable NSData of more than 14 bytes to Data WITHOUT copying its bytes, so the
    /// Kotlin side's memset after the call zeros the bytes the C code read. Pinned here.
    func test_immutableNSDataBridgesToDataWithoutCopying() {
        let bytes: [UInt8] = (0..<64).map { UInt8($0) }
        let ns = NSData(bytes: bytes, length: bytes.count)
        let bridged = ns as Data
        let nsPtr = UnsafeRawPointer(ns.bytes)
        let dataPtr = bridged.withUnsafeBytes { $0.baseAddress }
        XCTAssertEqual(nsPtr, dataPtr, "Data bridged from an immutable NSData must share its bytes")
    }

    // MARK: - (e) lengths and tampering

    func test_wrongLengths_returnNil_neverTrap() {
        let seed = Data(repeating: 7, count: 64)
        let ek = try? XCTUnwrap(kem.keyGenFromSeed(seed: seed))
        XCTAssertNotNil(ek)
        for n in [0, 1, 32, 63, 65, 128] {
            XCTAssertNil(kem.keyGenFromSeed(seed: Data(repeating: 1, count: n)), "seed \(n)")
            XCTAssertNil(kem.decapsulate(seed: Data(repeating: 1, count: n), ciphertext: Data(count: 1088)), "decaps seed \(n)")
        }
        for n in [0, 1, 1183, 1185, 2400] {
            XCTAssertNil(kem.encapsulate(encapsulationKey: Data(count: n), randomness: Data(count: 32)), "ek \(n)")
        }
        for n in [0, 31, 33, 64] {
            XCTAssertNil(kem.encapsulate(encapsulationKey: ek ?? Data(), randomness: Data(count: n)), "m \(n)")
        }
        for n in [0, 1, 1087, 1089, 1120] {
            XCTAssertNil(kem.decapsulate(seed: seed, ciphertext: Data(count: n)), "ct \(n)")
        }
    }

    func test_roundTrip_andTamperedCiphertextGivesADifferentSecretWithoutFailing() throws {
        let seed = Data((0..<64).map { UInt8(truncatingIfNeeded: $0 &* 37 &+ 11) })
        let ek = try XCTUnwrap(kem.keyGenFromSeed(seed: seed))
        XCTAssertEqual(ek.count, 1184)
        let joined = try XCTUnwrap(kem.encapsulate(encapsulationKey: ek, randomness: Data(repeating: 0xa5, count: 32)))
        let c = Data(joined.prefix(1088)), k = Data(joined.suffix(32))
        XCTAssertEqual(kem.decapsulate(seed: seed, ciphertext: c), k, "round trip")

        for position in [0, 100, 1087] {
            var tampered = c
            tampered[position] ^= 0x01
            let kTampered = try XCTUnwrap(kem.decapsulate(seed: seed, ciphertext: tampered),
                                          "implicit rejection gives a value, never nil (byte \(position))")
            XCTAssertEqual(kTampered.count, 32)
            XCTAssertNotEqual(kTampered, k, "byte \(position)")
            // Deterministic: the same tampered ciphertext gives the same rejection value.
            XCTAssertEqual(kem.decapsulate(seed: seed, ciphertext: tampered), kTampered)
        }
        // Another key's seed does not open it either, and does not fail.
        var otherSeed = seed; otherSeed[63] ^= 0x80   // z only: same key pair, different rejection secret
        XCTAssertEqual(kem.decapsulate(seed: otherSeed, ciphertext: c), k, "z does not enter a valid decapsulation")
        var otherKey = seed; otherKey[0] ^= 0x80      // d: a different key pair
        let kOther = try XCTUnwrap(kem.decapsulate(seed: otherKey, ciphertext: c))
        XCTAssertNotEqual(kOther, k)
    }
}

/// The AES-256 CTR DRBG of the NIST PQC KAT generator (rng.c), to replay a round-3 .rsp seed.
/// Same construction as NistKatDrbg in MlKem768AcvpKatTest.kt.
private struct NistKatDrbg {
    private var key = [UInt8](repeating: 0, count: 32)
    private var v = [UInt8](repeating: 0, count: 16)

    init(seed: Data) { update(Array(seed)) }

    mutating func randomBytes(_ n: Int) -> Data {
        var out = [UInt8]()
        while out.count < n {
            increment()
            out += aes(v).prefix(n - out.count)
        }
        update(nil)
        return Data(out)
    }

    private mutating func update(_ provided: [UInt8]?) {
        var temp = [UInt8]()
        for _ in 0..<3 { increment(); temp += aes(v) }
        if let p = provided { for i in 0..<48 { temp[i] ^= p[i] } }
        key = Array(temp[0..<32])
        v = Array(temp[32..<48])
    }

    private mutating func increment() {
        for j in stride(from: 15, through: 0, by: -1) {
            if v[j] == 0xff { v[j] = 0 } else { v[j] += 1; break }
        }
    }

    private func aes(_ block: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 16)
        var moved = 0
        let status = CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode),
                             key, key.count, nil, block, block.count, &out, out.count, &moved)
        precondition(status == kCCSuccess && moved == 16)
        return out
    }
}
