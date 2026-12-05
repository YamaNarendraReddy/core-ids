#include "ids_embedded/audit_ledger.hpp"
#include "ids_embedded/ids_engine.hpp"
#include "ids_embedded/sha256_hmac.hpp"
#include "ids_embedded/wire_protocol.hpp"
#include "test_harness.hpp"

#include <cstring>
#include <string>

IDS_TEST(fips180_sha256_and_rfc4231_hmac_vectors) {
    // NIST vector: SHA-256("abc")
    const char* abc = "abc";
    std::array<uint8_t, 32> digest{};
    ids::crypto::Sha256::hash(reinterpret_cast<const uint8_t*>(abc), 3U, digest);
    char hex[65]{};
    ids::crypto::bytes_to_hex(digest.data(), digest.size(), hex, sizeof(hex));
    IDS_ASSERT_EQ(std::string(hex),
                  std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
    const char* key = "Jefe";
    const char* data = "what do ya want for nothing?";
    std::array<uint8_t, 32> mac{};
    ids::crypto::hmac_sha256(reinterpret_cast<const uint8_t*>(key),
                             4U,
                             reinterpret_cast<const uint8_t*>(data),
                             std::strlen(data),
                             mac);
    ids::crypto::bytes_to_hex(mac.data(), mac.size(), hex, sizeof(hex));
    IDS_ASSERT_EQ(std::string(hex),
                  std::string("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
}

IDS_TEST(wire_protocol_cobs_hmac_and_replay_rejection) {
    ids::IdsConfig cfg{};
    ids::IdsEngine engine(cfg);
    engine.arm(1000000ULL);

    ids::wire::WireFrame frame{};
    frame.msg_type = ids::wire::WireMsgType::kCommandSample;
    frame.node_id = 7U;
    frame.seq_num = 1U;
    frame.timestamp_us = 1005000ULL;
    ids::TelemetryCommand cmd{1005000ULL, 0.45F, 0.0F, 0.0F, 0.0F, 0.0F, 0.25F};
    frame.payload_len = ids::wire::pack_command(cmd, frame.payload.data(), frame.payload.size());

    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> raw{};
    const size_t raw_len = ids::wire::encode_frame(frame, cfg.hmac_key, raw.data(), raw.size());
    IDS_ASSERT_TRUE(raw_len > 0U);

    // COBS roundtrip with streaming byte decoder (simulated UART RX)
    std::array<uint8_t, ids::wire::kMaxCobsFrameBytes> encoded{};
    const size_t enc_len = ids::wire::cobs_encode(raw.data(), raw_len, encoded.data(), encoded.size());
    IDS_ASSERT_TRUE(enc_len > 0U);
    encoded[enc_len] = 0x00U;

    ids::wire::CobsStreamDecoder<> rx;
    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> out_raw{};
    size_t out_len = 0U;
    for (size_t i = 0; i <= enc_len; ++i) {
        out_len = rx.feed_byte(encoded[i], out_raw.data(), out_raw.size());
    }
    IDS_ASSERT_EQ(out_len, raw_len);
    IDS_ASSERT_EQ(engine.ingest_wire_frame(out_raw.data(), out_len, 1005000ULL),
                  ids::wire::DecodeStatus::kOk);

    // Replay same seq_num = 1 -> MUST reject & alert
    IDS_ASSERT_EQ(engine.ingest_wire_frame(out_raw.data(), out_len, 1006000ULL),
                  ids::wire::DecodeStatus::kReplayRejected);

    // Tamper 1 bit in payload -> MUST fail CRC / HMAC
    auto bad_raw = out_raw;
    bad_raw[22] ^= 0x01U;
    IDS_ASSERT_EQ(engine.ingest_wire_frame(bad_raw.data(), out_len, 1007000ULL),
                  ids::wire::DecodeStatus::kBadCrc);

    // Valid CRC with wrong HMAC key -> MUST trigger WIRE_AUTH_FAIL
    auto bad_key = cfg.hmac_key;
    bad_key[0] ^= 0xFFU;
    frame.seq_num = 2U;
    const size_t forged_len = ids::wire::encode_frame(frame, bad_key, raw.data(), raw.size());
    IDS_ASSERT_EQ(engine.ingest_wire_frame(raw.data(), forged_len, 1008000ULL),
                  ids::wire::DecodeStatus::kBadHmac);
}

IDS_TEST(keyed_audit_ledger_detects_tamper_and_supports_restart_continuation) {
    ids::IdsConfig cfg{};
    ids::AuditLedgerEngine ledger1(cfg.hmac_key, 1U);

    ids::DetectionEvent ev{};
    ev.timestamp_us = 500000ULL;
    ev.attack_type = ids::AttackType::kDosRate;
    ev.tier = ids::DetectionTier::kTier1Deterministic;
    ev.severity = ids::Severity::kCritical;
    ev.confidence = 0.99F;
    ev.metric_value = 250.0F;
    ev.threshold = 100.0F;
    ids::copy_cstr(ev.source.data(), ev.source.size(), "/cmd_vel");
    // Deliberately include tricky tokens like "|HMAC=fake|" in detail to test sanitizer!
    ids::copy_cstr(ev.detail.data(), ev.detail.size(), "Flood |HMAC=spoofed|");

    const auto r0 = ledger1.append(ev);
    ev.timestamp_us = 600000ULL;
    const auto r1 = ledger1.append(ev);

    // Simulate process restart continuing the same log file at index=2, boot_epoch=2
    ids::AuditLedgerEngine ledger2(cfg.hmac_key, 2U);
    ledger2.seed_tail(ledger1.next_index(), 2U, ledger1.last_hmac());
    ev.timestamp_us = 700000ULL;
    const auto r2 = ledger2.append(ev);

    std::array<char, 512> l0{}, l1{}, l2{};
    const size_t n0 = r0.format_line(l0.data(), l0.size());
    const size_t n1 = r1.format_line(l1.data(), l1.size());
    const size_t n2 = r2.format_line(l2.data(), l2.size());
    IDS_ASSERT_TRUE(n0 > 0U && n1 > 0U && n2 > 0U);

    std::array<uint8_t, 32> prev{};
    std::array<uint8_t, 32> out_hmac{};
    uint64_t idx = 0U;
    uint32_t epoch = 0U;

    IDS_ASSERT_TRUE(ids::AuditLedgerEngine::verify_line(
        l0.data(), n0, cfg.hmac_key, 0U, prev, idx, epoch, out_hmac));
    prev = out_hmac;
    IDS_ASSERT_TRUE(ids::AuditLedgerEngine::verify_line(
        l1.data(), n1, cfg.hmac_key, 1U, prev, idx, epoch, out_hmac));
    prev = out_hmac;
    IDS_ASSERT_TRUE(ids::AuditLedgerEngine::verify_line(
        l2.data(), n2, cfg.hmac_key, 2U, prev, idx, epoch, out_hmac));
    IDS_ASSERT_EQ(epoch, 2U);

    // Tamper detail text -> MUST fail HMAC verification
    l1[45] = (l1[45] == 'X') ? 'Y' : 'X';
    prev = r0.hmac;
    IDS_ASSERT_FALSE(ids::AuditLedgerEngine::verify_line(
        l1.data(), n1, cfg.hmac_key, 1U, prev, idx, epoch, out_hmac));
}

int main() { return ids::test::run_all(); }
