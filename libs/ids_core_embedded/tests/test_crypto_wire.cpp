// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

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

IDS_TEST(prepared_hmac_hkdf_and_challenge_resync) {
    // 1. PreparedHmacKey must produce identical output to RFC 4231 Test Case 2
    const char* key = "Jefe";
    const char* data = "what do ya want for nothing?";
    ids::crypto::PreparedHmacKey prep;
    prep.init(reinterpret_cast<const uint8_t*>(key), 4U);
    std::array<uint8_t, 32> mac_fast{};
    std::array<uint8_t, 32> mac_ref{};
    prep.compute(reinterpret_cast<const uint8_t*>(data), std::strlen(data), mac_fast);
    ids::crypto::hmac_sha256(reinterpret_cast<const uint8_t*>(key), 4U,
                             reinterpret_cast<const uint8_t*>(data), std::strlen(data), mac_ref);
    IDS_ASSERT_TRUE(ids::crypto::constant_time_equal(mac_fast.data(), mac_ref.data(), 32U));

    // 2. HKDF domain separation separates wire key vs audit key
    ids::IdsConfig cfg{};
    std::array<uint8_t, 32> master{};
    master.fill(0x5AU);
    cfg.apply_master_key(master);
    IDS_ASSERT_FALSE(cfg.using_default_key());
    IDS_ASSERT_FALSE(ids::crypto::constant_time_equal(
        cfg.hmac_key.data(), cfg.effective_audit_key().data(), 32U));

    // 3. Sliding window accepts 1-packet out-of-order while blocking replay duplicate
    ids::wire::ReplayGuard rg;
    IDS_ASSERT_TRUE(rg.check_and_accept(0x10U, 5U));
    IDS_ASSERT_TRUE(rg.check_and_accept(0x10U, 7U));
    IDS_ASSERT_TRUE(rg.check_and_accept(0x10U, 6U));  // Reordered within window
    IDS_ASSERT_FALSE(rg.check_and_accept(0x10U, 6U)); // Exact replay rejected

    // 4. Challenge-response reboot resync recovers peer seq_num safely
    ids::IdsEngine receiver(cfg, 1U, 0x0001U);
    ids::IdsEngine sender(cfg, 1U, 0x0010U);
    receiver.arm(1000000ULL);
    sender.arm(1000000ULL);

    ids::wire::WireFrame wf{};
    wf.msg_type = ids::wire::WireMsgType::kHeartbeat;
    wf.node_id = 0x0010U;
    wf.seq_num = 50U;
    wf.timestamp_us = 1010000ULL;
    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> raw{};
    size_t len = ids::wire::encode_frame(wf, sender.prepared_wire_key(), raw.data(), raw.size());
    IDS_ASSERT_EQ(receiver.ingest_wire_frame(raw.data(), len, 1010000ULL), ids::wire::DecodeStatus::kOk);
    IDS_ASSERT_TRUE(receiver.rearm(1015000ULL, true));

    // Sender reboots back to seq=1 -> rejected initially, receiver emits kChallenge
    sender.reset(1U);
    sender.arm(1500000ULL);
    wf.seq_num = sender.next_tx_seq();
    wf.timestamp_us = 1500000ULL;
    len = ids::wire::encode_frame(wf, sender.prepared_wire_key(), raw.data(), raw.size());
    IDS_ASSERT_EQ(receiver.ingest_wire_frame(raw.data(), len, 1500000ULL),
                  ids::wire::DecodeStatus::kReplayRejected);

    ids::wire::WireFrame challenge{};
    IDS_ASSERT_TRUE(receiver.pop_control_tx(challenge));
    IDS_ASSERT_EQ(challenge.msg_type, ids::wire::WireMsgType::kChallenge);

    len = ids::wire::encode_frame(challenge, receiver.prepared_wire_key(), raw.data(), raw.size());
    IDS_ASSERT_EQ(sender.ingest_wire_frame(raw.data(), len, 1510000ULL), ids::wire::DecodeStatus::kOk);

    ids::wire::WireFrame ack{};
    IDS_ASSERT_TRUE(sender.pop_control_tx(ack));
    IDS_ASSERT_EQ(ack.msg_type, ids::wire::WireMsgType::kChallengeAck);

    len = ids::wire::encode_frame(ack, sender.prepared_wire_key(), raw.data(), raw.size());
    IDS_ASSERT_EQ(receiver.ingest_wire_frame(raw.data(), len, 1520000ULL), ids::wire::DecodeStatus::kOk);
    IDS_ASSERT_TRUE(receiver.rearm(1525000ULL, true));

    // Subsequent frame from rebooted sender now succeeds cleanly
    wf.seq_num = sender.next_tx_seq();
    wf.timestamp_us = 1530000ULL;
    len = ids::wire::encode_frame(wf, sender.prepared_wire_key(), raw.data(), raw.size());
    IDS_ASSERT_EQ(receiver.ingest_wire_frame(raw.data(), len, 1530000ULL), ids::wire::DecodeStatus::kOk);
}

IDS_TEST(chacha20_poly1305_rfc8439_and_wire_v2_aead) {
    // Verified RFC 8439 Section 2.8.2 test vector
    std::array<uint8_t, 32> key{};
    for (size_t i = 0U; i < 32U; ++i) {
        key[i] = static_cast<uint8_t>(0x80U + i);
    }
    const std::array<uint8_t, 12> nonce{
        0x07U, 0x00U, 0x00U, 0x00U, 0x40U, 0x41U, 0x42U, 0x43U, 0x44U, 0x45U, 0x46U, 0x47U};
    const std::array<uint8_t, 12> aad{
        0x50U, 0x51U, 0x52U, 0x53U, 0xc0U, 0xc1U, 0xc2U, 0xc3U, 0xc4U, 0xc5U, 0xc6U, 0xc7U};
    const char* pt_str =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const size_t pt_len = std::strlen(pt_str);
    IDS_ASSERT_EQ(pt_len, 114U);

    std::array<uint8_t, 114> ct{};
    std::array<uint8_t, 16> tag{};
    ids::crypto::aead_chacha20_poly1305_encrypt(
        key.data(), nonce.data(), aad.data(), aad.size(),
        reinterpret_cast<const uint8_t*>(pt_str), pt_len, ct.data(), tag.data());

    char tag_hex[33]{};
    ids::crypto::bytes_to_hex(tag.data(), tag.size(), tag_hex, sizeof(tag_hex));
    IDS_ASSERT_EQ(std::string(tag_hex), std::string("1ae10b594f09e26a7e902ecbd0600691"));

    std::array<uint8_t, 114> dec{};
    IDS_ASSERT_TRUE(ids::crypto::aead_chacha20_poly1305_decrypt(
        key.data(), nonce.data(), aad.data(), aad.size(), ct.data(), pt_len, tag.data(), dec.data()));
    IDS_ASSERT_EQ(std::memcmp(dec.data(), pt_str, pt_len), 0);

    // WireFrame v2 encrypted AEAD roundtrip + confidentiality + require_wire_aead enforcement
    ids::IdsConfig cfg{};
    std::array<uint8_t, 32> master{};
    master.fill(0x7CU);
    cfg.apply_master_key(master);
    cfg.require_wire_aead = true;

    ids::IdsEngine engine(cfg, 1U, 0x0001U);
    engine.arm(1000000ULL);

    ids::wire::WireFrame wf{};
    wf.msg_type = ids::wire::WireMsgType::kCommandSample;
    wf.node_id = 0x10U;
    wf.seq_num = 1U;
    wf.timestamp_us = 1010000ULL;
    wf.payload_len = ids::wire::pack_command(
        ids::TelemetryCommand{1010000ULL, 0.55F, 0.0F, 0.0F, 0.0F, 0.0F, 0.25F},
        wf.payload.data(), wf.payload.size());

    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> enc_raw{};
    const size_t enc_len = ids::wire::encode_encrypted_frame(
        wf, cfg.effective_aead_key(), enc_raw.data(), enc_raw.size());
    IDS_ASSERT_TRUE(enc_len > 0U);
    // Plaintext payload bytes must not appear verbatim on the wire
    IDS_ASSERT_TRUE(std::memcmp(enc_raw.data() + ids::wire::kWireHeaderBytes,
                                wf.payload.data(), wf.payload_len) != 0);

    // v1 unencrypted HMAC frame must be rejected when require_wire_aead=true
    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> v1_raw{};
    const size_t v1_len = ids::wire::encode_frame(
        wf, engine.prepared_wire_key(), v1_raw.data(), v1_raw.size());
    IDS_ASSERT_EQ(engine.ingest_wire_frame(v1_raw.data(), v1_len, 1010000ULL),
                  ids::wire::DecodeStatus::kBadMagicOrVersion);

    // v2 AEAD frame decrypts cleanly and authenticates
    ids::wire::WireFrame decoded{};
    IDS_ASSERT_EQ(engine.ingest_wire_frame(enc_raw.data(), enc_len, 1010000ULL, &decoded),
                  ids::wire::DecodeStatus::kOk);
    IDS_ASSERT_EQ(decoded.payload_len, wf.payload_len);
    IDS_ASSERT_EQ(std::memcmp(decoded.payload.data(), wf.payload.data(), wf.payload_len), 0);
}

int main() { return ids::test::run_all(); }
