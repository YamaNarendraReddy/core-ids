// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_edge/linux_net_monitor.hpp"
#include "ids_edge/persistent_audit.hpp"
#include "ids_edge/transports.hpp"
#include "ids_embedded/ids_engine.hpp"
#include "../../../libs/ids_core_embedded/tests/test_harness.hpp"

#include <arpa/inet.h>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

IDS_TEST(proc_net_tcp_syn_recv_and_dev_flood) {
    const std::string fake_tcp =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt\n"
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n"
        "   1: 0A00020F:0050 0A000201:D101 03 00000000:00000000 00:00000000 00000000\n"
        "   2: 0A00020F:0050 0A000201:D102 03 00000000:00000000 00:00000000 00000000\n"
        "   3: 0A00020F:0050 0A000201:D103 03 00000000:00000000 00:00000000 00000000\n"
        "   4: 0A00020F:0050 0A000201:D104 01 00000000:00000000 00:00000000 00000000\n";

    uint32_t syn = 0, est = 0, lst = 0;
    ids_edge::LinuxNetMonitor::parse_proc_net_tcp_text(fake_tcp, syn, est, lst);
    IDS_ASSERT_EQ(syn, 3U);
    IDS_ASSERT_EQ(est, 1U);
    IDS_ASSERT_EQ(lst, 1U);

    // Evaluate against fake files with syn limit = 2 -> triggers NETWORK_SYN_FLOOD
    const std::string tcp_path = "/tmp/test_proc_tcp.txt";
    const std::string dev_path = "/tmp/test_proc_dev.txt";
    {
        std::ofstream f(tcp_path);
        f << fake_tcp;
    }
    {
        std::ofstream f(dev_path);
        f << "Inter-|   Receive                                                |  Transmit\n"
             " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets\n"
             "    lo: 1000 10 0 0 0 0 0 0 1000 10\n"
             "  eth0: 50000 100 0 0 0 0 0 0 25000 50\n";
    }

    ids_edge::LinuxNetMonitor mon;
    mon.set_thresholds(2U, 10000000ULL);
    ids_edge::NetHealthSnapshot snap{};
    ids::DetectionEvent alert{};
    bool triggered = false;
    IDS_ASSERT_TRUE(mon.sample_and_evaluate(1000000ULL, snap, alert, triggered, tcp_path, dev_path));
    IDS_ASSERT_TRUE(triggered);
    IDS_ASSERT_EQ(alert.attack_type, ids::AttackType::kNetworkSynFlood);
    std::remove(tcp_path.c_str());
    std::remove(dev_path.c_str());
}

IDS_TEST(persistent_audit_continues_chain_across_restarts_and_detects_tamper) {
    const std::string log_path = "/tmp/test_edge_audit_persist.log";
    std::remove(log_path.c_str());

    const ids::IdsConfig cfg{};
    {
        ids::IdsEngine engine1(cfg, 1U);
        ids_edge::PersistentAuditLog audit1(log_path, cfg.hmac_key);
        uint32_t epoch = 0U;
        IDS_ASSERT_TRUE(audit1.open_and_seed(engine1.audit_ledger(), epoch));
        IDS_ASSERT_EQ(epoch, 1U);

        ids::DetectionEvent ev{};
        ev.timestamp_us = 100000ULL;
        ev.attack_type = ids::AttackType::kDosRate;
        ev.tier = ids::DetectionTier::kTier1Deterministic;
        ev.severity = ids::Severity::kCritical;
        ev.confidence = 0.99F;
        ids::copy_cstr(ev.source.data(), ev.source.size(), "/cmd_vel");
        ids::copy_cstr(ev.detail.data(), ev.detail.size(), "Boot 1 DoS flood");
        (void)engine1.audit_ledger().append(ev);
    }

    {
        ids::IdsEngine engine2(cfg, 1U);
        ids_edge::PersistentAuditLog audit2(log_path, cfg.hmac_key);
        uint32_t epoch = 0U;
        IDS_ASSERT_TRUE(audit2.open_and_seed(engine2.audit_ledger(), epoch));
        IDS_ASSERT_EQ(epoch, 2U);

        ids::DetectionEvent ev{};
        ev.timestamp_us = 200000ULL;
        ev.attack_type = ids::AttackType::kCanUnauthorizedId;
        ev.tier = ids::DetectionTier::kTier0NetworkBus;
        ev.severity = ids::Severity::kCritical;
        ev.confidence = 0.99F;
        ids::copy_cstr(ev.source.data(), ev.source.size(), "can0");
        ids::copy_cstr(ev.detail.data(), ev.detail.size(), "Boot 2 CAN spoof");
        (void)engine2.audit_ledger().append(ev);
    }

    uint64_t verified = 0U;
    std::string err;
    IDS_ASSERT_TRUE(ids_edge::PersistentAuditLog::verify_file(log_path, cfg.hmac_key, verified, err));
    IDS_ASSERT_EQ(verified, 2ULL);

    // Tamper 1 byte -> verify_file MUST fail and refuse subsequent open_and_seed
    {
        std::fstream f(log_path, std::ios::in | std::ios::out);
        f.seekp(80);
        f.put('Z');
    }
    IDS_ASSERT_FALSE(ids_edge::PersistentAuditLog::verify_file(log_path, cfg.hmac_key, verified, err));
    std::remove(log_path.c_str());
}

IDS_TEST(udp_authenticated_wire_roundtrip_and_attack_detection) {
    ids::IdsConfig cfg{};
    ids::IdsEngine rx_engine(cfg);
    rx_engine.arm(1000000ULL);

    ids_edge::EdgeTransports rx_transport;
    IDS_ASSERT_TRUE(rx_transport.open_udp(18889U, "127.0.0.1", 18890U));

    const int tx_sock = socket(AF_INET, SOCK_DGRAM, 0);
    IDS_ASSERT_TRUE(tx_sock >= 0);

    ids::wire::WireFrame wf{};
    wf.msg_type = ids::wire::WireMsgType::kCommandSample;
    wf.node_id = 0x10U;
    wf.seq_num = 1U;
    wf.timestamp_us = 1010000ULL;
    wf.payload_len = ids::wire::pack_command(
        ids::TelemetryCommand{1010000ULL, 3.5F, 0.0F, 0.0F, 0.0F, 0.0F, 0.0F},
        wf.payload.data(), wf.payload.size());
    std::array<uint8_t, ids::wire::kMaxWireFrameBytes> raw{};
    const size_t raw_len = ids::wire::encode_frame(wf, cfg.hmac_key, raw.data(), raw.size());

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(18889U);
    inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);
    IDS_ASSERT_TRUE(sendto(tx_sock, raw.data(), raw_len, 0,
                           reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) > 0);
    close(tx_sock);

    usleep(5000);
    rx_transport.poll_all(rx_engine, 1015000ULL);
    IDS_ASSERT_EQ(rx_engine.state(), ids::IdsState::kSafeStop);
}

IDS_TEST(high_rate_can_burst_preserves_unbroken_audit_chain) {
    const std::string log_path = "/tmp/test_edge_audit_burst.log";
    std::remove(log_path.c_str());

    const ids::IdsConfig cfg{};
    {
        ids::IdsEngine engine(cfg, 1U);
        (void)engine.can_guard().add_rule(ids::CanRule{0x101U, 8U, false, 5000U, 0U});

        ids_edge::PersistentAuditLog audit(log_path, cfg.hmac_key);
        uint32_t epoch = 0U;
        IDS_ASSERT_TRUE(audit.open_and_seed(engine.audit_ledger(), epoch));
        IDS_ASSERT_EQ(epoch, 1U);

        engine.arm(1000000ULL);
        // Burst 100 alerts in a single poll tick (> AuditLedgerEngine::kRingCapacity = 64)
        for (uint32_t i = 0; i < 100U; ++i) {
            ids::CanFrame bad{};
            bad.timestamp_us = 1000000ULL + i;
            bad.can_id = 0x666U;
            bad.dlc = 8U;
            engine.on_can_frame(bad, bad.timestamp_us);
        }
    }

    uint64_t verified = 0U;
    std::string err;
    IDS_ASSERT_TRUE(ids_edge::PersistentAuditLog::verify_file(log_path, cfg.hmac_key, verified, err));
    IDS_ASSERT_EQ(verified, 100ULL);
    std::remove(log_path.c_str());
}

IDS_TEST(master_key_provisioning_and_hkdf_separation) {
    const std::string key_path = "/tmp/test_ids_master.key";
    {
        std::ofstream f(key_path);
        f << "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n";
    }
    // Strict mode requires 0600 key files.
    (void)::chmod(key_path.c_str(), 0600);

    ids::IdsConfig cfg{};
    std::string src;
    std::string err;
    IDS_ASSERT_TRUE(ids_edge::load_configured_master_key(key_path, cfg, true, src, err));
    IDS_ASSERT_FALSE(cfg.using_default_key());
    IDS_ASSERT_TRUE(cfg.has_separate_audit_key);
    IDS_ASSERT_TRUE(cfg.hmac_key != cfg.effective_audit_key());

    ids::IdsConfig strict_empty{};
    IDS_ASSERT_FALSE(ids_edge::load_configured_master_key("", strict_empty, true, src, err));

    std::remove(key_path.c_str());
}

IDS_TEST(audit_partial_tail_repaired_and_truncation_detected) {
    const std::string log_path = "/tmp/test_edge_audit_tail.log";
    const std::string ckpt_path = log_path + ".ckpt";
    std::remove(log_path.c_str());
    std::remove(ckpt_path.c_str());

    const ids::IdsConfig cfg{};
    auto append_event = [](ids::IdsEngine& engine, uint64_t ts, const char* detail) {
        ids::DetectionEvent ev{};
        ev.timestamp_us = ts;
        ev.attack_type = ids::AttackType::kDosRate;
        ev.tier = ids::DetectionTier::kTier1Deterministic;
        ev.severity = ids::Severity::kCritical;
        ev.confidence = 0.99F;
        ids::copy_cstr(ev.source.data(), ev.source.size(), "/cmd_vel");
        ids::copy_cstr(ev.detail.data(), ev.detail.size(), detail);
        (void)engine.audit_ledger().append(ev);
    };

    {
        ids::IdsEngine engine(cfg, 1U);
        ids_edge::PersistentAuditLog audit(log_path, cfg.hmac_key);
        uint32_t epoch = 0U;
        IDS_ASSERT_TRUE(audit.open_and_seed(engine.audit_ledger(), epoch));
        append_event(engine, 100000ULL, "record one");
        append_event(engine, 200000ULL, "record two");
        append_event(engine, 300000ULL, "record three");
    }

    // Simulate a power loss mid-append: a partial final record without a newline.
    {
        std::ofstream f(log_path, std::ios::out | std::ios::app);
        f << "IDX=99|EPOCH=2|TS_US=1";
    }
    {
        ids::IdsEngine engine(cfg, 1U);
        ids_edge::PersistentAuditLog audit(log_path, cfg.hmac_key);
        uint32_t epoch = 0U;
        IDS_ASSERT_TRUE(audit.open_and_seed(engine.audit_ledger(), epoch));
        IDS_ASSERT_EQ(epoch, 2U);
        audit.flush();
    }
    uint64_t verified = 0U;
    std::string err;
    IDS_ASSERT_TRUE(ids_edge::PersistentAuditLog::verify_file(log_path, cfg.hmac_key, verified, err));
    IDS_ASSERT_EQ(verified, 3ULL);

    // Drop one complete, previously durable record. The checkpoint must catch it.
    {
        std::string data;
        {
            std::ifstream in(log_path, std::ios::binary);
            data.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        }
        if (!data.empty() && data.back() == '\n') {
            data.pop_back();
        }
        const auto prev = data.rfind('\n');
        data.erase(prev == std::string::npos ? 0U : prev + 1U);
        std::ofstream out(log_path, std::ios::binary | std::ios::trunc);
        out.write(data.data(), static_cast<std::streamsize>(data.size()));
    }
    {
        ids::IdsEngine engine(cfg, 1U);
        ids_edge::PersistentAuditLog audit(log_path, cfg.hmac_key);
        uint32_t epoch = 0U;
        IDS_ASSERT_FALSE(audit.open_and_seed(engine.audit_ledger(), epoch));
    }

    std::remove(log_path.c_str());
    std::remove(ckpt_path.c_str());
}

int main() { return ids::test::run_all(); }
