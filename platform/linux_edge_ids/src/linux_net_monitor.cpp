// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_edge/linux_net_monitor.hpp"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <sstream>

namespace ids_edge {

void LinuxNetMonitor::set_thresholds(uint32_t syn_recv_limit, uint64_t rx_bps_limit) noexcept {
    syn_recv_limit_ = syn_recv_limit;
    rx_bps_limit_ = rx_bps_limit;
}

void LinuxNetMonitor::parse_proc_net_tcp_text(const std::string& content,
                                              uint32_t& syn_recv,
                                              uint32_t& established,
                                              uint32_t& listen) noexcept {
    syn_recv = 0U;
    established = 0U;
    listen = 0U;

    std::istringstream iss(content);
    std::string line;
    bool first = true;
    while (std::getline(iss, line)) {
        if (first) {
            first = false;
            continue;
        }
        std::istringstream row(line);
        std::string sl, local_addr, rem_addr, st_hex;
        if (!(row >> sl >> local_addr >> rem_addr >> st_hex)) {
            continue;
        }
        // Linux TCP states in /proc/net/tcp: 01=ESTABLISHED, 03=SYN_RECV, 0A=LISTEN
        if (st_hex == "03") {
            ++syn_recv;
        } else if (st_hex == "01") {
            ++established;
        } else if (st_hex == "0A" || st_hex == "0a") {
            ++listen;
        }
    }
}

void LinuxNetMonitor::parse_proc_net_dev_text(const std::string& content,
                                              uint64_t& rx_bytes,
                                              uint64_t& rx_packets,
                                              uint64_t& tx_bytes) noexcept {
    rx_bytes = 0ULL;
    rx_packets = 0ULL;
    tx_bytes = 0ULL;

    std::istringstream iss(content);
    std::string line;
    int line_idx = 0;
    while (std::getline(iss, line)) {
        ++line_idx;
        if (line_idx <= 2) {
            continue; // skip 2 header lines
        }
        const auto colon = line.find(':');
        if (colon == std::string::npos) {
            continue;
        }
        std::string iface = line.substr(0, colon);
        // Trim leading spaces
        const auto first_ns = iface.find_first_not_of(" \t");
        if (first_ns != std::string::npos) {
            iface = iface.substr(first_ns);
        }
        if (iface == "lo") {
            continue;
        }
        std::istringstream stats(line.substr(colon + 1));
        uint64_t rbytes = 0, rpkts = 0, skip = 0, tbytes = 0;
        if (!(stats >> rbytes >> rpkts)) {
            continue;
        }
        for (int i = 0; i < 6; ++i) {
            if (!(stats >> skip)) {
                break;
            }
        }
        if (stats >> tbytes) {
            rx_bytes += rbytes;
            rx_packets += rpkts;
            tx_bytes += tbytes;
        }
    }
}

bool LinuxNetMonitor::sample_and_evaluate(uint64_t now_us,
                                          NetHealthSnapshot& out_snap,
                                          ids::DetectionEvent& out_alert,
                                          bool& alert_triggered,
                                          const std::string& proc_tcp_path,
                                          const std::string& proc_net_dev_path) noexcept {
    alert_triggered = false;
    out_snap = NetHealthSnapshot{};
    out_snap.timestamp_us = now_us;

    std::string tcp_text;
    {
        std::ifstream f(proc_tcp_path);
        if (f.is_open()) {
            std::ostringstream ss;
            ss << f.rdbuf();
            tcp_text = ss.str();
        }
    }
    parse_proc_net_tcp_text(tcp_text, out_snap.tcp_syn_recv, out_snap.tcp_established, out_snap.tcp_listen);

    std::string dev_text;
    {
        std::ifstream f(proc_net_dev_path);
        if (f.is_open()) {
            std::ostringstream ss;
            ss << f.rdbuf();
            dev_text = ss.str();
        }
    }
    uint64_t rx_b = 0ULL, rx_p = 0ULL, tx_b = 0ULL;
    parse_proc_net_dev_text(dev_text, rx_b, rx_p, tx_b);

    if (has_prev_ && now_us > prev_ts_us_) {
        const double dt = std::max(0.05, static_cast<double>(now_us - prev_ts_us_) * 1.0e-6);
        const uint64_t drx = (rx_b >= prev_rx_bytes_) ? (rx_b - prev_rx_bytes_) : 0ULL;
        const uint64_t dtx = (tx_b >= prev_tx_bytes_) ? (tx_b - prev_tx_bytes_) : 0ULL;
        const uint64_t drp = (rx_p >= prev_rx_packets_) ? (rx_p - prev_rx_packets_) : 0ULL;

        out_snap.rx_bytes_per_sec = static_cast<uint64_t>(static_cast<double>(drx) / dt);
        out_snap.tx_bytes_per_sec = static_cast<uint64_t>(static_cast<double>(dtx) / dt);
        out_snap.rx_packets_per_sec = static_cast<uint64_t>(static_cast<double>(drp) / dt);

        if (ewma_rx_bps_ <= 0.0) {
            ewma_rx_bps_ = static_cast<double>(out_snap.rx_bytes_per_sec);
        } else {
            ewma_rx_bps_ = (0.85 * ewma_rx_bps_) + (0.15 * static_cast<double>(out_snap.rx_bytes_per_sec));
        }

        const float norm_ratio =
            static_cast<float>(out_snap.rx_bytes_per_sec) / static_cast<float>(std::max<uint64_t>(rx_bps_limit_, 1ULL));
        out_snap.traffic_cusum = cusum_.update(norm_ratio, 0.25F, 0.25F);
    }

    has_prev_ = true;
    prev_ts_us_ = now_us;
    prev_rx_bytes_ = rx_b;
    prev_tx_bytes_ = tx_b;
    prev_rx_packets_ = rx_p;

    if (out_snap.tcp_syn_recv > syn_recv_limit_) {
        alert_triggered = true;
        out_alert = ids::DetectionEvent{};
        out_alert.timestamp_us = now_us;
        out_alert.attack_type = ids::AttackType::kNetworkSynFlood;
        out_alert.tier = ids::DetectionTier::kTier0NetworkBus;
        out_alert.severity = ids::Severity::kCritical;
        out_alert.confidence =
            std::min(1.0F, static_cast<float>(out_snap.tcp_syn_recv) / static_cast<float>(syn_recv_limit_));
        out_alert.metric_value = static_cast<float>(out_snap.tcp_syn_recv);
        out_alert.threshold = static_cast<float>(syn_recv_limit_);
        ids::copy_cstr(out_alert.source.data(), out_alert.source.size(), "/proc/net/tcp");
        std::snprintf(out_alert.detail.data(),
                      out_alert.detail.size(),
                      "TCP SYN_RECV flood detected: %u > %u",
                      static_cast<unsigned int>(out_snap.tcp_syn_recv),
                      static_cast<unsigned int>(syn_recv_limit_));
    } else if (out_snap.rx_bytes_per_sec > rx_bps_limit_ || out_snap.traffic_cusum > 2.5F) {
        alert_triggered = true;
        out_alert = ids::DetectionEvent{};
        out_alert.timestamp_us = now_us;
        out_alert.attack_type = ids::AttackType::kDosRate;
        out_alert.tier = ids::DetectionTier::kTier0NetworkBus;
        out_alert.severity = ids::Severity::kWarning;
        out_alert.confidence = 0.82F;
        out_alert.metric_value = static_cast<float>(out_snap.rx_bytes_per_sec);
        out_alert.threshold = static_cast<float>(rx_bps_limit_);
        ids::copy_cstr(out_alert.source.data(), out_alert.source.size(), "/proc/net/dev");
        std::snprintf(out_alert.detail.data(),
                      out_alert.detail.size(),
                      "Network RX anomaly: %llu B/s (CUSUM=%.2f)",
                      static_cast<unsigned long long>(out_snap.rx_bytes_per_sec),
                      static_cast<double>(out_snap.traffic_cusum));
    }
    return true;
}

} // namespace ids_edge
