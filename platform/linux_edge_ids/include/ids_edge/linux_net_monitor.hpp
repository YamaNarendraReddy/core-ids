// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef IDS_EDGE_LINUX_NET_MONITOR_HPP
#define IDS_EDGE_LINUX_NET_MONITOR_HPP

#include "ids_embedded/detectors.hpp"
#include "ids_embedded/types.hpp"

#include <cstdint>
#include <string>

namespace ids_edge {

struct NetHealthSnapshot {
    uint64_t timestamp_us{0U};
    uint32_t tcp_syn_recv{0U};
    uint32_t tcp_established{0U};
    uint32_t tcp_listen{0U};
    uint64_t rx_bytes_per_sec{0U};
    uint64_t tx_bytes_per_sec{0U};
    uint64_t rx_packets_per_sec{0U};
    float traffic_cusum{0.0F};
};

class LinuxNetMonitor {
public:
    void set_thresholds(uint32_t syn_recv_limit, uint64_t rx_bps_limit) noexcept;

    // Reads real /proc/net/tcp, /proc/net/tcp6, and /proc/net/dev (or test paths).
    [[nodiscard]] bool sample_and_evaluate(
        uint64_t now_us,
        NetHealthSnapshot& out_snap,
        ids::DetectionEvent& out_alert,
        bool& alert_triggered,
        const std::string& proc_tcp_path = "/proc/net/tcp",
        const std::string& proc_net_dev_path = "/proc/net/dev") noexcept;

    // Pure parser helper exposed for deterministic unit tests.
    static void parse_proc_net_tcp_text(const std::string& content,
                                        uint32_t& syn_recv,
                                        uint32_t& established,
                                        uint32_t& listen) noexcept;

    static void parse_proc_net_dev_text(const std::string& content,
                                        uint64_t& rx_bytes,
                                        uint64_t& rx_packets,
                                        uint64_t& tx_bytes) noexcept;

private:
    uint32_t syn_recv_limit_{32U};
    uint64_t rx_bps_limit_{50ULL * 1024ULL * 1024ULL}; // 50 MB/s default ceiling
    bool has_prev_{false};
    uint64_t prev_ts_us_{0U};
    uint64_t prev_rx_bytes_{0U};
    uint64_t prev_tx_bytes_{0U};
    uint64_t prev_rx_packets_{0U};
    double ewma_rx_bps_{0.0};
    ids::CusumDetector cusum_{};
};

} // namespace ids_edge

#endif // IDS_EDGE_LINUX_NET_MONITOR_HPP
