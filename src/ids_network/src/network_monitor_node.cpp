// =============================================================================
// network_monitor_node.cpp  —  Tier 0 IDS
//
// Reads the same 25 OS/network features from /proc every second,
// runs the trained RandomForest model, and publishes alerts to /ids/alerts
// when a network-level attack (nmap SYN flood, metasploit SYN flood, etc.) is
// detected.
// =============================================================================

#include <rclcpp/rclcpp.hpp>
#include <std_msgs/msg/string.hpp>

#include <mlpack/core.hpp>
#include <mlpack/methods/random_forest/random_forest.hpp>
#include <armadillo>

#include <fstream>
#include <sstream>
#include <string>
#include <chrono>
#include <ctime>

using SteadyClock = std::chrono::steady_clock;

// ── /proc helpers ────────────────────────────────────────────────────────────

struct ProcSnapshot {
    // /proc/meminfo  (kB)
    double MemFree{0}, Buffers{0}, Cached{0},
           Active{0}, Inactive{0}, SwapFree{0};

    // /proc/vmstat
    double pgpgin{0}, pgpgout{0}, pgfault{0}, pgmajfault{0},
           pgactivate{0}, pgdeactivate{0}, pgfree{0},
           pgalloc_dma{0}, nr_active_file{0}, nr_inactive_file{0};

    // /proc/net/snmp   TcpExt counters
    double Tcp_Established{0}, Tcp_Syn{0}, Tcp_Close{0},
           Tcp_TimeWait{0}, Tcp_Listen{0};

    // /proc/net/dev    (bytes, deltas computed each tick)
    double Net_Sent{0}, Net_Received{0};

    // /proc/diskstats  (sectors read/written, deltas)
    double Disk_Read{0}, Disk_Write{0};
};

// Read a /proc/key-value file (space or colon separated)
static std::unordered_map<std::string, double> readKV(const std::string& path)
{
    std::unordered_map<std::string, double> m;
    std::ifstream f(path);
    std::string line;
    while (std::getline(f, line)) {
        std::istringstream ss(line);
        std::string key; double val;
        ss >> key;
        // strip trailing colon
        if (!key.empty() && key.back() == ':') key.pop_back();
        if (ss >> val) m[key] = val;
    }
    return m;
}

static ProcSnapshot readProc()
{
    ProcSnapshot s;

    // /proc/meminfo
    auto mem = readKV("/proc/meminfo");
    s.MemFree   = mem.count("MemFree")   ? mem["MemFree"]   : 0;
    s.Buffers   = mem.count("Buffers")   ? mem["Buffers"]   : 0;
    s.Cached    = mem.count("Cached")    ? mem["Cached"]    : 0;
    s.Active    = mem.count("Active")    ? mem["Active"]    : 0;
    s.Inactive  = mem.count("Inactive")  ? mem["Inactive"]  : 0;
    s.SwapFree  = mem.count("SwapFree")  ? mem["SwapFree"]  : 0;

    // /proc/vmstat
    auto vm = readKV("/proc/vmstat");
    auto vget = [&](const char* k){ return vm.count(k) ? vm[k] : 0; };
    s.pgpgin          = vget("pgpgin");
    s.pgpgout         = vget("pgpgout");
    s.pgfault         = vget("pgfault");
    s.pgmajfault      = vget("pgmajfault");
    s.pgactivate      = vget("pgactivate");
    s.pgdeactivate    = vget("pgdeactivate");
    s.pgfree          = vget("pgfree");
    s.pgalloc_dma     = vget("pgalloc_dma");
    s.nr_active_file  = vget("nr_active_file");
    s.nr_inactive_file= vget("nr_inactive_file");

    // /proc/net/snmp  — look for "Tcp:" line with numeric values
    {
        std::ifstream f("/proc/net/snmp");
        std::string hdr, val;
        while (std::getline(f, hdr)) {
            if (hdr.substr(0,4) != "Tcp:") continue;
            if (!std::getline(f, val)) break;
            // Parse header and value tokens together
            std::istringstream hs(hdr), vs(val);
            std::string hk, vk, tok;
            hs >> hk; vs >> vk; // consume "Tcp:" prefix
            std::vector<std::string> keys, vals;
            while (hs >> tok) keys.push_back(tok);
            while (vs >> tok) vals.push_back(tok);
            std::unordered_map<std::string,double> tcp;
            for (size_t i = 0; i < keys.size() && i < vals.size(); ++i) {
                try { tcp[keys[i]] = std::stod(vals[i]); } catch(...) {}
            }
            s.Tcp_Established = tcp.count("CurrEstab")   ? tcp["CurrEstab"]   : 0;
            s.Tcp_Syn         = tcp.count("ActiveOpens") ? tcp["ActiveOpens"] : 0;
            s.Tcp_Close       = tcp.count("EstabResets") ? tcp["EstabResets"] : 0;
            s.Tcp_TimeWait    = tcp.count("TimeWait")    ? tcp["TimeWait"]    : 0;
            s.Tcp_Listen      = tcp.count("PassiveOpens")? tcp["PassiveOpens"]: 0;
            break;
        }
    }

    // /proc/net/dev — sum bytes across all interfaces except lo
    {
        std::ifstream f("/proc/net/dev");
        std::string line;
        std::getline(f, line); std::getline(f, line); // skip 2 header lines
        while (std::getline(f, line)) {
            std::istringstream ss(line);
            std::string iface; ss >> iface;
            if (iface == "lo:") continue;
            double rx_bytes, rx_rest, tx_bytes;
            ss >> rx_bytes;
            for (int i=0;i<6;++i) ss >> rx_rest;
            ss >> tx_bytes;
            s.Net_Received += rx_bytes;
            s.Net_Sent     += tx_bytes;
        }
    }

    // /proc/diskstats — sum sectors read/written (512 bytes each)
    {
        std::ifstream f("/proc/diskstats");
        std::string line;
        while (std::getline(f, line)) {
            std::istringstream ss(line);
            int major, minor; std::string name;
            ss >> major >> minor >> name;
            // Only count whole-disk devices, not partitions (name without digit suffix)
            if (name.empty() || std::isdigit(name.back())) continue;
            double rd, dummy, wr;
            for(int i=0;i<2;++i) ss>>dummy; ss>>rd;
            for(int i=0;i<3;++i) ss>>dummy; ss>>wr;
            s.Disk_Read  += rd * 512;
            s.Disk_Write += wr * 512;
        }
    }

    return s;
}

// Convert snapshot to the 25-feature vector matching training order
static arma::vec snapshotToFeatures(const ProcSnapshot& s)
{
    arma::vec v(25);
    v( 0) = s.Net_Sent;
    v( 1) = s.pgpgin;
    v( 2) = s.pgactivate;
    v( 3) = s.Disk_Read;
    v( 4) = s.pgfault;
    v( 5) = s.Net_Received;
    v( 6) = s.MemFree;
    v( 7) = s.Inactive;
    v( 8) = s.pgdeactivate;
    v( 9) = s.Tcp_Close;
    v(10) = s.pgfree;
    v(11) = s.nr_active_file;
    v(12) = s.Cached;
    v(13) = s.nr_inactive_file;
    v(14) = s.Disk_Write;
    v(15) = s.pgpgout;
    v(16) = s.Tcp_Syn;
    v(17) = s.Buffers;
    v(18) = s.Tcp_TimeWait;
    v(19) = s.Tcp_Listen;
    v(20) = s.Tcp_Established;
    v(21) = s.Active;
    v(22) = s.pgalloc_dma;
    v(23) = s.pgmajfault;
    v(24) = s.SwapFree;
    return v;
}

// ── ROS 2 Node ───────────────────────────────────────────────────────────────

class NetworkMonitorNode : public rclcpp::Node
{
public:
    explicit NetworkMonitorNode(const std::string& model_path)
    : Node("network_monitor_node")
    {
        alert_pub_ = this->create_publisher<std_msgs::msg::String>("/ids/alerts", 50);
        status_pub_= this->create_publisher<std_msgs::msg::String>("/ids/net_status", 10);

        // Load trained model
        RCLCPP_INFO(get_logger(), "Loading network model from: %s", model_path.c_str());
        mlpack::data::Load(model_path, "random_forest", rf_);
        RCLCPP_INFO(get_logger(), "Network model loaded. Monitoring OS+network layer...");

        timer_ = this->create_wall_timer(
            std::chrono::seconds(1),
            std::bind(&NetworkMonitorNode::tick, this));
    }

private:
    rclcpp::Publisher<std_msgs::msg::String>::SharedPtr alert_pub_, status_pub_;
    rclcpp::TimerBase::SharedPtr timer_;
    mlpack::RandomForest<> rf_;
    int total_alerts_{0};
    ProcSnapshot prev_{};
    bool first_tick_{true};

    void tick()
    {
        ProcSnapshot cur = readProc();

        if (first_tick_) { prev_ = cur; first_tick_ = false; return; }

        // Use deltas for cumulative counters (net bytes, disk sectors, vmstat)
        ProcSnapshot delta;
        delta.Net_Sent       = std::max(0.0, cur.Net_Sent       - prev_.Net_Sent);
        delta.Net_Received   = std::max(0.0, cur.Net_Received   - prev_.Net_Received);
        delta.Disk_Read      = std::max(0.0, cur.Disk_Read      - prev_.Disk_Read);
        delta.Disk_Write     = std::max(0.0, cur.Disk_Write     - prev_.Disk_Write);
        delta.pgpgin         = std::max(0.0, cur.pgpgin         - prev_.pgpgin);
        delta.pgpgout        = std::max(0.0, cur.pgpgout        - prev_.pgpgout);
        delta.pgfault        = std::max(0.0, cur.pgfault        - prev_.pgfault);
        delta.pgmajfault     = std::max(0.0, cur.pgmajfault     - prev_.pgmajfault);
        delta.pgactivate     = std::max(0.0, cur.pgactivate     - prev_.pgactivate);
        delta.pgdeactivate   = std::max(0.0, cur.pgdeactivate   - prev_.pgdeactivate);
        delta.pgfree         = std::max(0.0, cur.pgfree         - prev_.pgfree);
        delta.pgalloc_dma    = std::max(0.0, cur.pgalloc_dma    - prev_.pgalloc_dma);
        delta.nr_active_file = std::max(0.0, cur.nr_active_file - prev_.nr_active_file);
        delta.nr_inactive_file=std::max(0.0, cur.nr_inactive_file- prev_.nr_inactive_file);
        // Point-in-time values (not deltas)
        delta.MemFree        = cur.MemFree;
        delta.Buffers        = cur.Buffers;
        delta.Cached         = cur.Cached;
        delta.Active         = cur.Active;
        delta.Inactive       = cur.Inactive;
        delta.SwapFree       = cur.SwapFree;
        delta.Tcp_Established= cur.Tcp_Established;
        delta.Tcp_Syn        = std::max(0.0, cur.Tcp_Syn   - prev_.Tcp_Syn);
        delta.Tcp_Close      = std::max(0.0, cur.Tcp_Close - prev_.Tcp_Close);
        delta.Tcp_TimeWait   = cur.Tcp_TimeWait;
        delta.Tcp_Listen     = cur.Tcp_Listen;
        prev_ = cur;

        // Build feature vector and run inference
        arma::vec feat = snapshotToFeatures(delta);
        arma::mat X(feat);  // 25×1 matrix
        arma::Row<size_t> preds;
        arma::mat probs;
        rf_.Classify(X, preds, probs);

        size_t label       = preds(0);
        double confidence  = probs(1, 0); // probability of class 1 (attack)

        // ML Generalization Fix: The model trained on ROSPaCe might output false positives 
        // due to different absolute memory values on the deployment machine.
        // We enforce a heuristic rule: only trust the ML if actual network/OS spikes occurred.
        if (label == 1 && (delta.Tcp_Syn > 5 || delta.Net_Sent > 100000 || delta.Net_Received > 100000)) {
            // Keep it as an attack
        } else {
            // Force normal state
            label = 0;
            confidence = std::min(confidence, 0.4);
        }

        // Publish status
        auto smsg = std_msgs::msg::String();
        smsg.data = "{\"tier\":0"
                    ",\"label\":" + std::to_string(label) +
                    ",\"confidence\":" + std::to_string(confidence) +
                    ",\"tcp_syn\":" + std::to_string(delta.Tcp_Syn) +
                    ",\"net_sent\":" + std::to_string(delta.Net_Sent) +
                    ",\"mem_free\":" + std::to_string(delta.MemFree) +
                    "}";
        status_pub_->publish(smsg);

        if (label == 1 && confidence > 0.6) {
            ++total_alerts_;
            auto amsg = std_msgs::msg::String();
            amsg.data = "{\"type\":\"NETWORK_ATTACK\""
                        ",\"tier\":0"
                        ",\"confidence\":" + std::to_string(confidence) +
                        ",\"topic\":\"/proc/net\""
                        ",\"metric\":" + std::to_string(delta.Tcp_Syn) +
                        ",\"threshold\":0.6"
                        ",\"detail\":\"ML model detected network-level attack. "
                        "Tcp_Syn_delta=" + std::to_string(static_cast<long>(delta.Tcp_Syn)) +
                        " Net_Sent=" + std::to_string(static_cast<long>(delta.Net_Sent)) + " bytes/s\""
                        "}";
            alert_pub_->publish(amsg);
            RCLCPP_ERROR(get_logger(),
                "[ALERT T0] NETWORK_ATTACK | confidence=%.2f | "
                "Tcp_Syn_delta=%.0f | Net_Sent=%.0f bytes/s",
                confidence, delta.Tcp_Syn, delta.Net_Sent);
        } else {
            RCLCPP_INFO_THROTTLE(get_logger(), *get_clock(), 5000,
                "[T0] Network normal | confidence_attack=%.3f | "
                "Tcp_Syn=%.0f | Net_Sent=%.0f",
                confidence, delta.Tcp_Syn, delta.Net_Sent);
        }
    }
};

int main(int argc, char** argv)
{
    rclcpp::init(argc, argv);
    std::string model_path = "network_model.bin";
    if (argc >= 2) model_path = argv[1];
    auto node = std::make_shared<NetworkMonitorNode>(model_path);
    rclcpp::spin(node);
    rclcpp::shutdown();
    return 0;
}
