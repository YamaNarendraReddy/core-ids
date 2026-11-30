// =============================================================================
// train_network_model.cpp
// Reads ROSPaCe reduced CSVs, trains a Random Forest classifier on the 25
// /proc-readable OS/network features, and saves the model to disk.
//
// Usage (standalone, no ROS needed):
//   ./train_network_model <rospace_dir> <output_model.bin> [max_rows_per_file]
//
// Features used (indices in CSV, 0-based → columns 31-55):
//   Net_Sent, pgpgin, pgactivate, Disk_Read, pgfault,
//   Net_Received, MemFree, Inactive, pgdeactivate, Tcp_Close,
//   pgfree, nr_active_file, Cached, nr_inactive_file, Disk_Write,
//   pgpgout, Tcp_Syn, Buffers, Tcp_TimeWait, Tcp_Listen,
//   Tcp_Established, Active, pgalloc_dma, pgmajfault, SwapFree
// =============================================================================

#include <mlpack/core.hpp>
#include <mlpack/methods/random_forest/random_forest.hpp>
#include <armadillo>

#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <iostream>
#include <filesystem>
#include <cstdlib>
#include <algorithm>

// Columns in the ROSPaCe CSV that we can reproduce from /proc at runtime.
// These are the OS/network-stats columns (0-based index in the CSV).
static const std::vector<int> FEATURE_COLS = {
    31, // Net_Sent
    32, // pgpgin
    33, // pgactivate
    34, // Disk_Read
    35, // pgfault
    36, // Net_Received
    37, // MemFree
    38, // Inactive
    39, // pgdeactivate
    40, // Tcp_Close
    41, // pgfree
    42, // nr_active_file
    43, // Cached
    44, // nr_inactive_file
    45, // Disk_Write
    46, // pgpgout
    47, // Tcp_Syn
    48, // Buffers
    49, // Tcp_TimeWait
    50, // Tcp_Listen
    51, // Tcp_Established
    52, // Active
    53, // pgalloc_dma
    54, // pgmajfault
    55  // SwapFree
};

static const int LABEL_COL  = 61; // "attack" — last column
static const int N_FEATURES  = static_cast<int>(FEATURE_COLS.size()); // 25
static const size_t MAX_ROWS = 50000; // rows to read per file (memory-safe)

// Map attack string → binary label
// "observe" = 0 (normal), anything else = 1 (attack)
static size_t mapLabel(const std::string& s)
{
    if (s.empty() || s == "observe") return 0;
    return 1;
}

// Parse a single CSV line into tokens
static std::vector<std::string> splitCSV(const std::string& line)
{
    std::vector<std::string> tokens;
    bool in_quotes = false;
    std::string cur;
    for (char c : line) {
        if (c == '"') { in_quotes = !in_quotes; continue; }
        if (c == ',' && !in_quotes) { tokens.push_back(cur); cur.clear(); }
        else cur += c;
    }
    tokens.push_back(cur);
    return tokens;
}

int main(int argc, char** argv)
{
    if (argc < 3) {
        std::cerr << "Usage: " << argv[0]
                  << " <rospace_dir> <output_model.bin> [max_rows_per_file]\n";
        return 1;
    }
    const std::string dir   = argv[1];
    const std::string model = argv[2];
    size_t maxRows = MAX_ROWS;
    if (argc >= 4) {
        try {
            maxRows = std::stoul(argv[3]);
        } catch (...) {
            std::cerr << "Error: max_rows_per_file must be a plain number (e.g. 30000). "
                      << "Got: '" << argv[3] << "'\n";
            return 1;
        }
    }

    std::vector<std::vector<double>> X_raw;
    std::vector<size_t>              y_raw;

    size_t skipped = 0, loaded = 0, file_count = 0;

    // Iterate over every CSV in the directory
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        if (entry.path().extension() != ".csv") continue;
        ++file_count;
        std::ifstream f(entry.path());
        if (!f.is_open()) { std::cerr << "Cannot open " << entry.path() << "\n"; continue; }

        std::string line;
        std::getline(f, line); // skip header
        size_t file_rows = 0;

        while (std::getline(f, line) && file_rows < maxRows) {
            auto toks = splitCSV(line);
            if (toks.size() < static_cast<size_t>(LABEL_COL + 1)) { ++skipped; continue; }

            std::vector<double> row;
            bool bad = false;
            for (int ci : FEATURE_COLS) {
                const std::string& v = toks[ci];
                if (v.empty()) { row.push_back(0.0); } // treat missing as 0
                else {
                    try { row.push_back(std::stod(v)); }
                    catch (...) { bad = true; break; }
                }
            }
            if (bad) { ++skipped; continue; }

            X_raw.push_back(row);
            y_raw.push_back(mapLabel(toks[LABEL_COL]));
            ++file_rows;
            ++loaded;
        }
        std::cout << "  [" << file_count << "] " << entry.path().filename()
                  << "  rows=" << file_rows << "\n";
    }

    std::cout << "\nTotal loaded: " << loaded
              << "  skipped: " << skipped
              << "  files: " << file_count << "\n";

    if (loaded < 100) {
        std::cerr << "Too few rows to train. Check path and CSV format.\n";
        return 1;
    }

    // Count class distribution
    size_t n_attack = std::count(y_raw.begin(), y_raw.end(), 1UL);
    std::cout << "Normal: " << (loaded - n_attack)
              << "  Attack: " << n_attack << "\n";

    // Build armadillo matrices  (mlpack: features as columns)
    arma::mat X(N_FEATURES, loaded);
    arma::Row<size_t> y(loaded);
    for (size_t i = 0; i < loaded; ++i) {
        for (int f = 0; f < N_FEATURES; ++f)
            X(f, i) = X_raw[i][f];
        y(i) = y_raw[i];
    }
    X_raw.clear(); y_raw.clear(); // free memory

    std::cout << "Training Random Forest (100 trees)...\n";
    mlpack::RandomForest<> rf;
    rf.Train(X, y, 2 /*classes*/, 100 /*trees*/, 1 /*min_leaf*/, 0.0, 10 /*max_depth*/);
    std::cout << "Training complete.\n";

    // Quick in-sample check
    arma::Row<size_t> preds;
    rf.Classify(X, preds);
    size_t correct = arma::accu(preds == y);
    double acc = 100.0 * correct / loaded;
    std::cout << "In-sample accuracy: " << acc << "% ("
              << correct << "/" << loaded << ")\n";

    mlpack::data::Save(model, "random_forest", rf, true);
    std::cout << "Model saved to: " << model << "\n";
    return 0;
}
