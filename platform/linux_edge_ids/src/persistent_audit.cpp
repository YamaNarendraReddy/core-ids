// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#include "ids_edge/persistent_audit.hpp"
#include "ids_embedded/sha256_hmac.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>

namespace ids_edge {

namespace {

void secure_zero(void* p, size_t n) noexcept {
    volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
    while (n-- > 0U) {
        *v++ = 0U;
    }
}

std::string trim_ascii(const std::string& raw) {
    size_t b = 0U;
    size_t e = raw.size();
    while (b < e && std::isspace(static_cast<unsigned char>(raw[b])) != 0) {
        ++b;
    }
    while (e > b && std::isspace(static_cast<unsigned char>(raw[e - 1U])) != 0) {
        --e;
    }
    return raw.substr(b, e - b);
}

bool parse_key_material(const std::string& raw,
                        std::array<uint8_t, ids::kHmacKeyBytes>& out_key) noexcept {
    if (raw.size() == ids::kHmacKeyBytes) {
        std::copy(raw.begin(), raw.end(), out_key.begin());
        return true;
    }
    const std::string trimmed = trim_ascii(raw);
    if (trimmed.size() == (ids::kHmacKeyBytes * 2U)) {
        return ids::crypto::hex_to_bytes(
            trimmed.data(), trimmed.size(), out_key.data(), out_key.size());
    }
    return false;
}

bool read_key_file_secure(const std::string& path,
                          bool strict,
                          std::array<uint8_t, ids::kHmacKeyBytes>& out_master,
                          std::string& out_error) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        out_error = "Cannot open HMAC master key file: " + path;
        return false;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        out_error = "HMAC key path is not a regular file: " + path;
        return false;
    }
    const uid_t uid = ::geteuid();
    if (st.st_uid != uid && st.st_uid != 0U) {
        ::close(fd);
        out_error = "HMAC key file must be owned by the service user or root: " + path;
        return false;
    }
    if (strict && (st.st_mode & 0077U) != 0U) {
        ::close(fd);
        out_error = "HMAC key file permissions too open (require 0600): " + path;
        return false;
    }
    std::array<char, 128> buf{};
    const ssize_t n = ::read(fd, buf.data(), buf.size());
    ::close(fd);
    if (n <= 0) {
        out_error = "HMAC key file is empty or un-readable: " + path;
        return false;
    }
    std::string content(buf.data(), static_cast<size_t>(n));
    const bool ok = parse_key_material(content, out_master);
    secure_zero(buf.data(), buf.size());
    secure_zero(content.data(), content.size());
    if (!ok) {
        out_error = "Invalid master key format (expect 32 raw bytes or 64 hex chars): " + path;
    }
    return ok;
}

} // namespace

bool load_configured_master_key(const std::string& key_file_path,
                                ids::IdsConfig& cfg,
                                bool require_strict,
                                std::string& out_source_desc,
                                std::string& out_error) {
    out_error.clear();
    out_source_desc = "DEV_DEFAULT";

    std::string effective_file = key_file_path;
    if (effective_file.empty()) {
        if (const char* env_file = std::getenv("IDS_HMAC_KEY_FILE")) {
            effective_file = env_file;
        }
    }
    // systemd LoadCredential=ids_master_key:/etc/ids/master.key exposes the
    // file under $CREDENTIALS_DIRECTORY/ids_master_key.
    if (effective_file.empty()) {
        if (const char* cred_dir = std::getenv("CREDENTIALS_DIRECTORY")) {
            std::string candidate = std::string(cred_dir) + "/ids_master_key";
            struct stat st {};
            if (::lstat(candidate.c_str(), &st) == 0) {
                effective_file = candidate;
            }
        }
    }

    if (!effective_file.empty()) {
        std::array<uint8_t, ids::kHmacKeyBytes> master{};
        struct stat st {};
        (void)::lstat(effective_file.c_str(), &st);
        if ((st.st_mode & 0077U) != 0U) {
            out_source_desc = "KEY_FILE_WEAK_PERMS";
        } else {
            out_source_desc = "KEY_FILE_HKDF";
        }
        if (!read_key_file_secure(effective_file, require_strict, master, out_error)) {
            return false;
        }
        cfg.apply_master_key(master);
        // Domain-separate wire and audit subkeys so a wire compromise cannot
        // forge audit records.
        ids::crypto::derive_domain_subkey(master, "audit", cfg.audit_hmac_key);
        cfg.has_separate_audit_key = true;
        secure_zero(master.data(), master.size());
        return true;
    }

    if (const char* env_hex = std::getenv("IDS_HMAC_KEY_HEX")) {
        if (*env_hex != '\0') {
            std::array<uint8_t, ids::kHmacKeyBytes> master{};
            if (!parse_key_material(env_hex, master)) {
                out_error = "Invalid IDS_HMAC_KEY_HEX environment variable (expect 64 hex chars)";
                return false;
            }
            cfg.apply_master_key(master);
            secure_zero(master.data(), master.size());
            out_source_desc = "ENV_HKDF";
            return true;
        }
    }

    if (require_strict) {
        out_error = "Strict key mode enabled but no hmac_key_file, IDS_HMAC_KEY_FILE, or IDS_HMAC_KEY_HEX set";
        return false;
    }
    return true;
}

PersistentAuditLog::PersistentAuditLog(std::string path,
                                       const std::array<uint8_t, ids::kHmacKeyBytes>& key) noexcept
    : path_(std::move(path)), key_(key) {}

PersistentAuditLog::~PersistentAuditLog() noexcept {
    if (attached_ledger_ != nullptr) {
        attached_ledger_->set_sink(nullptr, nullptr);
        attached_ledger_ = nullptr;
    }
    if (writer_thread_.joinable()) {
        {
            std::lock_guard<std::mutex> qlock(queue_mutex_);
            stop_writer_ = true;
        }
        queue_cv_.notify_all();
        writer_thread_.join();
    }
    std::lock_guard<std::mutex> iolock(io_mutex_);
    if (fd_ >= 0) {
        (void)::fdatasync(fd_);
        write_checkpoint_unlocked();
        ::close(fd_);
        fd_ = -1;
    }
}

void PersistentAuditLog::sink_trampoline(const ids::AuditRecord& rec, void* ctx) noexcept {
    auto* self = static_cast<PersistentAuditLog*>(ctx);
    if (self != nullptr) {
        self->enqueue_record(rec);
    }
}

void PersistentAuditLog::enqueue_record(const ids::AuditRecord& rec) noexcept {
    bool drop_to_sync = false;
    {
        std::lock_guard<std::mutex> qlock(queue_mutex_);
        if (pending_queue_.size() < kMaxAsyncQueueDepth && !stop_writer_) {
            pending_queue_.push_back(rec);
        } else {
            drop_to_sync = true;
        }
    }
    if (drop_to_sync) {
        std::lock_guard<std::mutex> iolock(io_mutex_);
        (void)write_line_unlocked(rec);
        if (fd_ >= 0) {
            (void)::fdatasync(fd_);
        }
        return;
    }
    queue_cv_.notify_one();
}

void PersistentAuditLog::writer_loop() noexcept {
    std::deque<ids::AuditRecord> batch;
    while (true) {
        {
            std::unique_lock<std::mutex> qlock(queue_mutex_);
            queue_cv_.wait(qlock, [this]() { return !pending_queue_.empty() || stop_writer_; });
            if (pending_queue_.empty() && stop_writer_) {
                flushing_ = false;
                drained_cv_.notify_all();
                break;
            }
            batch.swap(pending_queue_);
            flushing_ = true;
        }

        {
            std::lock_guard<std::mutex> iolock(io_mutex_);
            for (const auto& rec : batch) {
                (void)write_line_unlocked(rec);
            }
            if (fd_ >= 0) {
                (void)::fdatasync(fd_);
            }
            batch.clear();
        }

        {
            std::lock_guard<std::mutex> qlock(queue_mutex_);
            flushing_ = false;
        }
        drained_cv_.notify_all();
    }
}

void PersistentAuditLog::flush() noexcept {
    if (!writer_thread_.joinable()) {
        std::lock_guard<std::mutex> iolock(io_mutex_);
        if (fd_ >= 0) {
            (void)::fdatasync(fd_);
            write_checkpoint_unlocked();
        }
        return;
    }
    std::unique_lock<std::mutex> qlock(queue_mutex_);
    drained_cv_.wait(qlock, [this]() { return pending_queue_.empty() && !flushing_; });
    qlock.unlock();
    std::lock_guard<std::mutex> iolock(io_mutex_);
    if (fd_ >= 0) {
        (void)::fdatasync(fd_);
        write_checkpoint_unlocked();
    }
}

bool PersistentAuditLog::verify_file(const std::string& path,
                                    const std::array<uint8_t, ids::kHmacKeyBytes>& key,
                                    uint64_t& out_count,
                                    std::string& out_error) {
    out_count = 0ULL;
    out_error.clear();

    std::ifstream in(path);
    if (!in.is_open()) {
        out_error = "Could not open audit file: " + path;
        return false;
    }

    std::array<uint8_t, ids::kSha256DigestBytes> expected_prev{};
    std::string line;
    uint64_t expected_idx = 0ULL;

    while (std::getline(in, line)) {
        if (line.empty()) {
            continue;
        }
        uint64_t idx = 0U;
        uint32_t epoch = 0U;
        std::array<uint8_t, ids::kSha256DigestBytes> line_hmac{};
        if (!ids::AuditLedgerEngine::verify_line(
                line.c_str(), line.size(), key, expected_idx, expected_prev, idx, epoch, line_hmac)) {
            out_error = "HMAC/chain verification failed at index " + std::to_string(expected_idx);
            return false;
        }
        expected_prev = line_hmac;
        ++expected_idx;
        ++out_count;
    }
    return true;
}

bool PersistentAuditLog::open_and_seed(ids::AuditLedgerEngine& ledger, uint32_t& out_next_epoch) {
    out_next_epoch = 1U;
    std::array<uint8_t, ids::kSha256DigestBytes> last_hmac{};
    uint64_t next_idx = 0ULL;
    uint32_t max_epoch = 0U;
    bool needs_newline = false;
    bool file_exists_nonempty = false;

    // Optional checkpoint written on flush/close. It lets us detect a silently
    // truncated tail: the on-disk log may never be shorter than the last
    // durable record boundary.
    uint64_t ckpt_idx = 0ULL;
    std::array<uint8_t, ids::kSha256DigestBytes> ckpt_hmac{};
    bool have_ckpt = false;
    {
        std::ifstream ck(checkpoint_path());
        if (ck.is_open()) {
            std::string line;
            std::getline(ck, line);
            if (line.compare(0, 4U, "IDX=") == 0) {
                ckpt_idx = std::strtoull(line.c_str() + 4, nullptr, 10);
                const auto hpos = line.rfind("HMAC=");
                if (hpos != std::string::npos) {
                    const char* hx = line.c_str() + hpos + 5U;
                    if (ids::crypto::hex_to_bytes(hx,
                                                  std::strlen(hx),
                                                  ckpt_hmac.data(),
                                                  ckpt_hmac.size())) {
                        have_ckpt = true;
                    }
                }
            }
        }
    }

    {
        std::ifstream in(path_, std::ios::binary);
        if (in.is_open()) {
            in.seekg(0, std::ios::end);
            const std::streamoff file_size = in.tellg();
            in.seekg(0, std::ios::beg);
            file_exists_nonempty = (file_size > 0);
            uint64_t offset = 0U;
            std::array<uint8_t, ids::kSha256DigestBytes> hmac_at_ckpt{};
            bool captured_ckpt = false;
            std::string line;
            while (std::getline(in, line)) {
                const uint64_t line_start = offset;
                offset += line.size() + 1U;
                bool no_newline = false;
                if (offset > static_cast<uint64_t>(file_size)) {
                    offset = static_cast<uint64_t>(file_size);
                    no_newline = true;
                }
                if (line.empty()) {
                    continue;
                }
                uint64_t idx = 0U;
                uint32_t epoch = 0U;
                std::array<uint8_t, ids::kSha256DigestBytes> cur_hmac{};
                if (!ids::AuditLedgerEngine::verify_line(
                        line.c_str(), line.size(), key_, next_idx, last_hmac, idx, epoch, cur_hmac)) {
                    if (no_newline) {
                        // A partial trailing record is the expected artifact of a
                        // power loss mid-write. Repair it instead of refusing boot.
                        in.close();
                        if (::truncate(path_.c_str(), static_cast<off_t>(line_start)) != 0) {
                            return false;
                        }
                        break;
                    }
                    return false; // Complete but invalid record => tampering.
                }
                last_hmac = cur_hmac;
                ++next_idx;
                if (epoch > max_epoch) {
                    max_epoch = epoch;
                }
                if (have_ckpt && next_idx == ckpt_idx) {
                    hmac_at_ckpt = cur_hmac;
                    captured_ckpt = true;
                }
                if (no_newline) {
                    needs_newline = true;
                }
            }
            if (have_ckpt && file_exists_nonempty) {
                if (next_idx < ckpt_idx) {
                    return false; // Durable tail is missing => truncation detected.
                }
                if (ckpt_idx > 0U && next_idx == ckpt_idx &&
                    !(captured_ckpt && hmac_at_ckpt == ckpt_hmac)) {
                    return false; // Chain diverges at the checkpoint boundary.
                }
            }
        }
    }

    out_next_epoch = max_epoch + 1U;
    ledger.seed_tail(next_idx, out_next_epoch, last_hmac);
    fd_ = ::open(path_.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd_ < 0) {
        return false;
    }
    if (needs_newline) {
        const char nl = '\n';
        if (::write(fd_, &nl, 1U) != 1) {
            ::close(fd_);
            fd_ = -1;
            return false;
        }
    }
    last_written_idx_ = next_idx;
    last_written_hmac_ = last_hmac;
    stop_writer_ = false;
    if (!writer_thread_.joinable()) {
        writer_thread_ = std::thread(&PersistentAuditLog::writer_loop, this);
    }
    attached_ledger_ = &ledger;
    ledger.set_sink(&PersistentAuditLog::sink_trampoline, this);
    return true;
}

bool PersistentAuditLog::write_line_unlocked(const ids::AuditRecord& rec) noexcept {
    if (fd_ < 0) {
        return false;
    }
    std::array<char, 512> line{};
    const size_t n = rec.format_line(line.data(), line.size());
    if (n == 0U) {
        return false;
    }
    size_t off = 0U;
    while (off < n) {
        const ssize_t w = ::write(fd_, line.data() + off, n - off);
        if (w <= 0) {
            return false;
        }
        off += static_cast<size_t>(w);
    }
    last_written_idx_ = rec.index + 1U;
    last_written_hmac_ = rec.hmac;
    return true;
}

void PersistentAuditLog::write_checkpoint_unlocked() noexcept {
    char hex[ids::kSha256DigestBytes * 2U + 1U]{};
    ids::crypto::bytes_to_hex(
        last_written_hmac_.data(), last_written_hmac_.size(), hex, sizeof(hex));
    char line[160]{};
    const int n = std::snprintf(line,
                                sizeof(line),
                                "IDX=%llu|HMAC=%s\n",
                                static_cast<unsigned long long>(last_written_idx_),
                                hex);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(line)) {
        return;
    }
    const std::string tmp = checkpoint_path() + ".tmp";
    const int cfd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (cfd < 0) {
        return;
    }
    bool ok = (::write(cfd, line, static_cast<size_t>(n)) == static_cast<ssize_t>(n));
    if (ok) {
        (void)::fdatasync(cfd);
    }
    ::close(cfd);
    if (ok) {
        (void)::rename(tmp.c_str(), checkpoint_path().c_str());
    }
}

bool PersistentAuditLog::append_record(const ids::AuditRecord& rec) {
    enqueue_record(rec);
    return true;
}

} // namespace ids_edge