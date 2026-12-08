// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef IDS_EMBEDDED_RING_BUFFER_HPP
#define IDS_EMBEDDED_RING_BUFFER_HPP

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>

namespace ids {

template <typename T, size_t Capacity>
class FixedRingBuffer {
    static_assert(Capacity >= 2U, "Capacity must be at least 2");

public:
    void clear() noexcept {
        head_ = 0U;
        tail_ = 0U;
        count_ = 0U;
    }

    [[nodiscard]] bool empty() const noexcept { return count_ == 0U; }
    [[nodiscard]] bool full() const noexcept { return count_ == Capacity; }
    [[nodiscard]] size_t size() const noexcept { return count_; }
    [[nodiscard]] constexpr size_t capacity() const noexcept { return Capacity; }

    // Overwrites oldest element when full so memory remains strictly bounded.
    void push_overwrite(const T& item) noexcept {
        buf_[tail_] = item;
        tail_ = (tail_ + 1U) % Capacity;
        if (count_ == Capacity) {
            head_ = (head_ + 1U) % Capacity;
        } else {
            ++count_;
        }
    }

    [[nodiscard]] bool push(const T& item) noexcept {
        if (full()) {
            return false;
        }
        buf_[tail_] = item;
        tail_ = (tail_ + 1U) % Capacity;
        ++count_;
        return true;
    }

    [[nodiscard]] bool pop(T& out) noexcept {
        if (empty()) {
            return false;
        }
        out = buf_[head_];
        head_ = (head_ + 1U) % Capacity;
        --count_;
        return true;
    }

    [[nodiscard]] const T& front() const noexcept { return buf_[head_]; }

    [[nodiscard]] const T& at_logical(size_t index) const noexcept {
        return buf_[(head_ + index) % Capacity];
    }

private:
    std::array<T, Capacity> buf_{};
    size_t head_{0U};
    size_t tail_{0U};
    size_t count_{0U};
};

// Lock-free Single-Producer Single-Consumer queue for ISR / RT thread handoff.
template <typename T, size_t Capacity>
class LockFreeSpscQueue {
    static_assert((Capacity & (Capacity - 1U)) == 0U, "Capacity must be a power of 2");
    static_assert(Capacity >= 4U, "Capacity must be >= 4");

public:
    [[nodiscard]] bool push(const T& item) noexcept {
        const size_t head = head_.load(std::memory_order_relaxed);
        const size_t next = (head + 1U) & kMask;
        if (next == tail_.load(std::memory_order_acquire)) {
            return false;
        }
        buf_[head] = item;
        head_.store(next, std::memory_order_release);
        return true;
    }

    [[nodiscard]] bool pop(T& out) noexcept {
        const size_t tail = tail_.load(std::memory_order_relaxed);
        if (tail == head_.load(std::memory_order_acquire)) {
            return false;
        }
        out = buf_[tail];
        tail_.store((tail + 1U) & kMask, std::memory_order_release);
        return true;
    }

    [[nodiscard]] bool empty() const noexcept {
        return head_.load(std::memory_order_acquire) == tail_.load(std::memory_order_acquire);
    }

private:
    static constexpr size_t kMask = Capacity - 1U;
    std::array<T, Capacity> buf_{};
    alignas(64) std::atomic<size_t> head_{0U};
    alignas(64) std::atomic<size_t> tail_{0U};
};

// O(1) bounded sliding-bucket rate + online Welford IAT variance tracker.
template <size_t Buckets = 64U, uint64_t WindowUs = 1000000ULL>
class RateWindowTracker {
    static_assert(Buckets >= 4U && ((Buckets & (Buckets - 1U)) == 0U),
                  "Buckets must be a power of 2 >= 4");
    static_assert(WindowUs >= Buckets, "WindowUs must be >= Buckets");

    static constexpr uint64_t kBucketUs = WindowUs / Buckets;
    static constexpr size_t kMask = Buckets - 1U;

public:
    RateWindowTracker() noexcept = default;
    explicit RateWindowTracker(uint64_t /*window_us*/) noexcept {}

    void reset() noexcept {
        buckets_.fill(0U);
        head_slot_ = 0U;
        total_count_ = 0U;
        initialized_buckets_ = false;
        last_ts_us_ = 0U;
        has_last_ = false;
        iat_count_ = 0U;
        iat_mean_ = 0.0;
        iat_m2_ = 0.0;
    }

    void record(uint64_t now_us) noexcept {
        evict(now_us);
        const size_t idx = static_cast<size_t>(head_slot_) & kMask;
        if (buckets_[idx] < 65535U) {
            ++buckets_[idx];
        }
        ++total_count_;

        if (has_last_ && now_us >= last_ts_us_) {
            const double dt_sec = static_cast<double>(now_us - last_ts_us_) * 1.0e-6;
            // Smooth exponential decay / bounded window Welford reset every 64 samples
            if (iat_count_ >= 64U) {
                iat_count_ = 1U;
                iat_mean_ = dt_sec;
                iat_m2_ = 0.0;
            } else {
                ++iat_count_;
                const double delta = dt_sec - iat_mean_;
                iat_mean_ += delta / static_cast<double>(iat_count_);
                const double delta2 = dt_sec - iat_mean_;
                iat_m2_ += delta * delta2;
            }
        }
        last_ts_us_ = now_us;
        has_last_ = true;
    }

    void evict(uint64_t now_us) noexcept {
        const uint64_t cur_slot = now_us / kBucketUs;
        if (!initialized_buckets_) {
            head_slot_ = cur_slot;
            initialized_buckets_ = true;
            return;
        }
        if (cur_slot <= head_slot_) {
            return;
        }
        const uint64_t advance = cur_slot - head_slot_;
        if (advance >= Buckets) {
            buckets_.fill(0U);
            total_count_ = 0U;
            head_slot_ = cur_slot;
            return;
        }
        for (uint64_t k = 1U; k <= advance; ++k) {
            const size_t idx = static_cast<size_t>(head_slot_ + k) & kMask;
            const uint32_t old_val = buckets_[idx];
            total_count_ = (total_count_ >= old_val) ? (total_count_ - old_val) : 0U;
            buckets_[idx] = 0U;
        }
        head_slot_ = cur_slot;
    }

    [[nodiscard]] uint32_t rate_hz(uint64_t now_us) noexcept {
        evict(now_us);
        return total_count_;
    }

    [[nodiscard]] float iat_variance() const noexcept {
        if (iat_count_ < 3U) {
            return 0.0F;
        }
        return static_cast<float>(iat_m2_ / static_cast<double>(iat_count_ - 1U));
    }

private:
    std::array<uint16_t, Buckets> buckets_{};
    uint64_t head_slot_{0U};
    uint32_t total_count_{0U};
    bool initialized_buckets_{false};
    uint64_t last_ts_us_{0U};
    bool has_last_{false};
    size_t iat_count_{0U};
    double iat_mean_{0.0};
    double iat_m2_{0.0};
};

} // namespace ids

#endif // IDS_EMBEDDED_RING_BUFFER_HPP
