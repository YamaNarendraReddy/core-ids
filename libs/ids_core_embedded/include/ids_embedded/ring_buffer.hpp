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

// O(1) bounded sliding-window rate + online Welford IAT variance tracker.
template <size_t MaxSamples = 256U>
class RateWindowTracker {
public:
    explicit RateWindowTracker(uint64_t window_us = 1000000ULL) noexcept
        : window_us_(window_us) {}

    void reset() noexcept {
        ring_.clear();
        overflow_count_ = 0U;
        last_ts_us_ = 0U;
        has_last_ = false;
        iat_count_ = 0U;
        iat_mean_ = 0.0;
        iat_m2_ = 0.0;
    }

    void record(uint64_t now_us) noexcept {
        evict(now_us);
        if (ring_.full()) {
            // Track sustained flood rate cleanly even above ring capacity.
            ++overflow_count_;
            uint64_t dropped = 0U;
            (void)ring_.pop(dropped);
        }
        (void)ring_.push(now_us);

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
        if (now_us <= window_us_) {
            return;
        }
        const uint64_t cutoff = now_us - window_us_;
        while (!ring_.empty() && ring_.front() <= cutoff) {
            uint64_t tmp = 0U;
            (void)ring_.pop(tmp);
            if (overflow_count_ > 0U) {
                --overflow_count_;
            }
        }
    }

    [[nodiscard]] uint32_t rate_hz(uint64_t now_us) noexcept {
        evict(now_us);
        return static_cast<uint32_t>(ring_.size() + overflow_count_);
    }

    [[nodiscard]] float iat_variance() const noexcept {
        if (iat_count_ < 3U) {
            return 0.0F;
        }
        return static_cast<float>(iat_m2_ / static_cast<double>(iat_count_ - 1U));
    }

private:
    uint64_t window_us_;
    FixedRingBuffer<uint64_t, MaxSamples> ring_{};
    size_t overflow_count_{0U};
    uint64_t last_ts_us_{0U};
    bool has_last_{false};
    size_t iat_count_{0U};
    double iat_mean_{0.0};
    double iat_m2_{0.0};
};

} // namespace ids

#endif // IDS_EMBEDDED_RING_BUFFER_HPP
