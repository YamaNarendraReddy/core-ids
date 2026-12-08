// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef RPI3_BAREMETAL_MMIO_BCM2837_HPP
#define RPI3_BAREMETAL_MMIO_BCM2837_HPP

#include <cstdint>

namespace bcm2837 {

inline constexpr uintptr_t kPeripheralBase = 0x3F000000ULL;
inline constexpr uintptr_t kGpioBase       = kPeripheralBase + 0x00200000ULL;
inline constexpr uintptr_t kUart0Base      = kPeripheralBase + 0x00201000ULL;
inline constexpr uintptr_t kPmBase         = kPeripheralBase + 0x00100000ULL;

inline void mmio_write(uintptr_t addr, uint32_t val) noexcept {
    *reinterpret_cast<volatile uint32_t*>(addr) = val;
}

[[nodiscard]] inline uint32_t mmio_read(uintptr_t addr) noexcept {
    return *reinterpret_cast<volatile uint32_t*>(addr);
}

// Type-safe PL011 UART0 driver
class Pl011Uart {
public:
    static void init() noexcept {
        mmio_write(kUart0Base + 0x30U, 0U);      // CR = 0 (disable UART)
        mmio_write(kUart0Base + 0x44U, 0x7FFU);  // ICR = clear interrupts
        mmio_write(kUart0Base + 0x24U, 26U);     // IBRD (48MHz / (16*115200))
        mmio_write(kUart0Base + 0x28U, 3U);      // FBRD
        mmio_write(kUart0Base + 0x2CU, (3U << 5U) | (1U << 4U)); // 8N1 + FIFO
        mmio_write(kUart0Base + 0x30U, (1U << 0U) | (1U << 8U) | (1U << 9U)); // UARTEN|TXE|RXE
    }

    static void putc(char c) noexcept {
        while ((mmio_read(kUart0Base + 0x18U) & (1U << 5U)) != 0U) {} // TXFF
        mmio_write(kUart0Base + 0x00U, static_cast<uint32_t>(static_cast<uint8_t>(c)));
    }

    static void puts(const char* s) noexcept {
        if (s == nullptr) {
            return;
        }
        while (*s != '\0') {
            if (*s == '\n') {
                putc('\r');
            }
            putc(*s++);
        }
    }

    [[nodiscard]] static bool try_getc(uint8_t& out) noexcept {
        if ((mmio_read(kUart0Base + 0x18U) & (1U << 4U)) != 0U) { // RXFE
            return false;
        }
        out = static_cast<uint8_t>(mmio_read(kUart0Base + 0x00U) & 0xFFU);
        return true;
    }
};

// GPIO MMIO helper for STO interlock pin (GPIO 16) & Alert LED (GPIO 21)
class GpioSto {
public:
    static void init_output(uint32_t pin) noexcept {
        const uintptr_t gpfsel = kGpioBase + ((pin / 10U) * 4U);
        const uint32_t shift = (pin % 10U) * 3U;
        uint32_t val = mmio_read(gpfsel);
        val &= ~(7U << shift);
        val |= (1U << shift); // Output (0b001)
        mmio_write(gpfsel, val);
        write(pin, false);
    }

    static void write(uint32_t pin, bool high) noexcept {
        const uintptr_t reg = high ? (kGpioBase + 0x1CU) : (kGpioBase + 0x28U); // GPSET0 / GPCLR0
        mmio_write(reg, 1U << (pin % 32U));
    }
};

// ARMv8 Generic Timer monotonic microsecond counter
[[nodiscard]] inline uint64_t read_monotonic_us() noexcept {
    uint64_t cnt = 0U;
    uint64_t freq = 0U;
    asm volatile("mrs %0, cntpct_el0" : "=r"(cnt));
    asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    if (freq == 0U) {
        return 0U;
    }
    return (cnt * 1000000ULL) / freq;
}

// BCM2837 Hardware Watchdog (PM_RSTC / PM_WDOG).
// Note: QEMU raspi3b treats writing WRCFG=FULLRST (0x20) in PM_RSTC as immediate reboot,
// so we refresh PM_WDOG countdown safely during normal operation and only write FULLRST on hard reset.
inline void kick_hw_watchdog(uint32_t ticks = 0x000FFFFFU) noexcept {
    constexpr uint32_t kPasswd = 0x5A000000U;
    mmio_write(kPmBase + 0x24U, kPasswd | (ticks & 0x00FFFFFFU));
}

[[noreturn]] inline void trigger_hw_watchdog_reset() noexcept {
    constexpr uint32_t kPasswd = 0x5A000000U;
    mmio_write(kPmBase + 0x24U, kPasswd | 10U);
    mmio_write(kPmBase + 0x1CU, kPasswd | 0x00000020U); // FULLRST
    while (true) {
        asm volatile("wfe");
    }
}

} // namespace bcm2837

#endif // RPI3_BAREMETAL_MMIO_BCM2837_HPP
