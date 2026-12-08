// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Yama Narendra Reddy

#ifndef IDS_EMBEDDED_TEST_HARNESS_HPP
#define IDS_EMBEDDED_TEST_HARNESS_HPP

#include <cmath>
#include <cstdio>
#include <functional>
#include <vector>

namespace ids::test {

struct TestCase {
    const char* name;
    std::function<void()> fn;
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> tests;
    return tests;
}

inline int& fail_count() {
    static int failures = 0;
    return failures;
}

struct Registrar {
    Registrar(const char* name, std::function<void()> fn) {
        registry().push_back(TestCase{name, std::move(fn)});
    }
};

inline int run_all() {
    int passed = 0;
    for (const auto& tc : registry()) {
        const int before = fail_count();
        tc.fn();
        if (fail_count() == before) {
            std::printf("[  PASS  ] %s\n", tc.name);
            ++passed;
        } else {
            std::printf("[  FAIL  ] %s\n", tc.name);
        }
    }
    std::printf("\nSummary: %d/%zu tests passed, %d assertions failed.\n",
                passed,
                registry().size(),
                fail_count());
    return fail_count() == 0 ? 0 : 1;
}

} // namespace ids::test

#define IDS_TEST(name)                                                           \
    static void test_fn_##name();                                                \
    static ::ids::test::Registrar reg_##name(#name, test_fn_##name);             \
    static void test_fn_##name()

#define IDS_ASSERT_TRUE(cond)                                                    \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "  Assertion failed (%s:%d): %s\n",             \
                         __FILE__, __LINE__, #cond);                             \
            ++::ids::test::fail_count();                                         \
            return;                                                              \
        }                                                                        \
    } while (false)

#define IDS_ASSERT_FALSE(cond) IDS_ASSERT_TRUE(!(cond))

#define IDS_ASSERT_EQ(a, b)                                                      \
    do {                                                                         \
        if (!((a) == (b))) {                                                     \
            std::fprintf(stderr, "  Equality failed (%s:%d): %s != %s\n",        \
                         __FILE__, __LINE__, #a, #b);                            \
            ++::ids::test::fail_count();                                         \
            return;                                                              \
        }                                                                        \
    } while (false)

#define IDS_ASSERT_NEAR(a, b, eps)                                               \
    do {                                                                         \
        if (std::fabs(static_cast<double>(a) - static_cast<double>(b)) > (eps)) { \
            std::fprintf(stderr, "  Near failed (%s:%d): |%g - %g| > %g\n",      \
                         __FILE__, __LINE__, static_cast<double>(a),             \
                         static_cast<double>(b), static_cast<double>(eps));      \
            ++::ids::test::fail_count();                                         \
            return;                                                              \
        }                                                                        \
    } while (false)

#endif // IDS_EMBEDDED_TEST_HARNESS_HPP
