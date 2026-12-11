#pragma once

// A very small unit test framework (no dependencies).
//
//   TEST(yaml_parses_a_map) {
//       CHECK(x);              // keeps going if it fails
//       CHECK_EQ(a, b);        // prints both values if they differ
//       REQUIRE(p != nullptr); // stops this test if it fails
//   }
//
// Every test runs in its own process, inside a fresh empty temp folder, so
// tests can create devices/ and images/ freely and never see each other's state.
// See tests/README.md.

#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <type_traits>
#include <vector>

namespace test {

struct Case
{
    const char *name;
    const char *file;
    std::function<void()> fn;
};

std::vector<Case> &registry();
void fail(const char *file, int line, const std::string &message);
struct Abort {}; // thrown by REQUIRE

struct Register
{
    Register(const char *name, const char *file, std::function<void()> fn)
    {
        registry().push_back({name, file, std::move(fn)});
    }
};

template <typename T>
std::string show(const T &v)
{
    std::ostringstream out;
    if constexpr (std::is_convertible_v<T, std::string>)
        out << '"' << std::string(v) << '"';
    else if constexpr (requires { v.begin(); v.end(); })
    {
        out << "{";
        bool first = true;
        for (const auto &x : v)
        {
            out << (first ? "" : ", ") << show(x);
            first = false;
        }
        out << "}";
    }
    else
        out << v;
    return out.str();
}

// Runs the CHALKLINE console with these lines as input (an "exit" is added at
// the end) and returns everything it printed.
std::string session(const std::vector<std::string> &lines);

// Whole file as a string ("" if missing).
std::string read_file(const std::string &path);
bool contains(const std::string &haystack, const std::string &needle);

} // namespace test

#define TEST_CAT2(a, b) a##b
#define TEST_CAT(a, b) TEST_CAT2(a, b)
#define TEST(name)                                                                  \
    static void test_##name();                                                      \
    static test::Register TEST_CAT(test_reg_, name)(#name, __FILE__, test_##name);  \
    static void test_##name()

#define CHECK(cond)                                                                 \
    do {                                                                            \
        if (!(cond))                                                                \
            test::fail(__FILE__, __LINE__, "CHECK(" #cond ")");                     \
    } while (0)

#define REQUIRE(cond)                                                               \
    do {                                                                            \
        if (!(cond)) {                                                              \
            test::fail(__FILE__, __LINE__, "REQUIRE(" #cond ")");                   \
            throw test::Abort{};                                                    \
        }                                                                           \
    } while (0)

#define CHECK_EQ(a, b)                                                              \
    do {                                                                            \
        const auto &test_a_ = (a);                                                  \
        const auto &test_b_ = (b);                                                  \
        if (!(test_a_ == test_b_))                                                  \
            test::fail(__FILE__, __LINE__, "CHECK_EQ(" #a ", " #b ")\n      got:      " + \
                       test::show(test_a_) + "\n      expected: " + test::show(test_b_)); \
    } while (0)

// Output of a session (or any string) contains / doesn't contain some text.
#define CHECK_HAS(text, part)                                                       \
    do {                                                                            \
        if (!test::contains((text), (part)))                                        \
            test::fail(__FILE__, __LINE__, std::string("expected output to contain: ") + (part) + \
                       "\n----- output -----\n" + (text) + "------------------");   \
    } while (0)

#define CHECK_LACKS(text, part)                                                     \
    do {                                                                            \
        if (test::contains((text), (part)))                                         \
            test::fail(__FILE__, __LINE__, std::string("expected output NOT to contain: ") + (part) + \
                       "\n----- output -----\n" + (text) + "------------------");   \
    } while (0)
