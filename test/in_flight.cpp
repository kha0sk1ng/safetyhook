#include <chrono>
#include <thread>

#include <gtest/gtest.h>
#include <safetyhook.hpp>

using namespace std::chrono_literals;

TEST(InFlight, GuardCountsEntriesWhileAlive) {
    safetyhook::InFlight in_flight;
    EXPECT_EQ(in_flight.count(), 0u);

    {
        auto first = in_flight.enter();
        auto second = in_flight.enter();
        EXPECT_EQ(in_flight.count(), 2u);
    }

    EXPECT_EQ(in_flight.count(), 0u);
}

TEST(InFlight, MovedGuardIsCountedOnce) {
    safetyhook::InFlight in_flight;

    {
        auto first = in_flight.enter();
        auto second = std::move(first);
        EXPECT_EQ(in_flight.count(), 1u);
    }

    EXPECT_EQ(in_flight.count(), 0u);
}

TEST(InFlight, WaitIdleReturnsTrueWhenNothingIsInside) {
    safetyhook::InFlight in_flight;
    EXPECT_TRUE(in_flight.wait_idle(0ms));
}

TEST(InFlight, WaitIdleTimesOutWhileGuardIsHeld) {
    safetyhook::InFlight in_flight;
    auto guard = in_flight.enter();

    const auto start = std::chrono::steady_clock::now();
    EXPECT_FALSE(in_flight.wait_idle(50ms));
    EXPECT_GE(std::chrono::steady_clock::now() - start, 50ms);
}

TEST(InFlight, WaitIdleReturnsOnceAnotherThreadLeaves) {
    safetyhook::InFlight in_flight;
    std::thread worker{[&in_flight] {
        auto guard = in_flight.enter();
        std::this_thread::sleep_for(30ms);
    }};

    // Give the worker time to enter before waiting for it.
    while (in_flight.count() == 0) {
        std::this_thread::yield();
    }

    EXPECT_TRUE(in_flight.wait_idle(5000ms));
    worker.join();
}

TEST(InFlight, WaitIdleHandlesMaxAndNegativeTimeout) {
    safetyhook::InFlight in_flight;
    EXPECT_TRUE(in_flight.wait_idle(std::chrono::milliseconds::max()));

    auto guard = in_flight.enter();
    EXPECT_FALSE(in_flight.wait_idle(std::chrono::milliseconds{-1}));
}
