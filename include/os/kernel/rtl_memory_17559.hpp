#pragma once
#include "abi/guest_memory.hpp"
#include <optional>

namespace x360::kernel::retail_17559 {
// Original export 011A, 80087DB0. Return the matching byte prefix.
// Checked guest-memory faults are represented separately from a result.
std::optional<std::uint32_t> compare_memory(const abi::GuestMemory& memory,
    abi::Address left,abi::Address right,std::uint32_t bytes) noexcept;

// Original export 011B, 8008859C. Aligned, nonwrapping complete-word domain; ignore trailing bytes.
// Return matching prefix length in bytes; stop reading at first mismatch.
// A failed guest-memory read is not an invented comparison result.
std::optional<std::uint32_t> compare_memory_ulong(const abi::GuestMemory& memory,
    abi::Address address,std::uint32_t bytes,std::uint32_t pattern) noexcept;
}
