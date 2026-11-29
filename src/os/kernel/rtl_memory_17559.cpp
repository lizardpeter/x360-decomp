#include "os/kernel/rtl_memory_17559.hpp"

namespace x360::kernel::retail_17559 {
std::optional<std::uint32_t> compare_memory(const abi::GuestMemory& memory,
    abi::Address left,abi::Address right,std::uint32_t bytes) noexcept {
    if(std::uint64_t(left)+bytes>0x100000000ull||
       std::uint64_t(right)+bytes>0x100000000ull)return std::nullopt;
    std::uint32_t offset=0;
    while(offset<bytes){
        std::array<std::uint8_t,1> a{},b{};
        if(!memory.read(left+offset,a)||!memory.read(right+offset,b))return std::nullopt;
        if(a[0]!=b[0])break;
        ++offset;
    }
    return offset;
}

std::optional<std::uint32_t> compare_memory_ulong(const abi::GuestMemory& memory,
    abi::Address address,std::uint32_t bytes,std::uint32_t pattern) noexcept {
    bytes &= ~3u;
    if((address&3u)||std::uint64_t(address)+bytes>0x100000000ull)
        return std::nullopt;
    std::uint32_t offset=0;
    while(offset<bytes){
        std::uint32_t value;
        if(!memory.load_be32(address+offset,value))return std::nullopt;
        if(value!=pattern)break;
        offset+=4;
    }
    return offset;
}
}
