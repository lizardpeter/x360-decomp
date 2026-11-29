#include "os/kernel/rtl_memory_17559.hpp"

namespace x360::kernel::retail_17559 {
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
