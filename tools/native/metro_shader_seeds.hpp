#pragma once
// The renderer's shader store for the first start, made before the first frame.
//
// A GPU pipeline is built when a draw first needs it, and the picture stands still meanwhile: the
// boot animation stuttered where its second half begins. The renderer keeps a store of what it
// built, but a new installation has none. records/shader_seeds.tsv (tools/shader_seeds.py) says
// where each shader is in the original images, which are loaded by now, and with what state the
// dashboard draws with it. It holds no shader code.
#include <rex/kernel/guest_memory.h>
#include <rex/path_settings.h>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>
#include "metro_shader_seed_table.hpp"

namespace metro_shader_seeds {
inline void append(std::vector<char>& out, const void* data, std::size_t size) {
    const auto* bytes=static_cast<const char*>(data);
    out.insert(out.end(),bytes,bytes+size);
}

// The shader store's file, from the code in guest memory. The shaders of an image that is not
// loaded are left out, and the renderer skips the pipelines that name them.
inline std::vector<char> shaders(rex::kernel::TitleRuntime& title, bool bootanim, std::size_t& count) {
    std::vector<char> out;
    append(out,kXsh,sizeof(kXsh));
    count=0;
    for (const auto& shader:kShaders) {
        if (shader.bootanim && !bootanim) continue;
        const std::size_t size=shader.words*4u;
        const auto code=title.GetGuestMemory().GetReadOnlySpan(shader.address,
                                                               static_cast<rex::u32>(size));
        if (!code) continue;
        const std::uint32_t head=shader.words|(shader.pixel?0x80000000u:0u);
        append(out,&shader.hash,sizeof(shader.hash));
        append(out,&head,sizeof(head));
        const std::size_t begin=out.size();
        append(out,code->data(),size);
        for (std::uint32_t i=0;i<shader.patches;++i) {
            const auto& patch=kPatches[shader.first_patch+i];
            for (int byte=0;byte<4;++byte)
                out[begin+4*patch.index+byte]=static_cast<char>(patch.word>>(24-8*byte));
        }
        ++count;
    }
    return out;
}

inline bool write(const std::filesystem::path& path, const void* data, std::size_t size) {
    std::ofstream file(path,std::ios::binary|std::ios::trunc);
    file.write(static_cast<const char*>(data),static_cast<std::streamsize>(size));
    return bool(file.flush());
}

// What it did, for the log. A failure costs smoothness only.
inline std::string prepare(rex::kernel::TitleRuntime& title, bool bootanim) {
    namespace fs=std::filesystem;
    const fs::path root=REX_PATHS().cache_root.Get();
    if (root.empty()) return "off";
    const fs::path folder=root/"shaders"/"shareable";
    std::error_code error;
    if (fs::exists(folder/"FFFE07D1.xsh",error)) return "kept";
    fs::create_directories(folder,error);
    std::size_t count=0;
    const auto code=shaders(title,bootanim,count);
    // The shaders last: without them the next start tries again.
    if (!write(folder/"FFFE07D1.fbo.vk.xpso",kXpso,sizeof(kXpso)) ||
        !write(folder/"FFFE07D1.fbo.vk.xrtp",kXrtp,sizeof(kXrtp)) ||
        !write(folder/"FFFE07D1.xsh",code.data(),code.size())) return "not written";
    return "made shaders="+std::to_string(count);
}
}
