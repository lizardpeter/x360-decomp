// Included in the generated dashboard translation unit containing 92227A60.
namespace {
void metro_allow_terminal_header_glyph(PPCContext& ctx) {
    const auto width=ctx.r24.s32;
    const auto required=ctx.r11.s32;
    if ((width!=79 && width!=162) || required<=width || required>width+8 ||
        ctx.r22.u32!=0x00141411u) return;
    auto* memory=REX_GUEST_MEMORY();
    const auto stack=ctx.r1.u32;
    if (!memory || !stack || stack>0xffffff23u) return;
    // The line fitter's saved link register identifies the render call.
    // The measurement callers still use the original width.
    const auto caller=memory->Load<rex::be_u32>(stack+0xd8u);
    const auto text=memory->Load<rex::be_u32>(ctx.r23.u32);
    if (!caller || *caller!=0x922283D8u || !text || !static_cast<unsigned>(*text)) return;
    const auto tag=metro_header_tag(*memory,*text);
    if (!tag.name) return;
    if ((width==79 && std::string_view(tag.name)!="home") ||
        (width==162 && std::string_view(tag.name)!="movies")) return;
    if (ctx.r31.u32!=static_cast<unsigned>(*text)+2*(tag.units-1)) return;
    static std::atomic<unsigned> samples[2]{};
    if (samples[width==162].fetch_add(1,std::memory_order_relaxed)<8)
        std::fprintf(stderr,"METRO_HEADER_FIT label=%s width=%d required=%d\n",
                     tag.name,static_cast<int>(width),static_cast<int>(required));
    ctx.r24.u64=static_cast<unsigned>(required);
}
}
