// Included in the generated dashboard translation unit containing 9231E810, at 9231E864.
//
// Opt-in (X360_METRO_UNSIGNED_EPIX=1, records/patches.tsv metro_unsigned_epix_home): the 17559
// dashboard downloads its Epix home with flags 0x723 (dash 9231E850). Bit 0x100 has the reader
// verify the file's XSigner signature (9231CC70 -> 92327CA0 -> XamVerifyXSignerSignature), which
// only Microsoft can produce; an unsigned file returns 800B0100 and the dashboard keeps its
// offline home. The dashboard itself accepts 800B0100 when the request also carries 0x2000
// (9231CCA0: flags & 0x2200 == 0x2200), its unsigned-content mode, which the retail path never
// sets. This adds 0x2000 to signature-checked Epix downloads only, so the project's Live service
// can serve the home. Without the variable the original flags are used unchanged.
namespace {
void metro_allow_unsigned_epix(PPCContext& ctx) {
    const auto flags=ctx.r30.u32;
    if (!(flags&0x100u) || (flags&0x2000u)) return;
    ctx.r30.u64=flags|0x2000u;
    static std::atomic<unsigned> samples{};
    if (samples.fetch_add(1,std::memory_order_relaxed)<8)
        std::fprintf(stderr,"METRO_ENHANCED unsigned_epix flags=%08X\n",flags|0x2000u);
}
}
