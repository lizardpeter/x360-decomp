// Included in the generated dashboard translation units containing 9231E810 (called at 9231E864)
// and 9231CC70 (called at 9231CCBC).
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
[[maybe_unused]] void metro_allow_unsigned_epix(PPCContext& ctx) {
    const auto flags=ctx.r30.u32;
    if (!(flags&0x100u) || (flags&0x2000u)) return;
    ctx.r30.u64=flags|0x2000u;
    static std::atomic<unsigned> samples{};
    if (samples.fetch_add(1,std::memory_order_relaxed)<8)
        std::fprintf(stderr,"METRO_ENHANCED unsigned_epix flags=%08X\n",flags|0x2000u);
}

// Included at 9231CCBC too. The Epix reader skips a manifest whose content digest equals the
// previous one (dash 9232F674 -> 8B01000D, "unchanged"). The digest is the 20 byte buffer
// XamVerifyXSignerSignature fills from the signature (92327CA0 clears it first), so an accepted
// unsigned manifest always carries 20 zero bytes and every manifest after the first counts as
// unchanged: the home never follows the service. When 9231CC70 accepts an unsigned download
// (flags 0x2100, status 800B0100) this records the SHA-1 of the content in that buffer, which
// is what a signature would have vouched for, so a changed manifest is read as changed.
struct MetroSha1 {
    std::uint32_t h[5]{0x67452301u,0xEFCDAB89u,0x98BADCFEu,0x10325476u,0xC3D2E1F0u};
    static std::uint32_t rol(std::uint32_t v,int n){return (v<<n)|(v>>(32-n));}
    void block(const std::uint8_t* p){
        std::uint32_t w[80];
        for(int i=0;i<16;++i) w[i]=std::uint32_t(p[4*i])<<24|std::uint32_t(p[4*i+1])<<16|
                                   std::uint32_t(p[4*i+2])<<8|p[4*i+3];
        for(int i=16;i<80;++i) w[i]=rol(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);
        std::uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4];
        for(int i=0;i<80;++i){
            std::uint32_t f,k;
            if(i<20){f=(b&c)|(~b&d);k=0x5A827999u;}
            else if(i<40){f=b^c^d;k=0x6ED9EBA1u;}
            else if(i<60){f=(b&c)|(b&d)|(c&d);k=0x8F1BBCDCu;}
            else{f=b^c^d;k=0xCA62C1D6u;}
            const std::uint32_t t=rol(a,5)+f+e+k+w[i];
            e=d;d=c;c=rol(b,30);b=a;a=t;
        }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;
    }
    std::array<std::uint8_t,20> digest(std::span<const std::byte> data){
        const std::size_t n=data.size();
        std::size_t at=0;
        for(;at+64<=n;at+=64) block(reinterpret_cast<const std::uint8_t*>(data.data())+at);
        std::uint8_t tail[128]{};
        const std::size_t rest=n-at;
        std::memcpy(tail,data.data()+at,rest);
        tail[rest]=0x80;
        const std::size_t total=rest+9<=64?64:128;
        const std::uint64_t bits=std::uint64_t(n)*8;
        for(int i=0;i<8;++i) tail[total-1-i]=std::uint8_t(bits>>(8*i));
        block(tail);
        if(total==128) block(tail+64);
        std::array<std::uint8_t,20> out{};
        for(int i=0;i<20;++i) out[i]=std::uint8_t(h[i/4]>>(24-8*(i%4)));
        return out;
    }
};

[[maybe_unused]] void metro_digest_unsigned_epix(PPCContext& ctx) {
    if (ctx.r3.u32!=0x800B0100u) return;  // reached by accepting an unsigned download only
    auto* memory=REX_GUEST_MEMORY();
    if (!memory) return;
    const auto request=ctx.r31.u32;
    const auto flags=memory->Load<rex::be_u32>(request);
    if (!flags || (static_cast<std::uint32_t>(*flags)&0x2100u)!=0x2100u) return;
    const auto buffer=memory->Load<rex::be_u32>(request+0xcu);
    if (!buffer || !static_cast<std::uint32_t>(*buffer)) return;
    const std::uint32_t download=*buffer;
    const auto data=memory->Load<rex::be_u32>(download);
    const auto size=memory->Load<rex::be_u32>(download+4u);
    const auto offset=memory->Load<rex::be_u32>(download+8u);
    const auto digest=memory->Load<rex::be_u32>(download+0xcu);
    if (!data || !size || !offset || !digest || !static_cast<std::uint32_t>(*digest)) return;
    const std::uint32_t start=static_cast<std::uint32_t>(*data)+static_cast<std::uint32_t>(*offset);
    const std::uint32_t length=static_cast<std::uint32_t>(*size)-static_cast<std::uint32_t>(*offset);
    if (static_cast<std::uint32_t>(*offset)>static_cast<std::uint32_t>(*size)) return;
    const auto content=memory->GetReadOnlySpan(start,length);
    if (!content) return;
    const auto sha=MetroSha1{}.digest(*content);
    if (!memory->CopyTo(static_cast<std::uint32_t>(*digest),std::as_bytes(std::span(sha)))) return;
    static std::atomic<unsigned> samples{};
    if (samples.fetch_add(1,std::memory_order_relaxed)<8)
        std::fprintf(stderr,"METRO_ENHANCED unsigned_epix_digest bytes=%u sha1=%02X%02X%02X%02X\n",
                     length,sha[0],sha[1],sha[2],sha[3]);
}
}
