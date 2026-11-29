#include "execution/bootstrap_ppc.hpp"
#include "machine/address_space.hpp"
#include "host/rtl_memory.hpp"
#include "host/rtl_strings.hpp"
#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <vector>
using namespace x360;
using namespace x360::execution;
namespace {
constexpr abi::Address base=0x80040000, buffer=0x10000, descriptor=0x20000, ret=0x30000;
constexpr abi::Address second=0x11000, stack=0x40000;
constexpr std::uint32_t pattern=0x12345678;
struct Tally {unsigned returned{},matched{},different{},stopped{};};
void require(bool ok,const char* why){if(!ok){std::cerr<<why<<"\n";std::exit(1);}}
std::uint32_t read32(machine::AddressSpace& m,abi::Address a){std::uint32_t v{};require(m.load_be32(a,v),"read scratch");return v;}
void run(const ModuleManifest& module,machine::AddressSpace& original,machine::AddressSpace& hosted,
         std::uint16_t ordinal,abi::Address entry,abi::GuestCall call,Tally& tally,bool descriptor_result, bool buffer_result=false, bool status_result=false){
    call.pc=entry;call.lr=ret;call.gpr[1]=stack+0x800;auto host=call;
    const auto result=bootstrap_ppc(module,original,call,ret,8192);
    if(result.stop!=BootstrapStop::return_address){
        if(!tally.stopped)std::cout<<"stop ordinal="<<std::hex<<ordinal<<" pc="<<result.address
             <<" word="<<(result.trace.empty()?0:result.trace.back().word)<<" reason="<<static_cast<unsigned>(result.stop)<<std::dec<<"\n";
        ++tally.stopped;return;
    }
    ++tally.returned;
    auto status=host::RtlStrings::handles(ordinal)?host::RtlStrings::call(ordinal,host,hosted):host::RtlMemory::call(ordinal,host,hosted);
    bool equal=status==abi::ImportCallResult::completed;
    if(descriptor_result){
        equal=equal&&read32(original,descriptor)==read32(hosted,descriptor)&&read32(original,descriptor+4)==read32(hosted,descriptor+4);
    }
    if(buffer_result){
        std::array<std::uint8_t,256> left{},right{};
        require(original.read(buffer,left)&&hosted.read(buffer,right),"read differential output");
        if(left!=right&&tally.different<6){
            const auto it=std::mismatch(left.begin(),left.end(),right.begin()).first;
            const auto i=static_cast<unsigned>(it-left.begin());
            std::cout<<"buffer difference ordinal="<<std::hex<<ordinal<<" offset="<<i
                     <<" original="<<unsigned(left[i])<<" host="<<unsigned(right[i])
                     <<" input_gpr4="<<host.gpr[4]<<" input_gpr5="<<host.gpr[5];
            if(ordinal==0x122&&call.pc==ret)std::cout<<" dest_descriptor="<<read32(original,descriptor)<<" source_descriptor="<<read32(original,descriptor+8);
            std::cout<<std::dec<<"\n";
        }
        equal=equal&&left==right;
    }
    if(status_result||(!descriptor_result&&!buffer_result))equal=equal&&static_cast<std::uint32_t>(call.gpr[3])==host.gpr[3];
    if(equal)++tally.matched;
    else{
        if(tally.different<6)std::cout<<"difference ordinal="<<std::hex<<ordinal<<" original="<<(descriptor_result?read32(original,descriptor):static_cast<std::uint32_t>(call.gpr[3]))
             <<" host="<<(descriptor_result?read32(hosted,descriptor):static_cast<std::uint32_t>(host.gpr[3]))<<std::dec<<"\n";
        ++tally.different;
    }
}
void summary(const char* name,const Tally& t){std::cout<<"KERNEL_ORIGINAL_RTL "<<name<<" returned="<<t.returned<<" matched="<<t.matched<<" different="<<t.different<<" stopped="<<t.stopped<<"\n";}
}
int main(int argc,char** argv){
    require(argc==2,"usage: kernel_original_rtl_probe loaded-image");
    std::ifstream f(argv[1],std::ios::binary);
    require(bool(f),"open verified image");
    std::vector<std::uint8_t> image((std::istreambuf_iterator<char>(f)),{});
    require(image.size()==1769472,"unexpected image extent");
    // Exact authenticated 17559 executable section ranges, from decoded.json.
    ModuleManifest module{"xboxkrnl.exe","retail_17559",base,0x80123078,1769472,
       {{base+131072,3768,0x60000020},{base+135168,1050312,0x60000020}},{},{}};
    machine::AddressSpace original,hosted;
    require(original.map(base,image,false),"map original read-only kernel");
    std::array<std::uint8_t,256> scratch{};std::array<std::uint8_t,16> out{};
    for(auto* m:{&original,&hosted}){
        require(m->map(buffer,scratch,true),"scratch");
        require(m->map(descriptor,out,true),"descriptor");
        require(m->map(second,scratch,true),"second input");
        std::array<std::uint8_t,4096> stack_bytes{};
        require(m->map(stack,stack_bytes,true),"isolated stack");
    }
    Tally compare,ansi,unicode;
    // Deliberately vary interior mismatch position, length, alignment, and tail.
    for(unsigned mismatch=0;mismatch<=16;++mismatch){
        for(unsigned i=0;i<16;++i)
            for(auto* m:{&original,&hosted})
                require(m->store_be32(buffer+4*i,i==mismatch?pattern^1:pattern),"initialize words");
        for(unsigned length=0;length<=67;++length){
            abi::GuestCall s{};s.gpr[3]=buffer;s.gpr[4]=length;s.gpr[5]=pattern;
            run(module,original,hosted,0x11b,0x8008859c,s,compare,false);
        }
    }
    // Valid terminated strings, null input, and non-ASCII data (length only).
    for(unsigned wide=0;wide<=1;++wide){
        for(unsigned length=0;length<=32;++length){
            std::array<std::uint8_t,256> bytes{};
            for(unsigned i=0;i<length;++i)bytes[i*(wide+1)+wide]=std::uint8_t(0x80+i);
            for(auto* m:{&original,&hosted})require(m->write(buffer,bytes),"write string");
            abi::GuestCall s{};s.gpr[3]=descriptor;s.gpr[4]=buffer;
            run(module,original,hosted,wide?0x12d:0x12c,wide?0x80086150:0x80086110,s,wide?unicode:ansi,true);
        }
        abi::GuestCall s{};s.gpr[3]=descriptor;s.gpr[4]=0;
        run(module,original,hosted,wide?0x12d:0x12c,wide?0x80086150:0x80086110,s,wide?unicode:ansi,true);
    }
    summary("RtlCompareMemoryUlong",compare);summary("RtlInitAnsiString",ansi);summary("RtlInitUnicodeString",unicode);
    // Additional export addresses come from the verified kernel PE inventory.
    // These experiments do not assume the old hosted implementations are correct.
    Tally byte_compare,fill;
    for(unsigned mismatch=0;mismatch<=16;++mismatch){
        std::array<std::uint8_t,256> left{},right{};
        for(unsigned i=0;i<left.size();++i){
            left[i]=std::uint8_t(i*13+7);
            right[i]=i==mismatch?std::uint8_t(left[i]^0x80):left[i];
        }
        for(auto* m:{&original,&hosted}){
            require(m->write(buffer,left),"left bytes");
            require(m->write(second,right),"right bytes");
        }
        for(unsigned length=0;length<=32;++length){
            abi::GuestCall s{};s.gpr[3]=buffer;s.gpr[4]=second;s.gpr[5]=length;
            run(module,original,hosted,0x11a,0x80087db0,s,byte_compare,false);
        }
    }
    for(unsigned alignment=0;alignment<=12;alignment+=4){
        for(unsigned length=0;length<=64;length+=4){
            std::array<std::uint8_t,256> initial{};initial.fill(0x5a);
            for(auto* m:{&original,&hosted})require(m->write(buffer,initial),"fill guards");
            abi::GuestCall s{};s.gpr[3]=buffer+alignment;s.gpr[4]=length;s.gpr[5]=pattern;
            run(module,original,hosted,0x126,0x80088ee8,s,fill,false,true);
        }
    }
    summary("RtlCompareMemory",byte_compare);
    summary("RtlFillMemoryUlong",fill);
    // Additional counted-string and conversion contracts. All buffers are
    // synthetic and guard bytes are compared, not just the reported length.
    Tally copy_ansi,copy_wide,compare_string,crc,mb_to_wide,wide_to_mb;
    for(unsigned width:{1u,2u}){
        for(unsigned length=0;length<=16;length+=2){
            for(unsigned capacity=0;capacity<=20;capacity+=2){
                std::array<std::uint8_t,256> src{},dst{};dst.fill(0x5a);
                for(unsigned i=0;i<length;++i)src[i*width+width-1]=std::uint8_t(65+i);
                for(auto* m:{&original,&hosted}){
                    require(m->write(buffer,dst)&&m->write(second,src),"copy buffers");
                    require(m->store_be32(descriptor,capacity*width)&&m->store_be32(descriptor+4,buffer),"destination descriptor");
                    require(m->store_be32(descriptor+8,(length*width<<16)|((length+1)*width))&&m->store_be32(descriptor+12,second),"source descriptor");
                }
                abi::GuestCall s{};s.gpr[3]=descriptor;s.gpr[4]=descriptor+8;
                run(module,original,hosted,width==1?0x121:0x122,width==1?0x80086190:0x80086678,s,width==1?copy_ansi:copy_wide,true,true);
            }
        }
        for(auto* m:{&original,&hosted}){
            std::array<std::uint8_t,256> reset{};reset.fill(0x5a);
            require(m->write(buffer,reset),"null source guard reset");
            require(m->store_be32(descriptor,(4u<<16)|8u)&&m->store_be32(descriptor+4,buffer),"null source descriptor");
        }
        abi::GuestCall s{};s.gpr[3]=descriptor;s.gpr[4]=0;
        run(module,original,hosted,width==1?0x121:0x122,width==1?0x80086190:0x80086678,s,width==1?copy_ansi:copy_wide,true,true);
    }
    for(unsigned fold=0;fold<=1;++fold){
        for(unsigned n1=0;n1<=8;++n1){
            for(unsigned n2=0;n2<=8;++n2){
                std::array<std::uint8_t,256> src{},dst{};
                for(unsigned i=0;i<8;++i){src[i]=std::uint8_t('A'+i);dst[i]=std::uint8_t('a'+i);}
                for(auto* m:{&original,&hosted})require(m->write(buffer,src)&&m->write(second,dst),"compare strings");
                abi::GuestCall s{};s.gpr[3]=buffer;s.gpr[4]=n1;s.gpr[5]=second;s.gpr[6]=n2;s.gpr[7]=fold;
                run(module,original,hosted,0x11d,0x80086390,s,compare_string,false);
            }
        }
    }
    for(auto seed:{0u,0x12345678u,0xffffffffu}){
        for(unsigned length=0;length<=64;++length){
            std::array<std::uint8_t,256> src{};
            for(unsigned i=0;i<src.size();++i)src[i]=std::uint8_t(17*i+3);
            for(auto* m:{&original,&hosted})require(m->write(second,src),"CRC input");
            abi::GuestCall s{};s.gpr[3]=seed;s.gpr[4]=second;s.gpr[5]=length;
            run(module,original,hosted,0x27b,0x80088f58,s,crc,false);
        }
    }
    for(unsigned wide:{0u,1u}){
        for(unsigned length=0;length<=16;length+=2){
            for(unsigned capacity=0;capacity<=20;capacity+=2){
                std::array<std::uint8_t,256> src{},dst{};dst.fill(0x5a);
                for(unsigned i=0;i<length;++i)src[i*(wide?1:2)+(wide?0:1)]=std::uint8_t(65+i);
                for(auto* m:{&original,&hosted}){
                    require(m->write(buffer,dst)&&m->write(second,src),"conversion buffers");
                    require(m->store_be32(descriptor,0xdeadbeef)&&m->store_be32(descriptor+4,0x12345678),"conversion output guards");
                }
                abi::GuestCall s{};s.gpr[3]=buffer;s.gpr[4]=capacity*(wide?2:1);s.gpr[5]=descriptor;
                s.gpr[6]=second;s.gpr[7]=length*(wide?1:2);
                run(module,original,hosted,wide?0x133:0x143,wide?0x800868a8:0x80086920,s,wide?mb_to_wide:wide_to_mb,true,true,true);
            }
        }
    }
    summary("RtlCopyString_experiment",copy_ansi);
    summary("RtlCopyUnicodeString_experiment",copy_wide);
    summary("RtlCompareStringN_experiment",compare_string);
    summary("RtlComputeCrc32_experiment",crc);
    summary("RtlMultiByteToUnicodeN_experiment",mb_to_wide);
    summary("RtlUnicodeToMultiByteN_experiment",wide_to_mb);
    // All valid aligned buffers, including partial trailing words, must match.
    return compare.returned==1156&&compare.matched==1156&&ansi.returned==34&&ansi.matched==34&&unicode.returned==34&&unicode.matched==34&&byte_compare.returned==561&&byte_compare.matched==561&&fill.returned==68&&fill.matched==68&&copy_ansi.matched==100&&compare_string.matched==162&&crc.matched==195&&mb_to_wide.matched==99&&wide_to_mb.matched==99?0:1;
}
