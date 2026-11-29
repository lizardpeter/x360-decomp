#include "launcher/module_loader.hpp"
#include "execution/bootstrap_ppc.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string_view>
using namespace x360;
using namespace execution;
namespace {
void require(bool b,const char* why){if(!b)throw std::runtime_error(why);}
constexpr abi::Address stack_base=0x70000000, stack_top=0x70008000, sentinel=0x7000fffc;
const char* reason(BootstrapStop s){
    switch(s){
    case BootstrapStop::budget:return "budget";
    case BootstrapStop::return_address:return "return_address";
    case BootstrapStop::import_value:return "import_value";
    case BootstrapStop::import_thunk:return "import_thunk";
    case BootstrapStop::unsupported_instruction:return "unsupported_instruction";
    case BootstrapStop::access_fault:return "access_fault";
    case BootstrapStop::non_executable:return "non_executable";
    case BootstrapStop::system_call:return "system_call";
    }
    return "unknown";
}
void run(const ModuleManifest& manifest,std::span<const std::uint8_t> image,abi::Address start,const char* target,bool synthetic_stack){
    machine::AddressSpace memory;ModuleRegistry registry;
    require(launcher::load_verified_module(memory,registry,manifest,image)==launcher::LoadResult::loaded,"map kernel");
    abi::GuestCall s{};s.pc=start;
    if(synthetic_stack){
        std::vector<std::uint8_t> bytes(65536);
        require(memory.map(stack_base,bytes,true),"map diagnostic stack");
        s.gpr[1]=stack_top;s.lr=sentinel;
    }
    // No host providers, MMIO responses, privileged state or original boot
    // loader handoff are synthesized. Each profile is an independent probe.
    const auto result=bootstrap_ppc(*registry.module(manifest.name),memory,s,sentinel,4096);
    std::cout<<"KERNEL_ENTRY target="<<target<<" profile="<<(synthetic_stack?"diagnostic-stack":"zero-state")
             <<" start="<<std::hex<<start<<std::dec<<" retired="<<result.retired<<" stop="<<reason(result.stop)
             <<" pc="<<std::hex<<s.pc<<" address="<<result.address
             <<" word="<<(result.trace.empty()?0:result.trace.back().word);
    if(result.stop==BootstrapStop::system_call)std::cout<<" syscall_r0="<<s.gpr[0]<<" arg_r3="<<s.gpr[3];
    std::cout<<std::dec<<"\n";
    const auto first=result.trace.size()>12?result.trace.size()-12:0;
    for(auto i=first;i<result.trace.size();++i)
        std::cout<<"KERNEL_TRACE "<<std::hex<<result.trace[i].address<<" "<<result.trace[i].word<<std::dec<<"\n";
    require(!result.trace.empty(),"no original instruction fetched");
    require(result.trace.front().address==start,"entry trace mismatch");
}
}
int main(int argc,char** argv){
    try{
        require(argc==3,"usage: kernel_entry_probe MANIFEST IMAGE");
        std::ifstream f(argv[1]);require(bool(f),"open manifest");
        ModuleManifest m;char kind{};
        require(bool(f>>kind>>m.name>>m.build>>m.base>>m.size>>m.entry)&&kind=='M',"manifest header");
        require(m.name=="xboxkrnl.exe"&&m.base==0x80040000&&m.size==1769472&&m.entry==0x80123078,"retail identity");
        while(f>>kind){
            if(kind=='S'){
                ModuleSection s;require(bool(f>>s.address>>s.size>>s.flags),"section");
                m.sections.push_back(s);
            }else if(kind=='E'){
                unsigned o;ExportSlot e;require(bool(f>>o>>e.address)&&o<=65535,"export");e.ordinal=o;m.exports.push_back(e);
            }else throw std::runtime_error("unknown manifest row");
        }
        require(f.eof()&&m.exports.size()==921&&ModuleRegistry::executable(m,m.entry),"manifest completeness");
        std::ifstream in(argv[2],std::ios::binary);require(bool(in),"open image");
        std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(in)),{});
        // The .text start and graph-selected root are experimental targets,
        // not established boot handoffs. Use independent memory and state.
        for(auto [address,label]:std::array<std::pair<abi::Address,const char*>,3>{{
            {m.entry,"pe-entry"},{0x80061000,"text-start"},{0x800610e8,"startup-candidate"}}}){
            require(ModuleRegistry::executable(m,address),"candidate not executable");
            run(m,bytes,address,label,false);run(m,bytes,address,label,true);
        }
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
