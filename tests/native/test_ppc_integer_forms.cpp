#include "execution/bootstrap_ppc.hpp"
#include "launcher/module_loader.hpp"
#include <cstdlib>
#include <iostream>
using namespace x360;
using namespace x360::execution;
static void check(bool b,const char* why){if(!b){std::cerr<<why<<'\n';std::exit(1);}}
static std::uint32_t d(unsigned op,unsigned rt,unsigned ra,unsigned imm){return op<<26|rt<<21|ra<<16|(imm&65535);}
static std::uint32_t x(unsigned rt,unsigned ra,unsigned rb,unsigned xo){return 31u<<26|rt<<21|ra<<16|rb<<11|xo<<1;}
static std::uint32_t m(unsigned op,unsigned rs,unsigned ra,unsigned sh,unsigned mb,unsigned me,unsigned rc=0){return op<<26|rs<<21|ra<<16|sh<<11|mb<<6|me<<1|rc;}
static abi::GuestCall run(std::uint32_t instruction,abi::GuestCall state, bool valid=true, int expected_byte=-1, unsigned byte_offset=0){
    std::array<std::uint8_t,4> bytes{};for(unsigned i=0;i<4;++i)bytes[i]=std::uint8_t(instruction>>(24-i*8));
    machine::AddressSpace memory;ModuleRegistry registry;
    ModuleManifest manifest{"test","test",0x1000,0x1000,4,{{0x1000,4,0x60000020}},{},{}};
    check(launcher::load_verified_module(memory,registry,manifest,bytes)==launcher::LoadResult::loaded,"map instruction");
    std::array<std::uint8_t,16> data{0x81,0x23,0x45,0x67,0x89,0xab,0xcd,0xef};
    check(memory.map(0x2000,data,true),"map data");
    state.pc=0x1000;auto before=state;
    auto r=bootstrap_ppc(manifest,memory,state,0xf000,1);
    if(valid)check(r.stop==BootstrapStop::budget&&r.retired==1,"instruction retired");
    else check(r.stop==BootstrapStop::unsupported_instruction&&r.retired==0&&state==before,"invalid form mutated state");
    if(expected_byte>=0){std::array<std::uint8_t,16> actual{};check(memory.read(0x2000,actual),"read store result");data[byte_offset]=static_cast<std::uint8_t>(expected_byte);check(actual==data,"store byte and guards");}
    return state;
}
int main(){
    abi::GuestCall s;s.gpr[4]=0xffffffffffffffffull;s.xer=0x80000000;
    auto r=run(d(12,3,4,1),s);check(r.gpr[3]==0&&r.xer==0xa0000000,"addic carry and SO");
    s.gpr[4]=2;s.xer=0;
    r=run(d(8,3,4,1),s);check(r.gpr[3]==~0ull&&!(r.xer&0x20000000),"subfic borrow");
    s.gpr[4]=2;s.gpr[5]=2;s.xer=0x20000000;
    r=run(x(3,4,5,136),s);check(r.gpr[3]==0&&(r.xer&0x20000000),"subfe carry");
    s.xer=0;r=run(x(3,4,5,136),s);check(r.gpr[3]==~0ull&&!(r.xer&0x20000000),"subfe no carry");
    s.gpr[4]=0x1234567880000001ull;s.gpr[3]=0xfeedfaceffffffffull;
    r=run(m(21,4,3,0,31,29),s);check(r.gpr[3]==0x8000000180000001ull,"64-bit wrapped mask");
    r=run(m(20,4,3,0,31,31),s);check(r.gpr[3]==s.gpr[3],"insert bit");
    s.gpr[3]=0xfeedfacefffffffeull;r=run(m(20,4,3,0,31,31),s);check(r.gpr[3]==0xfeedfaceffffffffull,"insert preserves high bits");
    s.gpr[4]=0x2000;r=run(d(58,3,4,2),s);check(r.gpr[3]==0xffffffff81234567ull,"lwa sign extend");
    r=run(d(58,3,4,1),s);check(r.gpr[3]==0x8123456789abcdefull&&r.gpr[4]==0x2000,"ldu");
    run(d(58,4,4,1),s,false);
    s.lr=0x3457;s.cr=0x20000000;
    r=run(0x4dc20020,s);check(r.pc==0x3454,"hinted beqlr taken");
    s.cr=0;r=run(0x4dc20020,s);check(r.pc==0x1004,"hinted beqlr not taken");
    s.cr=0x20000000;r=run(0x40e20008,s);check(r.pc==0x1004,"hinted bne not taken");
    s.cr=0;r=run(0x40e20008,s);check(r.pc==0x1008,"hinted bne taken");
    auto before=s;r=run(x(0,0,4,278),s);before.pc=0x1004;check(r==before,"cache hint is nonmutating");
    s.gpr[4]=5;s.gpr[5]=3;s.xer=0x20000000;
    r=run(x(3,4,5,40),s);check(r.gpr[3]==~std::uint64_t{1}&&r.xer==s.xer,"subf preserves carry");
    s.gpr[4]=0x80000003u;s.xer=0;
    r=run(x(4,3,1,824),s);check(r.gpr[3]==0xffffffffc0000001ull&&(r.xer&0x20000000),"srawi sign and carry");
    s.gpr[4]=~0ull;s.xer=0x20000000;
    r=run(x(3,4,0,202),s);check(r.gpr[3]==0&&(r.xer&0x20000000),"addze");
    s.gpr[4]=0x2000;s.gpr[5]=4;
    r=run(x(3,4,5,23),s);check(r.gpr[3]==0x89abcdefu,"indexed load");
    s.gpr[3]=0x12345678;r=run(x(3,4,5,151),s);check(r.gpr[3]==s.gpr[3],"indexed store");
    s.gpr[3]=0x12345678abcdef00ull;s.gpr[4]=0x12345678abcdef01ull;
    s.xer=0x80000000;s.cr=0x23456789;
    r=run(0x7c692278,s);check(r.gpr[9]==1&&r.cr==s.cr&&r.xer==s.xer,"original kernel xor");
    r=run(x(3,9,4,316)|1,s);check(r.gpr[9]==1&&r.cr==0x53456789&&r.xer==s.xer,"xor. records result and SO");
    s.gpr[4]=0x8000000000000020ull;
    r=run(0x7086001f,s);check(r.gpr[6]==0&&r.cr==0x33456789&&r.xer==s.xer,"original kernel andi.");
    s.gpr[4]=0x80000000ffff001full;
    r=run(0x7086001f,s);check(r.gpr[6]==31&&r.cr==0x53456789,"andi. zero-extended immediate");
    r=run(d(29,4,6,0xffff),s);check(r.gpr[6]==0xffff0000u&&r.cr==0x53456789,"andis.");
    r=run(d(26,4,6,0xffff),s);check(r.gpr[6]==(s.gpr[4]^0xffffu)&&r.cr==s.cr,"xori");
    r=run(d(27,4,6,0xffff),s);check(r.gpr[6]==(s.gpr[4]^0xffff0000u)&&r.cr==s.cr,"xoris");
    r=run(x(3,9,4,28)|1,s);check(r.gpr[9]==(s.gpr[3]&s.gpr[4])&&r.cr==0x53456789,"and. result");
    s.gpr[3]=0x0123456789abcdefull;s.cr=0x23456789;s.xer=0x80000000;
    r=run(0x7c6a18f8,s);check(r.gpr[10]==~s.gpr[3]&&r.cr==s.cr,"original kernel nor");
    r=run(x(3,10,3,124)|1,s);check(r.gpr[10]==~s.gpr[3]&&r.cr==0x93456789,"nor. CR0 and SO");
    s.gpr[10]=0x1234;s.gpr[11]=0x2000;s.gpr[29]=2;
    r=run(0x7d4beb2e,s);check(r.gpr[10]==s.gpr[10]&&r.gpr[11]==s.gpr[11],"original indexed halfword store");
    s.gpr[4]=0x2000;s.gpr[11]=0x2000;
    r=run(0x8ce40001,s);check(r.gpr[7]==0x23&&r.gpr[4]==0x2001,"original lbzu loads unsigned byte and updates base");
    run(d(35,4,4,1),s,false);
    run(d(35,7,0,1),s,false);
    s.gpr[4]=1;s.gpr[11]=0x2000;
    r=run(0x7d0b20ae,s);check(r.gpr[8]==0x23&&r.gpr[11]==s.gpr[11],"original lbzx zero extends and preserves base");
    s.gpr[3]=0x2000;s.gpr[7]=0x123456ab;
    r=run(0x9ce30001,s,true,0xab,1);check(r.gpr[3]==0x2001&&r.gpr[7]==s.gpr[7]&&r.cr==s.cr&&r.xer==s.xer,"original stbu updates base after byte store");
    r=run(d(39,7,3,0),s,true,0xab,0);check(r.gpr[3]==0x2000,"stbu zero displacement");
    s.gpr[3]=0x2002;r=run(d(39,7,3,0xffff),s,true,0xab,1);check(r.gpr[3]==0x2001,"stbu negative displacement");
    r=run(d(39,3,3,1),s,true,0x02,3);check(r.gpr[3]==0x2003,"stbu source aliases base, stores old value");
    run(d(39,7,0,1),s,false);
    {
        const std::array<std::uint8_t,4> code{0x44,0,0,2};
        machine::AddressSpace memory;ModuleRegistry registry;
        ModuleManifest manifest{"syscall","test",0x1000,0x1000,4,{{0x1000,4,0x60000020}},{},{}};
        check(launcher::load_verified_module(memory,registry,manifest,code)==launcher::LoadResult::loaded,"map sc");
        abi::GuestCall state{};state.pc=0x1000;state.gpr[0]=13;state.gpr[3]=0x68;
        const auto before=state;const auto result=bootstrap_ppc(manifest,memory,state,0xf000,1);
        check(result.stop==BootstrapStop::system_call&&result.address==0x1000&&result.retired==0&&state==before,"sc stops without fabricated return or CPU mutation");
        check(result.trace.size()==1&&result.trace[0].word==0x44000002,"sc trace");
    }
    std::cout<<"PPC carry, wrap masks, insert, DS loads, hinted branches and cache-hint regressions passed\n";
}
