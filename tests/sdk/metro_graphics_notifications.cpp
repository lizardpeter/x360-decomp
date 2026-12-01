
#include "kernel_fixture.h"
#include "kernel/title_state.h"
#include <rex/kernel/function_dispatcher.h>
#include <rex/kernel/object/kernel_thread.h>
#include <rex/kernel/title_runtime.h>
#include <rex/kernel/guest_memory.h>
#include <rex/kernel/types/status.h>
#include <rex/platform/file.h>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <tuple>
#include <rex/kernel/module.h>

namespace {
std::atomic<u32> metro_gfx_calls{0},metro_gfx_event{0},metro_gfx_pointer{0};
std::atomic<u32> metro_gfx_thread{0},metro_gfx_first{0},metro_gfx_last{0};
void MetroGraphicsProbe(PPCContext& ctx,u8* base) {
  metro_gfx_event=ctx.r4.u32;
  metro_gfx_pointer=ctx.r5.u32;
  auto* thread=rex::kernel::KernelThread::GetCallingThread();
  metro_gfx_thread=thread?thread->GetThreadState()->GetThreadID():0;
  metro_gfx_first=base[ctx.r5.u32];
  metro_gfx_last=base[ctx.r5.u32+(ctx.r4.u32==1?63:7)];
  metro_gfx_calls.fetch_add(1);
}
}

REX_TEST_CASE("metro_graphics_notification: original registration and synchronous 64/8 byte ABI",
              "[kernel][metro_graphics_notification]") {
  using namespace rex::kernel;
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& state=StateOf(c.GetRuntime());
    auto* dispatcher=state.GetFunctionDispatcher();
    const u32 callback=0x816CBFD8;
    REQUIRE(dispatcher->InitializeFunctionTable(0x816C0000,0x10000,0x816C0000,0x10000));
    REQUIRE(dispatcher->SetFunction(callback,&MetroGraphicsProbe));
    metro_gfx_calls=0;
    const u32 payload=c.Alloc(64);
    c.Store32(payload,0xab000000);
    c.Store32(payload+4,0x000000ef);
    c.Store32(payload+60,0x000000cd);
    // A mapped but non-retail registration must not acquire this private
    // system callback contract. The fixture explicitly selects the test scope.
    c.Kernel("VdRegisterXamGraphicsNotification",{callback});
    CHECK(state.metro_xam_graphics_callback.load()==0);
    state.retail_xam_hmodule=1;
    struct Reset { decltype(state)& value; ~Reset(){value.retail_xam_hmodule=0;value.metro_xam_graphics_callback.store(0);} } reset{state};
    c.Kernel("VdRegisterXamGraphicsNotification",{0xdeadbeec});
    CHECK(state.metro_xam_graphics_callback.load()==0);
    c.Kernel("VdRegisterXamGraphicsNotification",{callback});
    REQUIRE(state.metro_xam_graphics_callback.load()==callback);
    REQUIRE(c.Kernel("VdCallGraphicsNotificationRoutines",{1,payload})==X_STATUS_SUCCESS);
    CHECK(metro_gfx_calls.load()==1);
    CHECK(metro_gfx_event.load()==1);
    CHECK(metro_gfx_pointer.load()==payload);
    CHECK(metro_gfx_first.load()==0xab);
    CHECK(metro_gfx_last.load()==0xcd);
    CHECK(metro_gfx_thread.load()==KernelThread::GetCallingThread()->GetThreadState()->GetThreadID());
    REQUIRE(c.Kernel("VdCallGraphicsNotificationRoutines",{9,payload})==X_STATUS_SUCCESS);
    CHECK(metro_gfx_calls.load()==2);
    CHECK(metro_gfx_event.load()==9);
    CHECK(metro_gfx_last.load()==0xef);
    CHECK(c.Kernel("VdCallGraphicsNotificationRoutines",{9,0})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("VdCallGraphicsNotificationRoutines",{1,0xfffffff0})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("VdCallGraphicsNotificationRoutines",{10,payload})==X_STATUS_NOT_SUPPORTED);
    CHECK(metro_gfx_calls.load()==2);
    c.Kernel("VdRegisterXamGraphicsNotification",{0});
    CHECK(state.metro_xam_graphics_callback.load()==0);
    CHECK(c.Kernel("VdCallGraphicsNotificationRoutines",{1,payload})==X_STATUS_SUCCESS);
    CHECK(metro_gfx_calls.load()==2);
  });
}

REX_TEST_CASE("metro_graphics_notification: genuine original HUD resource XEX maps byte for byte",
              "[kernel][metro_graphics_notification][metro_hud_skin]") {
  using namespace rex::kernel;
  const char* root=std::getenv("METRO_ORIGINAL_HUD_SKIN_FIXTURES");
  REQUIRE(root);
  const std::filesystem::path source(root);
  const auto decoded=rex::platform::ReadHostFile(source/"huduiskin.decoded");
  REQUIRE(decoded);
  REQUIRE(decoded->size()==233472);
  rex::test::KernelFixture fixture([&](const std::filesystem::path& dir) {
    std::filesystem::copy_file(source/"huduiskin.xex",dir/"huduiskin.xex");
  });
  fixture.RunOnGuestThread([&](rex::test::Caller& c) {
    const auto path=c.AllocString("game:\\huduiskin.xex");
    const u32 out=c.Alloc(4),data=c.Alloc(4),size=c.Alloc(4);
    REQUIRE(c.Kernel("XexLoadImage",{path,0x40000008,0,out})==X_STATUS_SUCCESS);
    const u32 handle=c.Load32(out);
    REQUIRE(handle);
    auto& memory=c.GetRuntime().GetGuestMemory();
    const auto span=memory.GetReadOnlySpan(0x90F90000,233472);
    REQUIRE(span);
    REQUIRE(std::memcmp(span->data(),decoded->data(),decoded->size())==0);
    CHECK_FALSE(c.GetRuntime().FindFunction(0x90F90000));
    for (const auto& item : {std::tuple<const char*,u32,u32>{"skin",0x90F90000,75851},
                            {"xam",0x90FA2880,156069}}) {
      REQUIRE(c.Kernel("XexGetModuleSection",{handle,c.AllocString(std::get<0>(item)),data,size})==X_STATUS_SUCCESS);
      CHECK(c.Load32(data)==std::get<1>(item));
      CHECK(c.Load32(size)==std::get<2>(item));
      CHECK(c.Load32(c.Load32(data))==0x5855495a);
    }
    REQUIRE(c.Kernel("XexUnloadImage",{handle})==X_STATUS_SUCCESS);
    CHECK_FALSE(c.GetRuntime().GetModuleRegistry().FindUserModule("huduiskin.xex"));
  });
}

REX_TEST_CASE("metro_graphics_notification: system records follow GPU progress and wrap",
              "[kernel][metro_graphics_notification]") {
  using namespace rex::kernel;
  const char* previous = std::getenv("X360_METRO_GUIDE_LAUNCH");
  const std::optional<std::string> saved =
      previous ? std::optional<std::string>{previous} : std::nullopt;
  auto update = [](const char* value) {
#ifdef _WIN32
    return _putenv_s("X360_METRO_GUIDE_LAUNCH", value ? value : "");
#else
    return value ? setenv("X360_METRO_GUIDE_LAUNCH",value,1) : unsetenv("X360_METRO_GUIDE_LAUNCH");
#endif
  };
  struct Restore {
    decltype(update) set;
    const std::optional<std::string>& saved;
    ~Restore() { set(saved ? saved->c_str() : nullptr); }
  } restore{update,saved};
  REQUIRE(update("1")==0);
  rex::test::KernelFixture fixture;
  fixture.RunOnGuestThread([](rex::test::Caller& c) {
    auto& runtime = c.GetRuntime();
    auto& state = StateOf(runtime);
    state.retail_xam_hmodule = 1;
    struct Reset {
      decltype(state)& value;
      ~Reset() { value.retail_xam_hmodule=0; value.metro_system_buffers.Reset(); }
    } reset{state};
    const auto progress = runtime.GetGuestMemory().Allocate(4,4096,GuestProtect::kReadWrite,
                                                           GuestHeap::kPhysical);
    REQUIRE(progress);
    c.Store32(*progress,0);
    const u32 descriptor = c.Alloc(0x94), output = c.Alloc(0x98), token = c.Alloc(4);
    c.Store32(output+0x94,0xa1b2c3d4);
    c.Kernel("VdSetSystemCommandBufferGpuIdentifierAddress",{*progress});
    c.Kernel("VdGetSystemCommandBuffer",{output,token});
    CHECK(c.Load32(output)==0);
    CHECK(c.Load32(token)==3);
    CHECK(c.Kernel("VdQuerySystemCommandBuffer",{0})==0);
    c.Store32(*progress,3);
    REQUIRE(c.Kernel("VdQuerySystemCommandBuffer",{0})==1);
    for (u32 cycle=0; cycle<5; ++cycle) {
      c.Store32(descriptor,0x1000+cycle*4);
      c.Store32(descriptor+0x90,0x12340000+cycle);
      c.Kernel("VdSetSystemCommandBuffer",{descriptor});
      c.Kernel("VdGetSystemCommandBuffer",{output,token});
      CHECK(c.Load32(token)==5+cycle*2);
      CHECK(c.Load32(output)==0x1000+cycle*4);
      CHECK(c.Load32(output+0x90)==0x12340000+cycle);
      CHECK(c.Load32(output+0x94)==0xa1b2c3d4);
      c.Store32(*progress,c.Load32(token));
      CHECK(c.Kernel("VdQuerySystemCommandBuffer",{0})==1);
    }
    const u32 texture = c.Alloc(0x34);
    c.Store32(texture+0x20,0xa0100026);
    c.Store32(texture+0x30,0x12345678);
    c.Store32(descriptor+8,0xa0100000);
    c.Store32(descriptor+12,0x26);
    auto& ctx=c.GetContext();
    const auto lr=ctx.lr;
    const auto previous_r31=ctx.r31.u64;
    ctx.lr=0x81842BFC;
    ctx.r31.u64=texture;
    c.Kernel("VdSetSystemCommandBuffer",{descriptor});
    ctx.lr=lr;
    ctx.r31.u64=previous_r31;
    c.Kernel("VdGetSystemCommandBuffer",{output,token});
    {
      auto& buffers=state.metro_system_buffers;
      std::lock_guard lock(buffers.mutex);
      const auto& scanout=buffers.scanouts[buffers.read];
      REQUIRE(scanout);
      CHECK((*scanout)[1]==0xa0100026);
      CHECK((*scanout)[5]==0x12345678);
    }
    CHECK(c.Kernel("VdQuerySystemCommandBuffer",{0xfffffff0})==0);
    c.Kernel("VdSetSystemCommandBufferGpuIdentifierAddress",{0});
    CHECK(c.Kernel("VdQuerySystemCommandBuffer",{0})==0);
    REQUIRE(runtime.GetGuestMemory().Free(*progress));
  });
}
