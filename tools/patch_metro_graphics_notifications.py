#!/usr/bin/env python3
"""Deliver the original 17559 XAM graphics notifications with audited payload ABI."""
import argparse
import subprocess
from pathlib import Path
from patch_rexglue_imports import REVISION

def replace(source,old,new):
    if source.count(old)!=1 or (new and new in source):
        raise ValueError("unexpected graphics notification anchor: "+old[:100])
    return source.replace(old,new,1)

OLD="""u32 VdCallGraphicsNotificationRoutines_entry(u32 unk0,
                                             [[maybe_unused]] GuestPtrT<BufferScaling> args_ptr) {
  REX_ASSERT(unk0 == 1);

  return 0;
}"""

BODY=r"""
// Original 17559 XAM 816CE980 registers 816CBFD8. Its registration
// result is ignored; both verified callback cases overwrite or ignore r3.
// Do not guess a generic registration structure or an unobserved event ABI.
void VdRegisterXamGraphicsNotification_entry(u32 callback) {
  auto& state=kernel::GetCurrentState();
  if (!callback) {
    state.metro_xam_graphics_callback.store(0,std::memory_order_release);
    REXKRNL_INFO("METRO_GFX_NOTIFY registration cleared");
    return;
  }
  auto* dispatcher=state.GetFunctionDispatcher();
  if (!state.retail_xam_hmodule || callback!=0x816CBFD8u ||
      !dispatcher || !dispatcher->GetFunction(callback)) {
    REXKRNL_WARN("METRO_GFX_NOTIFY registration rejected callback={:08X}",callback);
    return;
  }
  state.metro_xam_graphics_callback.store(callback,std::memory_order_release);
  REXKRNL_INFO("METRO_GFX_NOTIFY registration callback={:08X}",callback);
}

u32 VdCallGraphicsNotificationRoutines_entry(u32 event,u32 payload) {
  // Six independently recovered original producers, split between XAM
  // and Metro. Event 1: four halfwords followed by 56 bytes. Event 9:
  // two DWORDs describing an original allocation (or its retirement).
  const u32 size=event==1?64u:event==9?8u:0u;
  if (!size) {
    REXKRNL_WARN("METRO_GFX_NOTIFY unsupported event={}",event);
    return X_STATUS_NOT_SUPPORTED;
  }
  auto& runtime=kernel::GetCurrent();
  auto& state=kernel::GetCurrentState();
  const u32 callback=state.metro_xam_graphics_callback.load(std::memory_order_acquire);
  // With no observer, there is nothing to deliver. In particular ordinary
  // titles using the hosted XAM retain the previous event-1 behavior.
  if (!callback) return X_STATUS_SUCCESS;
  if (!state.retail_xam_hmodule || state.IsTerminatingTitle())
    return X_STATUS_UNSUCCESSFUL;
  if (!payload || payload>UINT32_MAX-(size-1) ||
      !runtime.GetGuestMemory().GetReadOnlySpan(payload,size))
    return X_STATUS_ACCESS_VIOLATION;
  auto* thread=KernelThread::GetCallingThread();
  auto* dispatcher=state.GetFunctionDispatcher();
  if (!thread || &thread->GetRuntime()!=&runtime || !dispatcher ||
      !dispatcher->GetFunction(callback))
    return X_STATUS_UNSUCCESSFUL;
  if (state.metro_xam_graphics_callback.load(std::memory_order_acquire)!=callback)
    return X_STATUS_UNSUCCESSFUL;
  // The caller's payload is on its guest stack. Deliver synchronously and
  // do not retain the pointer, copy guessed fields or create a host UI.
  // The original registered XAM module is pinned until guest threads stop.
  // No host lock is held across guest execution. The two observed cases
  // do not consume r3 before overwriting it; use zero for this unused arg.
  u64 args[]={0,event,payload};
  REXKRNL_INFO("METRO_GFX_NOTIFY dispatch event={} bytes={} callback={:08X}",event,size,callback);
  dispatcher->Execute(thread->GetThreadState(),callback,args,3);
  REXKRNL_INFO("METRO_GFX_NOTIFY returned event={}",event);
  return X_STATUS_SUCCESS;
}
"""

SYSTEM_BUFFERS=r"""
// The three system records and their GPU progress markers are independently
// initialized from the retail driver at 80170E70. Track them per title.
bool UseMetroSystemBuffers(const TitleState& state) {
  const char* launch = std::getenv("X360_METRO_GUIDE_LAUNCH");
  return state.retail_xam_hmodule && launch && std::string_view(launch) == "1";
}

void VdGetSystemCommandBuffer_entry(MappedVoid record, MappedVoid identifier) {
  auto& state = kernel::GetCurrentState();
  auto& guest = kernel::GetCurrent().GetGuestMemory();
  auto output = guest.GetWritableSpan(record.GetGuestAddress(), 0x94);
  auto token = guest.GetWritableSpan(identifier.GetGuestAddress(), 4);
  const u32 a = record.GetGuestAddress(), b = identifier.GetGuestAddress();
  if (!a || !b || !output || !token || (u64{a}<u64{b}+4 && u64{b}<u64{a}+0x94)) return;

  if (!UseMetroSystemBuffers(state)) {
    record.Zero(0x94);
    memory::store<be_u32>(record, 0xBEEF0000);
    memory::store<be_u32>(identifier, 0xBEEF0001);
    return;
  }
  auto& buffers = state.metro_system_buffers;
  std::lock_guard lock(buffers.mutex);
  const be_u32 value{buffers.Take(output->data())};
  std::memcpy(token->data(), &value, sizeof(value));
}

void VdSetSystemCommandBuffer_entry(u32 record, u32 texture) {
  auto& state = kernel::GetCurrentState();
  if (!UseMetroSystemBuffers(state) || !record) return;
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  const auto input = memory.GetReadOnlySpan(record, 0x94);
  if (!input) return;
  // XAM 81842BF8 passes a record derived from r31's texture. Retain
  // the fetch words the original ABI leaves out of its scanout record.
  std::optional<std::array<u32,6>> scanout;
  if (texture && texture<=UINT32_MAX-0x34) {
    const auto fetch = memory.GetReadOnlySpan(texture+0x1c,24);
    if (fetch) {
      std::array<be_u32,6> words{};
      std::memcpy(words.data(),fetch->data(),fetch->size());
      std::array<be_u32,2> output{};
      std::memcpy(output.data(),input->data()+8,sizeof(output));
      const u32 address_format = words[1];
      if (output[0]!=0 && output[0]==(address_format&0xfffff000u) &&
          output[1]==(address_format&0x3fu))
        scanout = {words[0],words[1],words[2],words[3],words[4],words[5]};
    }
  }
  auto& buffers = state.metro_system_buffers;
  std::lock_guard lock(buffers.mutex);
  buffers.write = (buffers.write+1)%3;
  ++buffers.published;
  std::memcpy(buffers.records[buffers.write].data(), input->data(), input->size());
  buffers.scanouts[buffers.write] = scanout;
  buffers.markers[buffers.write] = 0;
}

void VdSetSystemCommandBufferGpuIdentifierAddress_entry(MappedVoid identifier) {
  auto& state = kernel::GetCurrentState();
  if (!UseMetroSystemBuffers(state)) return;
  const u32 address = identifier.GetGuestAddress();
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  if (address && ((address&3) || !memory.GetWritableSpan(address,4) ||
                  state.GetAddressSpace()->GetPhysicalAddress(address)==UINT32_MAX)) return;
  auto& buffers = state.metro_system_buffers;
  std::lock_guard lock(buffers.mutex);
  buffers.gpu_address = address;
  REXKRNL_INFO("METRO_SYSTEM_BUFFER progress_bound={}", address != 0);
}

u32 VdQuerySystemCommandBuffer_entry(u32 record) {
  auto& state = kernel::GetCurrentState();
  if (!UseMetroSystemBuffers(state)) return 0;
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  auto& buffers = state.metro_system_buffers;
  std::lock_guard lock(buffers.mutex);
  const u32 marker = buffers.markers[(buffers.write+1)%3];
  if (!buffers.gpu_address || !marker || !memory.GetReadOnlySpan(buffers.gpu_address,4)) return 0;
  const u32 physical = state.GetAddressSpace()->GetPhysicalAddress(buffers.gpu_address);
  if (physical==UINT32_MAX) return 0;
  const u32 complete = state.GetAddressSpace()->TranslatePhysical<const be_u32*>(physical)
                           ->Load(std::memory_order_acquire);
  if (buffers.sequence-marker < buffers.sequence-complete) return 0;
  // The render thread uses a null argument for a non-consuming availability
  // check. When an output is supplied, the retail routine takes a record.
  if (record) {
    const auto output = memory.GetWritableSpan(record,0x94);
    if (!output) return 0;
    buffers.Take(output->data());
  }
  return 1;
}
"""

SWAP_COMMANDS=r"""
  auto& state = kernel::GetCurrentState();
  if (UseMetroSystemBuffers(state)) {
    auto& memory = kernel::GetCurrent().GetGuestMemory();
    const auto record = memory.GetReadOnlySpan(system_record.GetGuestAddress(),0x94);
    const u32 identifier = system_identifier.GetGuestAddress();
    u32 progress_address = 0;
    std::optional<std::array<u32,6>> scanout;
    {
      auto& buffers = state.metro_system_buffers;
      std::lock_guard lock(buffers.mutex);
      progress_address = buffers.gpu_address;
      for (size_t i=0;i<buffers.markers.size();++i)
        if (buffers.markers[i]==identifier) scanout=buffers.scanouts[i];
    }
    if (record && system_record.GetGuestAddress() && progress_address && identifier &&
        memory.GetWritableSpan(progress_address,4)) {
      const auto physical = state.GetAddressSpace()->GetPhysicalAddress(progress_address);
      const u32 requested = state.GetAddressSpace()->GetPhysicalAddress(writeback.GetGuestAddress());
      std::array<be_u32,7> command{};
      std::memcpy(command.data(),record->data(),sizeof(command));
      const u32 list = command[0], words = command[1];
      const bool valid_list = list && !(list&3) && words && words<=0xfffffu &&
          u64{xenos::CPUToGPU(list)}+u64{words}*4<=0x20000000ull;
      if (physical != UINT32_MAX && physical == requested && (!list || valid_list)) {
        if (valid_list) {
          // The retail swap supplies the title texture in fetch slot 15
          // before executing the XAM compositor's indirect command buffer.
          dwords[offset++] = xenos::BuildPacketType0(0x485A,6);
          dwords[offset++] = (gpu_fetch.dword_0 & ~0x0000fc00u) | 0x4800u;
          dwords[offset++] = gpu_fetch.dword_1;
          dwords[offset++] = gpu_fetch.dword_2;
          dwords[offset++] = (gpu_fetch.dword_3 & ~0x00780000u) | 0x00280000u;
          dwords[offset++] = gpu_fetch.dword_4;
          dwords[offset++] = gpu_fetch.dword_5;
          dwords[offset++] = xenos::BuildPacketType3(xenos::PM4_INDIRECT_BUFFER,2);
          dwords[offset++] = list;
          dwords[offset++] = words;

          // Use the original XAM output fetch, including pitch and tiling,
          // when the record selects a distinct scanout surface.
          const u32 output_address = command[2];
          if (output_address) {
            const u32 output_physical = output_address<0x20000000u ? output_address
                : state.GetAddressSpace()->GetPhysicalAddress(output_address);
            const auto output_format = static_cast<xenos::TextureFormat>(static_cast<u32>(command[3]));
            const u32 output_width=command[5], output_height=command[6];
            if (scanout && (*scanout)[1]>>12==output_address>>12 &&
                output_physical<0x20000000u && !(output_physical&0xfffu) &&
                output_width && output_width<=8192 && output_height && output_height<=8192) {
              gpu_fetch.dword_0=(*scanout)[0];
              gpu_fetch.dword_1=(*scanout)[1];
              gpu_fetch.dword_2=(*scanout)[2];
              gpu_fetch.dword_3=(*scanout)[3];
              gpu_fetch.dword_4=(*scanout)[4];
              gpu_fetch.dword_5=(*scanout)[5];
              gpu_fetch.base_address = output_physical >> 12;
              frontbuffer_physical_address = output_physical;
              *frontbuffer_ptr = output_address;
              *texture_format_ptr = static_cast<u32>(output_format);
              *color_space_ptr = command[4];
              *width = output_width;
              *height = output_height;
              static std::atomic_bool first_surface{true};
              if (first_surface.exchange(false))
                REXKRNL_INFO("METRO_SYSTEM_BUFFER compositor scanout selected");
            } else {
              static std::atomic_bool first_mismatch{true};
              if (first_mismatch.exchange(false))
                REXKRNL_WARN("METRO_SYSTEM_BUFFER compositor scanout unavailable fetch={} format={} width={} height={}",
                             scanout.has_value(), static_cast<u32>(output_format),output_width,output_height);
            }
          }
        }
        // Retail 800C8CC8 tags this physical destination with 8-in-32
        // byte swapping. The CPU observes the identifier in big endian.
        dwords[offset++] = xenos::BuildPacketType3(xenos::PM4_EVENT_WRITE_SHD,3);
        dwords[offset++] = 3;
        dwords[offset++] = physical | static_cast<u32>(xenos::Endian::k8in32);
        dwords[offset++] = identifier;
        static std::atomic_bool first_packet{true};
        static std::atomic_bool first_list{true};
        if (first_packet.exchange(false) || (valid_list && first_list.exchange(false)))
          REXKRNL_INFO("METRO_SYSTEM_BUFFER swap identifier={} compositor={}",identifier,valid_list);
      }
    }
  }
"""

BUFFER_STATE=r"""  struct MetroSystemBuffers {
    std::mutex mutex;
    std::array<std::array<std::byte,0x94>,3> records{};
    std::array<std::optional<std::array<u32,6>>,3> scanouts{};
    std::array<u32,3> markers{1,1,1};
    u32 read = 0, write = 0, taken = 0, published = 0, sequence = 1, gpu_address = 0;

    // The caller holds mutex while taking or publishing a record.
    u32 Take(std::byte* output) {
      if (taken != published) {
        read = (read+1)%3;
        ++taken;
      }
      sequence += 2;
      markers[read] = sequence;
      std::copy(records[read].begin(), records[read].end(), output);
      return sequence;
    }

    void Reset() {
      std::lock_guard lock(mutex);
      records = {};
      scanouts = {};
      markers = {1,1,1};
      read = write = taken = published = gpu_address = 0;
      sequence = 1;
    }
  } metro_system_buffers;
"""

def corrected_video(source):
    source=replace(source,"#include <rex/kernel/title_runtime.h>",
        "#include <rex/kernel/title_runtime.h>\n#include <rex/kernel/object/kernel_thread.h>\n#include <rex/kernel/guest_memory.h>")
    source=replace(source,"REX_EXPORT_STUB(__imp__VdRegisterXamGraphicsNotification);\n","")
    source=replace(source,OLD,BODY)
    source=replace(source,"#include <atomic>","#include <atomic>\n#include <cstdlib>\n#include <cstring>")
    source=replace(source,"""void VdGetSystemCommandBuffer_entry(MappedVoid p0_ptr, MappedVoid p1_ptr) {
  p0_ptr.Zero(0x94);
  memory::store<be_u32>(p0_ptr, 0xBEEF0000);
  memory::store<be_u32>(p1_ptr, 0xBEEF0001);
}

void VdSetSystemCommandBufferGpuIdentifierAddress_entry([[maybe_unused]] MappedVoid unk) {}""",SYSTEM_BUFFERS)
    for name in ("VdSetSystemCommandBuffer","VdQuerySystemCommandBuffer"):
        source=replace(source,"REX_EXPORT_STUB(__imp__"+name+");\n","")
    source=replace(source,"REX_EXPORT(__imp__VdGetSystemCommandBuffer,",r"""REX_HOOK_RAW(__imp__VdSetSystemCommandBuffer) {
  const rex::u32 texture = static_cast<rex::u32>(ctx.lr)==0x81842BFC ? ctx.r31.u32 : 0;
  rex::kernel::xboxkrnl::VdSetSystemCommandBuffer_entry(ctx.r3.u32,texture);
}
REX_EXPORT(__imp__VdQuerySystemCommandBuffer, rex::kernel::xboxkrnl::VdQuerySystemCommandBuffer_entry)
REX_EXPORT(__imp__VdGetSystemCommandBuffer,""")
    source=replace(source,"""[[maybe_unused]] MappedVoid unk2,
                  [[maybe_unused]] MappedVoid unk3, [[maybe_unused]] MappedVoid unk4,""",
                   """MappedVoid writeback,
                  MappedVoid system_record, MappedVoid system_identifier,""")
    anchor="  auto dwords = buffer_ptr.AsArray<u32>();\n"
    source=replace(source,anchor,anchor+SWAP_COMMANDS)
    anchor="REX_EXPORT(__imp__VdCallGraphicsNotificationRoutines,"
    return replace(source,anchor,"REX_EXPORT(__imp__VdRegisterXamGraphicsNotification, rex::kernel::xboxkrnl::VdRegisterXamGraphicsNotification_entry)\n"+anchor)

def patch(sdk,tests):
    video=sdk/"src/kernel/xboxkrnl/xboxkrnl_video.cpp"
    state=sdk/"src/kernel/title_state.h"
    lifecycle=sdk/"src/kernel/title_state.cpp"
    test=sdk/"tests/unit/kernel/files_test.cpp"
    updated=corrected_video(video.read_text())
    h=replace(state.read_text(),"  u32 retail_xam_hmodule = 0;",
        "  u32 retail_xam_hmodule = 0;\n  std::atomic<u32> metro_xam_graphics_callback{0};\n"+BUFFER_STATE)
    h=replace(h,"#include <array>","#include <algorithm>\n#include <array>")
    cpp=replace(lifecycle.read_text(),"  retail_xam_hmodule = 0;\n  DetachSystems();",
        "  metro_xam_graphics_callback.store(0,std::memory_order_release);\n  metro_system_buffers.Reset();\n  retail_xam_hmodule = 0;\n  DetachSystems();")
    cpp=replace(cpp,"  ResetHostedPadBindings();",
        "  metro_xam_graphics_callback.store(0,std::memory_order_release);\n  metro_system_buffers.Reset();\n  ResetHostedPadBindings();")
    t=test.read_text()
    if "metro_graphics_notification" in t:raise ValueError("already staged graphics tests")
    for p,s in ((video,updated),(state,h),(lifecycle,cpp),(test,t+"\n"+tests.read_text())):
        p.write_text(s)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("sdk",type=Path)
    p.add_argument("--tests",type=Path,required=True)
    a=p.parse_args()
    if subprocess.check_output(["git","-C",str(a.sdk),"rev-parse","HEAD"],text=True).strip()!=REVISION:
        raise ValueError("unexpected SDK revision")
    patch(a.sdk,a.tests)
    subprocess.run(["git","-C",str(a.sdk),"diff","--check"],check=True)
if __name__=="__main__":main()
