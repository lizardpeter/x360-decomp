#pragma once
// Opt-in diagnostic boot using the original native XAM and dashboard entries.
#include <rex/app/title_app.h>
#include <rex/kernel/function_dispatcher.h>
#include <rex/kernel/object/kernel_thread.h>
#include <rex/kernel/object/event_object.h>
#include <rex/gpu/graphics_system.h>
#include <rex/filesystem/file_system.h>
#include <rex/path_settings.h>
#include <filesystem>
#include <atomic>
#include <iostream>
#include <iomanip>
#include <cstdio>
#include <sstream>
#include <random>
#include <string>
#include <rex/kernel/guest_memory.h>
#include <rex/chrono.h>
#include <rex/ppc/context.h>
#include <rex/kernel/module.h>
#include <stdexcept>
#include "metro_preflight_bindings.hpp"
#include "metro_retail_bindings.hpp"
#include "metro_kernel_variables.hpp"
#include "metro_titles.hpp"
#include "metro_shader_seeds.hpp"
#include <rex/platform/dynlib.h>
#include "metro_bootanim_mapping.hpp"
#include <rex/kernel/thread_registry.h>
#include <chrono>
#include <cstdlib>
#include <string_view>
#include <fstream>
#include <thread>
#include <vector>

namespace metro_boot {
// Status lines are written whole. The Live join thread reports while the boot thread does, and
// operator<< pieces from two threads interleaved into "METRO_BOOT pass dashboard_entryMETRO_LIVE
// guide_ready=" (run 49401854581), a line the capture never matched. Each MetroLine buffers one
// statement and writes it with a single stdio call, which holds the stream's lock.
struct MetroLine {
    std::ostringstream text;
    template <typename T> MetroLine& operator<<(const T& value) { text << value; return *this; }
    MetroLine& operator<<(std::ostream& (*manipulator)(std::ostream&)) {
        text << manipulator;
        return *this;
    }
    MetroLine& operator<<(std::ios_base& (*manipulator)(std::ios_base&)) {
        text << manipulator;
        return *this;
    }
    ~MetroLine() {
        const std::string line = text.str();
        std::fwrite(line.data(), 1, line.size(), stdout);
        std::fflush(stdout);
    }
};
inline constexpr char kXamPath[] = "game:\\xam.xex";

// LoadFromFile stores the canonical filesystem path rather than the input
// alias. GetModule resolves the alias through Stat before searching the user
// registry; user_only keeps the hosted kernel XAM out of this lookup.
inline auto find_retail_xam(rex::kernel::IModuleRegistry& registry) {
    return registry.GetModule(kXamPath, true);
}


// Keep the writable dashboard cache separate from the verified read-only
// firmware tree. Use the SDK's existing symbolic-link routing rather than
// changing mount precedence or enabling writes to the original title.
inline bool mount_writable_area(rex::kernel::TitleRuntime& title, const char* folder,
                                const char* device, const char* alias) {
    namespace fs = std::filesystem;
    namespace vfs = rex::filesystem;
    const auto user_root = REX_PATHS().user_root.Get();
    if (user_root.empty()) return false;
    std::error_code ec;
    const auto input = fs::weakly_canonical(title.GetTitlePaths().game_root.Get(), ec);
    if (ec || input.empty()) return false;
    const auto cache = fs::weakly_canonical(user_root / "metro-17559" / folder, ec);
    if (ec || cache.empty()) return false;
    auto contains = [](const fs::path& parent, const fs::path& child) {
        auto p=parent.begin(), c=child.begin();
        for (; p!=parent.end(); ++p,++c)
            if (c==child.end() || *p!=*c) return false;
        return true;
    };
    if (contains(input,cache) || contains(cache,input)) return false;
    fs::create_directories(cache,ec);
    if (ec || !fs::is_directory(cache,ec) || ec) return false;
    auto& mounts=title.GetFileSystem();
    if (!mounts.Mount({device, vfs::ProviderType::kHostDirectory,
                       cache, vfs::MountFlags::kWritable, {}})) return false;
    if (!mounts.Link(alias,device)) return false;
    return bool(mounts.Stat(alias));
}

inline bool mount_hdd_cache(rex::kernel::TitleRuntime& title) {
    return mount_writable_area(title,"hdd-cache","\\Device\\MetroHddCache",
                               "\\Device\\Harddisk0\\Partition1\\Cache") &&
           bool(title.GetFileSystem().Stat("game:\\Cache"));
}

inline bool mount_dashboard_user(rex::kernel::TitleRuntime& title) {
    // Per-installation dashboard state: no invented theme or vision files.
    return mount_writable_area(title,"dashboard-user","\\Device\\MetroDashUser","DASHUSER:");
}

inline bool mount_local_profiles(rex::kernel::TitleRuntime& title) {
    // Expose only the isolated per-installation Content tree; never mount
    // a source profile or the firmware directory writable. The same tree
    // supports later original profile creation on a fresh installation.
    return mount_writable_area(title,"profile-storage/Content","\\Device\\MetroProfileContent",
                               "\\Device\\Harddisk0\\Partition1\\Content");
}

inline bool mount_offline_device_auth(rex::kernel::TitleRuntime& title) {
    // Original XAM requires this endpoint to open during initialization.
    // The hosted endpoint has no console identity, key vault, credentials,
    // authentication capability or network transport. Every operation fails
    // with an unsupported status. No account or key check is overridden.
    auto& fs=title.GetFileSystem();
    return bool(fs.Mount({"\\Device\\DeviceAuth",rex::filesystem::ProviderType::kOfflineEndpoint,
                          {},rex::filesystem::MountFlags::kNone,{}}));
}

inline bool mount_flash(rex::kernel::TitleRuntime& title) {
    auto& fs = title.GetFileSystem();
    const auto root = title.GetTitlePaths().game_root.Get() / "flash";
    // Diagnostic mount from the verified PIRS flash-member names.
    // Never expose arbitrary host files or make the original resources writable.
    if (!fs.Mount({"\\Device\\Flash", rex::filesystem::ProviderType::kHostDirectory,
                   root, rex::filesystem::MountFlags::kNone, {}}))
        return false;
    if (!fs.Link("flash:", "\\Device\\Flash"))
        return false;
    // XAM loads fonts before dashboard entry. Publish the same alias the
    // dashboard later creates, backed by the verified read-only flash tree.
    if (!fs.Mount({"\\SystemRoot", rex::filesystem::ProviderType::kHostDirectory,
                   root, rex::filesystem::MountFlags::kNone, {}}))
        return false;
    if (!fs.Link("media:", "\\SystemRoot"))
        return false;
    return bool(fs.Stat("flash:\\dash.xex")) &&
           bool(fs.Stat("flash:\\xam.xex")) &&
           bool(fs.Stat("flash:\\shrdres.xzp")) &&
           bool(fs.Stat("\\SystemRoot\\shrdres.xzp")) &&
           bool(fs.Stat("\\SystemRoot\\SegoeXbox-Light.xtt")) &&
           bool(fs.Stat("media:\\XenonJKLatin.xtt")) &&
           // The update's font patches in patch slot 1 (BldrFlags 0x1000).
           bool(fs.Stat("media:\\XenonCLatin.xttp1")) &&
           bool(fs.Stat("media:\\XenonJKLatin.xttp1"));
}


// Bind only an exact recorded retail import to a verified mapped target.
// The read-only import page is restored after a normal loader relocation.
// Unexpected values or missing metadata fail closed, never fabricated.
inline bool verify_live_binding(rex::kernel::TitleRuntime& title,
                                const rex::kernel::XEXModule& dash,
                                const rex::kernel::XEXModule& xam,
                                const Binding& binding, bool data) {
    std::size_t matches = 0;
    for (const auto& library : dash.GetImportLibraries()) {
        if (library.name != "xam" || library.file_name != "xam.xex") continue;
        for (const auto& item : library.imports) {
            if (item.ordinal == binding.ordinal &&
                item.value_address == binding.value_slot &&
                item.thunk_address == binding.thunk) ++matches;
        }
    }
    const auto export_address = xam.GetExportAddress(binding.ordinal);
    auto& memory = title.GetGuestMemory();
    const auto current = memory.Load<rex::be_u32>(binding.value_slot);
    const auto expected = data ? binding.target : binding.thunk;
    MetroLine{} << "METRO_BINDING ordinal=0x" << std::hex << binding.ordinal
              << " slot=0x" << binding.value_slot
              << " expected=0x" << expected
              << " actual=0x" << (current ? static_cast<rex::u32>(*current) : 0u)
              << " export=0x" << export_address
              << std::dec << " readable=" << static_cast<bool>(current)
              << " records=" << matches << " data=" << data << std::endl;
    if (!current) {
        MetroLine{} << "METRO_BINDING read_error " << current.error().GetDescription()
                  << std::endl;
        return false;
    }
    if (matches != 1 || export_address != binding.target) return false;
    if (data) {
        if (xam.IsExecutableAddress(binding.target) ||
            !memory.GetWritableSpan(binding.target, sizeof(rex::u32))) return false;
    } else {
        if (!xam.IsExecutableAddress(binding.target) ||
            !title.FindFunction(binding.thunk) ||
            !title.FindFunction(binding.target)) return false;
    }
    const rex::u32 old = *current;
    if (old == expected) return true;
    // The hosted loader can leave verified imports unbound (observed zero in
    // the live 17559 preflight). Relocate that state as well as an original
    // descriptor or the SDK's exact missing-variable marker. This is after
    // validating the unique import metadata, exact retail export and mapped
    // function/data target above; never accept a conflicting nonzero pointer.
    const bool unbound = old == 0;
    const bool raw_record = (old & 0xFF00FFFFu) == binding.ordinal;
    const bool data_marker = data &&
        old == (0xD000BEEFu | (static_cast<rex::u32>(binding.ordinal) & 0xFFFu) << 16);
    if (!unbound && !raw_record && !data_marker) return false;
    MetroLine{} << "METRO_BINDING pending_relocation ordinal=0x" << std::hex
              << binding.ordinal << " old=0x" << old
              << " target=0x" << expected << std::dec << std::endl;
    const bool writable = bool(memory.GetWritableSpan(binding.value_slot, sizeof(rex::u32)));
    if (!writable && !memory.Protect(binding.value_slot, sizeof(rex::u32),
                                    rex::kernel::GuestProtect::kReadWrite)) return false;
    const auto stored = memory.Store(binding.value_slot, rex::be_u32(expected));
    const bool restored = writable ||
        bool(memory.Protect(binding.value_slot, sizeof(rex::u32),
                            rex::kernel::GuestProtect::kReadOnly));
    if (!stored || !restored) return false;
    const auto reread = memory.Load<rex::be_u32>(binding.value_slot);
    if (!reread || static_cast<rex::u32>(*reread) != expected) return false;
    MetroLine{} << "METRO_BINDING relocated ordinal=0x" << std::hex << binding.ordinal
              << std::dec << std::endl;
    return true;
}

// Validate the entire routing plan before invoking either original module.
// The five-entry baseline did not prove that the rest of the dashboard calls
// shared the same XAM instance. Report every missing mapping, not only the first.
inline bool verify_retail_routes(rex::kernel::TitleRuntime& title,
                                 const rex::kernel::XEXModule& dash,
                                 const rex::kernel::XEXModule& xam) {
    std::size_t passed=0, missing_thunk=0, missing_target=0, failed_binding=0;
    for (const auto& binding : kRetailFunctionBindings) {
        const bool thunk = bool(title.FindFunction(binding.thunk));
        const bool target = bool(title.FindFunction(binding.target));
        if (!thunk || !target) {
            missing_thunk += !thunk;
            missing_target += !target;
            MetroLine{} << "METRO_RETAIL_MISSING ordinal=0x" << std::hex << binding.ordinal
                      << " thunk=0x" << binding.thunk << " target=0x" << binding.target
                      << std::dec << " thunk_mapped=" << thunk << " target_mapped=" << target << std::endl;
            continue;
        }
        if (verify_live_binding(title, dash, xam, binding, false)) ++passed;
        else ++failed_binding;
    }
    MetroLine{} << "METRO_RETAIL_ROUTES passed=" << passed << " expected="
              << kRetailFunctionBindings.size() << " missing_thunk=" << missing_thunk
              << " missing_target=" << missing_target << " failed_binding=" << failed_binding << std::endl;
    return passed == kRetailFunctionBindings.size();
}

// The same check for a title that runs in the dashboard's place. Its imports were matched to the
// original XAM's exports when its code was generated; here every one has to be mapped.
inline bool verify_title_routes(rex::kernel::TitleRuntime& title,
                                const rex::kernel::XEXModule& image,
                                const rex::kernel::XEXModule& xam, std::size_t expected) {
    std::size_t passed=0, seen=0;
    for (const auto& library : image.GetImportLibraries()) {
        if (library.name!="xam") continue;
        for (const auto& item : library.imports) {
            ++seen;
            const Binding binding{static_cast<std::uint16_t>(item.ordinal),item.thunk_address,
                xam.GetExportAddress(static_cast<rex::u16>(item.ordinal)),item.value_address};
            if (binding.thunk && binding.target &&
                verify_live_binding(title,image,xam,binding,false)) ++passed;
        }
    }
    MetroLine{}<<"METRO_TITLE_ROUTES passed="<<passed<<" seen="<<seen
             <<" expected="<<expected<<std::endl;
    return passed==seen && passed==expected;
}

// Observe all original kernel data imports. Only a verified target can be
// relocated; no missing variable is supplied a fabricated value.
inline bool verify_kernel_variables(rex::kernel::TitleRuntime& title,
                                    const rex::kernel::XEXModule& image,
                                    std::span<const KernelVariableBinding> bindings,
                                    const char* module) {
    const auto kernel=title.GetModuleRegistry().FindKernelModule("xboxkrnl");
    if (!kernel) return false;
    auto object=title.GetObjectTable().Get<rex::kernel::ModuleObject>(*kernel);
    if (!object) return false;
    auto& memory=title.GetGuestMemory();
    std::size_t passed=0, unknown=0, failures=0;
    for (const auto& binding:bindings) {
        std::size_t matches=0;
        for(const auto& library:image.GetImportLibraries()) {
            if(library.name!="xboxkrnl")continue;
            for(const auto& item:library.imports)
                if(item.ordinal==binding.ordinal && item.value_address==binding.slot &&
                    !item.thunk_address)++matches;
        }
        const auto target=object->GetVariable(binding.ordinal);
        auto actual=memory.Load<rex::be_u32>(binding.slot);
        const rex::u32 value=actual?static_cast<rex::u32>(*actual):0u;
        const rex::u32 marker=0xD000BEEFu | (static_cast<rex::u32>(binding.ordinal)<<16);
        const bool unresolved_value=actual && (!value || value==marker || (value&0xFF00FFFFu)==binding.ordinal);
        const bool verified=matches==1 && target && actual && bool(memory.Load<rex::be_u32>(target));
        if(verified && value!=target && unresolved_value) {
            const bool writable=bool(memory.GetWritableSpan(binding.slot,sizeof(rex::u32)));
            if(writable || memory.Protect(binding.slot,sizeof(rex::u32),rex::kernel::GuestProtect::kReadWrite)){
                const auto stored=memory.Store(binding.slot,rex::be_u32(target));
                const bool restored=writable || bool(memory.Protect(binding.slot,sizeof(rex::u32),rex::kernel::GuestProtect::kReadOnly));
                if(stored&&restored)actual=memory.Load<rex::be_u32>(binding.slot);
                else actual=memory.Load<rex::be_u32>(binding.slot); // still fail below if conflicting
                if(!stored||!restored){++failures;continue;}
            }
        }
        const bool valid=verified && actual && static_cast<rex::u32>(*actual)==target;
        // The original base-version value is not known. Keep its missing
        // state explicit, rather than treating it as a successful binding.
        const bool unresolved=matches==1 && !target && binding.ordinal==0x157 && unresolved_value;
        MetroLine{}<<"METRO_KERNEL_VAR module="<<module<<" ordinal=0x"<<std::hex<<binding.ordinal
                 <<" slot=0x"<<binding.slot<<" target=0x"<<target
                 <<" actual=0x"<<(actual?static_cast<rex::u32>(*actual):0u)<<std::dec
                 <<" records="<<matches<<" state="<<(valid?"mapped":unresolved?"unknown_base_version":"invalid")
                 <<std::endl;
        if(valid)++passed;else if(unresolved)++unknown;else ++failures;
    }
    MetroLine{}<<"METRO_KERNEL_VARS module="<<module<<" mapped="<<passed
             <<" unresolved="<<unknown<<" invalid="<<failures<<" expected="<<bindings.size()<<std::endl;
    return failures==0 && passed+unknown==bindings.size();
}

// Explicit capability experiment. This is a hosted kernel variable, not an
// alteration of the retail XAM image or its privilege/Guide-disabled checks.
inline bool guide_hardware_experiment(rex::kernel::TitleRuntime& title) {
    const char* setting=std::getenv("X360_METRO_GUIDE_UI");
    if (!setting || std::string_view(setting)=="0") return true;
    if (std::string_view(setting)!="1") return false;
    const auto kernel=title.GetModuleRegistry().FindKernelModule("xboxkrnl");
    if (!kernel) return false;
    auto object=title.GetObjectTable().Get<rex::kernel::ModuleObject>(*kernel);
    if (!object) return false;
    auto& memory=title.GetGuestMemory();
    const auto target=object->GetVariable(0x156);
    const auto slot=memory.Load<rex::be_u32>(0x815F0480u);
    if (!target || !slot || static_cast<rex::u32>(*slot)!=target) return false;
    const auto before=memory.Load<rex::be_u32>(target);
    if (!before || static_cast<rex::u32>(*before)!=0x20u) return false;
    if (!memory.Store(target,rex::be_u32(0x220u))) return false;
    const auto after=memory.Load<rex::be_u32>(target);
    if (!after || static_cast<rex::u32>(*after)!=0x220u) return false;
    MetroLine{}<<"METRO_GUIDE_HW original=0x20 hosted=0x220 diagnostic=1"<<std::endl;
    return true;
}

// Exercise the original four-instruction, stackless XAM leaf on the actual
// native DLL, not a synthetic function or an OS mapping-only test.
inline bool prepare_hosted_heap_flag(rex::kernel::TitleRuntime& title) {
    const auto leaf=title.FindFunction(0x8168AF28u);
    if (!leaf || !title.PrepareHostedXamHeapFlag()) return false;
    PPCContext ctx{};
    ctx.r3.u64=0xFFFFFFFFu;
    (*leaf)(ctx,title.GetMembase().GetBase());
    if (ctx.r3.u32!=0) return false;
    MetroLine{}<<"METRO_HOSTED_HEAP_FLAG native_original_leaf=8168AF28 result=0"<<std::endl;
    return true;
}

struct EntryBinding {
    PPCFunc* dashboard{};
    rex::kernel::FunctionDispatcher* dispatcher{};
    std::uint32_t xam_handle{};
    std::uint32_t intro_handle{};
    PPCFunc* intro_control{};
    const MetroTitle* title{};  // null for the dashboard
};
inline EntryBinding entry;
inline std::atomic<bool> attached{false};
inline std::atomic<bool> intro_entered{false},intro_returned{false};
// 0 not requested, 1 dispatched, 2 original control returned, 3 failed,
// 4 original animation returned before control could be claimed.
inline std::atomic<unsigned> intro_control_state{0};
inline std::unique_ptr<rex::platform::Event> intro_control_completion;
inline void finish_intro_control(unsigned state) {
    intro_control_state.store(state,std::memory_order_release);
    if (intro_control_completion) intro_control_completion->Set();
}

// Argument 0 arms flag B. Original 9800EA10 then checks its own
// phase and animation conditions before setting flag A and exiting.
// This hosted event-driven policy is not yet a recovered kernel caller.
inline void intro_control(PPCContext& ctx,rex::u8* base) {
    auto* thread=rex::kernel::KernelThread::GetCallingThread();
    if (!thread || !entry.intro_control || ctx.r3.u32!=0) {
        MetroLine{}<<"METRO_INTRO fail control_binding"<<std::endl;
        finish_intro_control(3);
        if (thread)thread->Exit(1);
        return;
    }
    auto& mem=thread->GetRuntime().GetGuestMemory();
    const auto before=mem.Load<rex::u8>(metro_intro::kControlFlagB);
    entry.intro_control(ctx,base);
    const auto after=mem.Load<rex::u8>(metro_intro::kControlFlagB);
    if (!before || !after || *after!=1) {
        MetroLine{}<<"METRO_INTRO fail original_control_flag"<<std::endl;
        finish_intro_control(3);
        thread->Exit(1);
        return;
    }
    MetroLine{}<<"METRO_INTRO pass control_return argument=0 flag_b="
             <<unsigned(*after)<<std::endl;
    finish_intro_control(2);
    ctx.r3.u64=0;
}

// Live account provisioning (X360_METRO_LIVE_ACCOUNT): a host stand-in for the sign-up and
// recovery UI. That UI ends in two original XAM calls, which run here on the dashboard's main
// guest thread before its entry: XamProfileCreate (export 0x230, the call createprofile makes:
// flags 1, a zero device selecting the default, no XUID, the account record with only the
// gamertag, zeroed settings) and XamProfileSaveAccountInfo (0x239) with the Live account the
// project's Live service issued (services/live/accounts.py). XAM writes, obfuscates and signs the
// profile itself. The offline XUID is kept in <user root>/live-profile so a later boot reuses it.
namespace live_account {
// Set when the sign-in below has ended, whatever it answered.
inline std::atomic<bool> join_ended{false};
inline constexpr rex::u32 kProfileCreate=0x816DC468, kGetCreationStatus=0x816D78A0,
    kCreateEnumerator=0x816DB860, kEnumerate=0x816D7860, kSaveAccountInfo=0x816DAFC8,
    kLoadAccountInfo=0x816DB020, kUserLogon=0x8199C630,
    kSetUserPresetWindowsLiveCreds=0x816DD1F0, kSaveWindowsLiveCreds=0x816DEF78, kGuideReady=0x81AAC264, kWriteGamerTile=0x81670E08,
    kAvatarGetMetadataLocalUser=0x81674950, kAvatarGetMetadataRandom=0x81675258, kShowAvatarMiniCreatorUI=0x816C45F8;
// What XamAvatarGetMetadataLocalUser answers for a member who has not chosen an avatar (816DFE3C
// asks the same question for the sign-in screen), and XamShow...UI's while other system UI is up.
inline constexpr rex::u32 kNoAvatar=0x80990001, kUiBusy=5;
// XamProfileGetCreationStatus answers E_PENDING until the creation task ends, then frees it.
inline constexpr rex::u32 kInfoSize=0x17C, kPending=0x8000000A;
// XamProfileEnumerate's record: the offline XUID, the account information at 8 and the device at
// 0x184 (816D7950 stores it there).
inline constexpr rex::u32 kItemDevice=8+kInfoSize, kItemSize=kItemDevice+4;

inline std::string hex(const rex::u8* p,size_t n){
    static const char d[]="0123456789ABCDEF";std::string s;
    for(size_t i=0;i<n;++i){s+=d[p[i]>>4];s+=d[p[i]&15];}
    return s;
}

inline bool provision(rex::kernel::KernelThread* thread, const char* path) {
    namespace fs=std::filesystem;
    auto fail=[](const char* why){MetroLine{}<<"METRO_LIVE fail "<<why<<std::endl;return false;};
    std::ifstream in(path,std::ios::binary);
    std::vector<rex::u8> record((std::istreambuf_iterator<char>(in)),std::istreambuf_iterator<char>());
    if(record.size()!=kInfoSize)return fail("account_record_size");
    auto& runtime=thread->GetRuntime();
    auto& memory=runtime.GetGuestMemory();
    auto block=memory.Allocate(0x2000,16,rex::kernel::GuestProtect::kReadWrite,
                               rex::kernel::GuestHeap::kSystem);
    if(!block)return fail("guest_allocation");
    const rex::u32 b=*block, info=b, device=b+0x180, handle=b+0x1A0, xuid_out=b+0x1A8,
        enum_handle=b+0x1B0, item=b+0x1000, settings=b+0x200, loaded=b+0xC00;
    rex::u8* host=reinterpret_cast<rex::u8*>(memory.GetWritableSpan(b,0x2000)->data());
    std::fill(host,host+0x2000,rex::u8{0});
    auto call=[&](rex::u32 fn,std::initializer_list<rex::u64> list){
        std::vector<rex::u64> args(list);
        return static_cast<rex::u32>(entry.dispatcher->Execute(thread->GetThreadState(),fn,
                                                               args.data(),args.size()));
    };
    auto be64=[](const rex::u8* p){rex::u64 v=0;for(int i=0;i<8;++i)v=v<<8|p[i];return v;};
    auto be32=[](const rex::u8* p){return rex::u32(p[0])<<24|rex::u32(p[1])<<16|rex::u32(p[2])<<8|p[3];};
    const fs::path marker=REX_PATHS().user_root.Get()/"live-profile";
    rex::u64 xuid=0;
    if(std::ifstream saved(marker);saved){std::string t;saved>>t;xuid=std::stoull(t,nullptr,16);}
    const bool new_profile=!xuid;
    if(!xuid){
        // A new account record carries only the gamertag; XAM sets its flags.
        std::copy(record.begin()+0x08,record.begin()+0x28,host+0x08);
        const auto created=call(kProfileCreate,{1,device,0,info,settings,0,0,handle});
        MetroLine{}<<"METRO_LIVE profile_create result=0x"<<std::hex<<created<<std::dec<<std::endl;
        if(created!=0)return fail("profile_create");
        rex::u32 status=kPending;
        for(int i=0;i<600 && status==kPending;++i){
            status=call(kGetCreationStatus,{be32(host+0x1A0),xuid_out});
            if(status==kPending)std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        MetroLine{}<<"METRO_LIVE profile_creation_status=0x"<<std::hex<<status<<std::dec<<std::endl;
        if(status!=0)return fail("profile_creation");
        xuid=be64(host+0x1A8);
        std::ofstream(marker)<<std::hex<<xuid<<std::endl;
    }
    MetroLine{}<<"METRO_LIVE profile_xuid="<<std::hex<<xuid<<std::dec<<std::endl;
    // The profile's device comes from the original profile enumeration.
    if(call(kCreateEnumerator,{0,enum_handle})!=0)return fail("profile_enumerator");
    rex::u32 device_id=0;
    for(int i=0;i<16;++i){
        std::fill(host+0x1000,host+0x1000+kItemSize,rex::u8{0});
        const auto r=call(kEnumerate,{be32(host+0x1B0),0,item,0});
        if(r!=0)break;
        MetroLine{}<<"METRO_LIVE profile_item="<<hex(host+0x1000,0x28)
                 <<" device=0x"<<std::hex<<be32(host+0x1000+kItemDevice)<<std::dec<<std::endl;
        if(be64(host+0x1000)==xuid)device_id=be32(host+0x1000+kItemDevice);
    }
    rex::kernel::CloseOwned(runtime.GetObjectTable(),be32(host+0x1B0));
    MetroLine{}<<"METRO_LIVE profile_device=0x"<<std::hex<<device_id<<std::dec<<std::endl;
    if(!device_id)return fail("profile_not_enumerated");
    const auto read=call(kLoadAccountInfo,{device_id,xuid,loaded});
    MetroLine{}<<"METRO_LIVE load_account_info=0x"<<std::hex<<read<<" flags=0x"<<be32(host+0xC00)
             <<std::dec<<std::endl;
    if(read!=0)return fail("load_account_info");
    // Keep the console's own flag bits and add the Live account.
    const rex::u32 flags=be32(host+0xC00)|be32(record.data());
    std::copy(record.begin(),record.end(),host+0xC00);
    host[0xC00]=rex::u8(flags>>24);host[0xC01]=rex::u8(flags>>16);
    host[0xC02]=rex::u8(flags>>8);host[0xC03]=rex::u8(flags);
    const auto saved=call(kSaveAccountInfo,{device_id,xuid,loaded});
    MetroLine{}<<"METRO_LIVE save_account_info=0x"<<std::hex<<saved<<std::dec<<std::endl;
    if(saved!=0)return fail("save_account_info");
    MetroLine{}<<"METRO_LIVE pass account_saved online_xuid="<<hex(record.data()+0x28,8)<<std::endl;
    // Joining Xbox Live ends with the member signing in with their Windows Live ID once
    // (accountcore's SetWindowsLiveCreds and LogOnUser): the profile is signed in, XAM is given the
    // member's credentials for that user (XamSetUserPresetWindowsLiveCreds, export 0x70B) and the
    // user is signed in to Live, after which the Live ID client keeps its own tokens. XamUserLogonEx
    // takes a preset only from the entry of a user already signed in (8199E8E8), so the steps are:
    // sign in locally (8199C630, flags 0x120420, as signin.xex does for a profile without Live),
    // preset slot 0, sign in to Live (flags 0x1A0424: signin.xex's 0x120424 for a Live profile, as the title's).
    // Like the sign-up UI it stands in for, this runs once the dashboard is up (run 49094213712
    // showed a sign-in made before the dashboard's entry failing), on its own guest thread.
    // The account record holds the member name at 0x78 and the password at 0xEA.
    {
        auto ascii=[&](size_t at,size_t max){std::string t;
            for(size_t i=at;i<at+max && record[i];++i)t+=char(record[i]);return t;};
        const std::string member=ascii(0x78,114), password=ascii(0xEA,32);
        if(member.empty()||password.empty()||member.size()>=0x72||password.size()>=0x11)
            return fail("windows_live_id");
        const rex::u64 online=be64(record.data()+0x28);
        auto worker=std::make_unique<rex::kernel::KernelThread>(runtime,0,0,
            [&runtime,xuid,online,member,password,new_profile]() -> int {
                struct Ended { ~Ended(){join_ended.store(true,std::memory_order_release);} } ended;
                auto* self=rex::kernel::KernelThread::GetCallingThread();
                auto& guest=runtime.GetGuestMemory();
                auto area=guest.Allocate(0x1000,16,rex::kernel::GuestProtect::kReadWrite,
                                         rex::kernel::GuestHeap::kSystem);
                if(!self||!area){MetroLine{}<<"METRO_LIVE fail join_thread"<<std::endl;return 1;}
                const rex::u32 a=*area;
                rex::u8* h=reinterpret_cast<rex::u8*>(guest.GetWritableSpan(a,0x1000)->data());
                std::fill(h,h+0x1000,rex::u8{0});
                auto run=[&](rex::u32 fn,std::initializer_list<rex::u64> list){
                    std::vector<rex::u64> args(list);
                    return static_cast<rex::u32>(entry.dispatcher->Execute(self->GetThreadState(),
                        fn,args.data(),args.size()));
                };
                bool ready=false;
                for(int i=0;i<600 && !ready;++i){
                    const auto word=guest.Load<rex::be_u32>(kGuideReady);
                    ready=word && static_cast<rex::u32>(*word)!=0;
                    if(!ready)rex::kernel::KernelThread::SleepFor(std::chrono::milliseconds(500));
                }
                MetroLine{}<<"METRO_LIVE guide_ready="<<ready<<std::endl;
                if(!ready)return 1;
                // At once: the profile must know its account before the member can choose it in "sign in
                // or out", or the Guide asks for the account's email and password.
                for(int i=0;i<8;++i)h[i]=rex::u8(xuid>>(56-8*i));  // users[0], the rest 0
                auto put=[&](rex::u32 at,const std::string& t){
                    for(size_t i=0;i<=t.size();++i){const rex::u16 c=i<t.size()?rex::u8(t[i]):0;
                        h[at+2*i]=rex::u8(c>>8);h[at+2*i+1]=rex::u8(c);}
                };
                put(0x100,member);put(0x400,password);
                const auto local=run(kUserLogon,{a,0x120420,0});
                MetroLine{}<<"METRO_LIVE join local_signin=0x"<<std::hex<<local<<std::dec<<std::endl;
                const auto preset=run(kSetUserPresetWindowsLiveCreds,{0,online,a+0x100,a+0x400});
                MetroLine{}<<"METRO_LIVE join preset_windows_live_id="<<member<<" result=0x"
                         <<std::hex<<preset<<std::dec<<std::endl;
                // 0x80000 marks the running title's own sign-in, as XAM's title loader starts it for
                // every title (XamUserStartAutoSignin, 816DD308, flags 0x80004 and more). Only a
                // sign-in with it sets the event at 81A83018 when it ends (8199E0E4), and XAM hands
                // out no member's token, so My Pins and search send nothing, until that event is set
                // (TokenRequest::GetTitleSignInStatus, 816C0140; walk run 51075953745).
                const auto live=run(kUserLogon,{a,0x1A0424,0});
                MetroLine{}<<"METRO_LIVE join live_signin=0x"<<std::hex<<live<<std::dec<<std::endl;
                // The original join (export 0x4FD, 816DFCC8) then marks the profile to remember the
                // sign-in (XamProfileSaveWindowsLiveCredentials, export 0x23C: user, remember). It
                // writes only a mark (816DEE00): the password itself is not kept, later sign-ins use
                // the refresh token.
                if(live==0){
                    const auto kept=run(kSaveWindowsLiveCreds,{0,1,0});
                    MetroLine{}<<"METRO_LIVE join keep_windows_live_id=0x"<<std::hex<<kept<<std::dec<<std::endl;
                }
                // createprofile follows XamProfileCreate with the new profile's gamer picture
                // (90104A68): XamWriteGamerTile (export 0x2F0) for the signed-in creating user
                // (here user 0, once signed in), the dashboard's title FFFE07D1 and the picture
                // the sign-up flow holds. Unless one was picked, that is the default it drew at
                // 90107FC8: n = RtlRandom % 12, picture 0x00020001+n, small picture 0x00010001+n
                // (90109F98), one of the twelve dashboard pictures.
                if(new_profile){
                    const rex::u32 n=std::random_device{}()%12;
                    const auto tile=run(kWriteGamerTile,{0,0xFFFE07D1u,0x00020001u+n,0x00010001u+n,0,0});
                    MetroLine{}<<"METRO_LIVE gamer_tile picture=0x"<<std::hex<<(0x00020001u+n)
                             <<" result=0x"<<tile<<std::dec<<std::endl;
                }
                // For tools/collect_avatars.py: avatars made by the original XamAvatarGetMetadataRandom
                // (body type, count, XAVATAR_METADATA[count]), printed for the service's own members.
                if(std::getenv("X360_METRO_AVATARS")){
                    constexpr rex::u32 kEach=8,kSize=1000;
                    auto made=guest.Allocate(kEach*kSize,16,rex::kernel::GuestProtect::kReadWrite,
                                             rex::kernel::GuestHeap::kSystem);
                    for(rex::u32 body=1;made && body<=2;++body){
                        const auto result=run(kAvatarGetMetadataRandom,{body,kEach,*made,0});
                        MetroLine{}<<"METRO_AVATAR body="<<body<<" result=0x"<<std::hex<<result<<std::dec<<std::endl;
                        if(result!=0)continue;
                        const auto* bytes=reinterpret_cast<const rex::u8*>(
                            guest.GetWritableSpan(*made,kEach*kSize)->data());
                        for(rex::u32 n=0;n<kEach;++n)
                            MetroLine{}<<"METRO_AVATAR body="<<body<<" metadata="<<hex(bytes+n*kSize,kSize)<<std::endl;
                    }
                    if(made)(void)guest.Free(*made);
                }
                // createprofile's next step (901066C4) is the avatar chooser, XamShowAvatarMiniCreatorUI
                // (user, 1), and the sign-in screen opens it for any member without an avatar. A
                // member signed in here passed neither, and showed as a grey figure. After a 1 the
                // chooser goes on to createprofile's offline summary (90104C24); this one is 0.
                if(live==0){
                    rex::u32 has=run(kAvatarGetMetadataLocalUser,{0,a+0x800,0}), shown=kUiBusy;
                    MetroLine{}<<"METRO_LIVE avatar metadata=0x"<<std::hex<<has<<std::dec<<std::endl;
                    for(int i=0;i<600 && has==kNoAvatar && shown==kUiBusy;++i){
                        rex::kernel::KernelThread::SleepFor(std::chrono::seconds(2));
                        shown=run(kShowAvatarMiniCreatorUI,{0,0});
                    }
                    if(has==kNoAvatar)
                        MetroLine{}<<"METRO_LIVE avatar chooser=0x"<<std::hex<<shown<<std::dec<<std::endl;
                }
                (void)guest.Free(a);
                return 0;
            },0,true);
        if(!runtime.GetThreadRegistry().Launch(std::move(worker)))return fail("join_thread");
    }
    (void)memory.Free(b);
    return true;
}
}  // namespace live_account

// XAM's title loader (CXamTitleLoader, at 0x81A9F850). A launch counts itself at +0x2D8; 8169E120
// then stores what to start at +0x350 and sets the event at +0x320 for the loader's own thread, which
// this host does not run: it starts the title itself. A title that cannot start becomes a request for
// the dashboard (816A0700). Those with code in this program (metro_titles.hpp) get a type 2 request,
// which names the title (its ID at 8) as on a console. The host ends either way and
// tools/metro_live.py starts it again, with the title in <user root>/next-title or the dashboard.
namespace title_loader {
inline constexpr rex::u32 kObject=0x81A9F850,kSequence=0x2D8,kRequested=0x320,kParameters=0x350;
inline constexpr int kRestartDashboard=77,kStartTitle=78;
inline constexpr rex::u32 kLaunchTitle=2,kLaunchDataMax=0x3FC,kSetLaunchData=0x8169F4A8;
inline const char* next_title_file(){return "next-title";}
inline rex::u32 word(rex::kernel::TitleRuntime& runtime,rex::u32 address) {
    const auto value=runtime.GetGuestMemory().Load<rex::be_u32>(address);
    return value?static_cast<rex::u32>(*value):0;
}
inline rex::u32 sequence(rex::kernel::TitleRuntime& runtime) {
    const auto loader=word(runtime,kObject);
    return loader?word(runtime,loader+kSequence):0;
}
inline bool requested(rex::kernel::TitleRuntime& runtime,rex::u32 started) {
    const auto loader=word(runtime,kObject);
    if (!loader || word(runtime,loader+kSequence)==started) return false;
    rex::kernel::Pinned<rex::kernel::EventObject> event(
        runtime.GetObjectTable().GetByAddress(loader+kRequested));
    rex::u32 signaled=0;
    if (event) event->Query(nullptr,&signaled);
    if (!signaled) return false;
    MetroLine{}<<"METRO_TITLE_LOADER request type="<<word(runtime,loader+kParameters)
             <<" title="<<std::hex<<word(runtime,loader+kParameters+8)<<std::dec
             <<" reason="<<word(runtime,loader+kParameters+0x34)<<std::endl;
    return true;
}
// Leave the requested title and what the running one set with XamLoaderSetLaunchData (the loader's
// object at +4: the size at 8, the data at 0xC) for the next start. Returns the exit code.
inline int hand_over(rex::kernel::TitleRuntime& runtime) {
    const auto loader=word(runtime,kObject);
    const auto id=word(runtime,loader+kParameters+8);
    if (word(runtime,loader+kParameters)!=kLaunchTitle) return kRestartDashboard;
    for (const auto& title:kMetroTitles) {
        if (title.id!=id) continue;
        const auto data=word(runtime,loader+4), size=data?word(runtime,data+8):0;
        const auto bytes=runtime.GetGuestMemory().GetReadOnlySpan(
            data?word(runtime,data+0xC):0,size && size<=kLaunchDataMax?size:1);
        std::ofstream out(REX_PATHS().user_root.Get()/next_title_file(),std::ios::trunc);
        out<<title.file<<"\n";
        if (bytes && size && size<=kLaunchDataMax)
            out<<live_account::hex(reinterpret_cast<const rex::u8*>(bytes->data()),size);
        out<<std::endl;
        return out?kStartTitle:kRestartDashboard;
    }
    return kRestartDashboard;
}
// In the new title: give the original XAM the launch data back, on the title's own thread.
inline bool restore_launch_data(rex::kernel::KernelThread* thread,const char* digits) {
    std::vector<rex::u8> data;
    for (const char* p=digits; p[0] && p[1]; p+=2)
        data.push_back(static_cast<rex::u8>(std::stoul(std::string(p,2),nullptr,16)));
    if (data.empty() || data.size()>kLaunchDataMax) return data.empty();
    auto& memory=thread->GetRuntime().GetGuestMemory();
    const auto block=memory.Allocate(0x400,16,rex::kernel::GuestProtect::kReadWrite,
                                     rex::kernel::GuestHeap::kSystem);
    if (!block) return false;
    std::memcpy(memory.GetWritableSpan(*block,0x400)->data(),data.data(),data.size());
    rex::u64 args[]={*block,data.size()};
    const auto result=static_cast<rex::u32>(
        entry.dispatcher->Execute(thread->GetThreadState(),kSetLaunchData,args,2));
    (void)memory.Free(*block);
    MetroLine{}<<"METRO_TITLE launch_data bytes="<<data.size()<<" result="<<result<<std::endl;
    return result==0;
}
}  // namespace title_loader

inline void startup(PPCContext& ctx, rex::u8* base) {
    auto* thread = rex::kernel::KernelThread::GetCallingThread();
    if (!thread || !thread->IsMainThread() || !entry.dashboard ||
        !entry.dispatcher || !entry.xam_handle)
        throw std::runtime_error("missing Metro guest startup binding");
    MetroLine{} << "METRO_BOOT pass guest_thread" << std::endl;
    if (entry.intro_handle) {
        // Execute saves and restores the caller's full guest register context.
        // Original animation and dashboard use the SAME runtime and graphics
        // device. Keep the entryless module mapped until normal runtime unload.
        rex::u64 args[]={entry.intro_handle,0};
        intro_entered.store(true,std::memory_order_release);
        MetroLine{}<<"METRO_INTRO original_entry flags=0"<<std::endl;
        // A test machine that draws in software takes over 100 ms a frame, and the original
        // animation does not advance for one that long: it would never end. Such a run may slow
        // the guest's clock while the animation plays. Nothing else sets this.
        const char* slow=std::getenv("X360_METRO_INTRO_CLOCK");
        const double rate=slow?std::atof(slow):0.0;
        const bool slowed=rate>=0.1 && rate<1.0;
        if (slowed) {
            rex::Clock::SetGuestTimeScalar(rate);
            MetroLine{}<<"METRO_INTRO guest_clock_rate "<<rate<<std::endl;
        }
        const auto result=entry.dispatcher->Execute(thread->GetThreadState(),
            metro_intro::kStart,args,2);
        if (slowed) rex::Clock::SetGuestTimeScalar(1.0);
        intro_returned.store(true,std::memory_order_release);
        MetroLine{}<<"METRO_INTRO original_return result=0x"<<std::hex<<result<<std::dec<<std::endl;
        // Join the actual control publication, not a timed sleep loop.
        // A naturally completed original run need not have a control task.
        unsigned idle=0;
        intro_control_state.compare_exchange_strong(idle,4,std::memory_order_acq_rel);
        unsigned state=intro_control_state.load(std::memory_order_acquire);
        if (state==1) {
            // Use the kernel's interruptible object wait: closing the window
            // can stop this guest thread even if the control task is cancelled.
            const auto wait=thread->GetRuntime().GetThreadRegistry().GetObjectWaiter().WaitHostObject(
                intro_control_completion.get(),std::chrono::milliseconds::max());
            state=intro_control_state.load(std::memory_order_acquire);
            if (wait!=rex::platform::WaitResult::kSuccess || state!=2) state=3;
        }
        if (result!=0 || state==3) {
            MetroLine{}<<"METRO_INTRO fail original_completion"<<std::endl;
            thread->Exit(1);
        }
        MetroLine{}<<"METRO_INTRO pass original_completion"<<std::endl;
    }
    // XAM is a system DLL. Its original initializer explicitly chooses
    // a different heap for system and title threads. Run attach with the
    // actual system KPROCESS/TLS, not a forced return from a kernel export.
    MetroLine{} << "METRO_BOOT xam_attach_begin" << std::endl;
    auto attached_xam=thread->GetRuntime().AttachHostedSystemModule(kXamEntry,entry.xam_handle);
    if (!attached_xam) {
        MetroLine{} << "METRO_BOOT fail system_attach " << attached_xam.error().GetDescription() << std::endl;
        thread->Exit(1);
    }
    const auto result=attached_xam->entry_result;
    auto& memory=thread->GetRuntime().GetGuestMemory();
    auto object=memory.Load<rex::be_u32>(0x81A9F850);
    MetroLine{} << "METRO_BOOT system_object=0x" << std::hex
              << (object ? static_cast<rex::u32>(*object) : 0u)
              << " readable=" << static_cast<bool>(object) << std::dec << std::endl;
    MetroLine{} << "METRO_BOOT xam_attach_result=0x" << std::hex << result << std::dec << std::endl;
    if (static_cast<std::uint32_t>(result) == 0 || result == 0xDEADBABE) {
        MetroLine{} << "METRO_BOOT fail xam_attach" << std::endl;
        thread->Exit(1);
    }
    const auto bound_pads=attached_xam->bound_pads;
    MetroLine{} << "METRO_BOOT hosted_pads=" << bound_pads << std::endl;
    const char* launch = std::getenv("X360_METRO_GUIDE_LAUNCH");
    if (launch && std::string_view(launch) == "1") {
        MetroLine{} << "METRO_GUIDE_LAUNCH begin" << std::endl;
        auto handshake = thread->GetRuntime().RunHostedXamLaunchHandshake();
        if (!handshake) {
            MetroLine{} << "METRO_GUIDE_LAUNCH fail " << handshake.error().GetDescription() << std::endl;
            thread->Exit(1);
        }
        const auto ready = memory.Load<rex::be_u32>(0x81AAC264);
        MetroLine{} << "METRO_GUIDE_LAUNCH complete ready="
                  << (ready && static_cast<rex::u32>(*ready) != 0) << std::endl;
    }
    if (const char* account=std::getenv("X360_METRO_LIVE_ACCOUNT"); account && *account) {
        if (!live_account::provision(thread,account)) thread->Exit(1);
    }
    if (entry.title) {
        // On a console the member stays signed in while titles change. Here the title starts with
        // a new XAM, so it waits for the same member's sign-in above.
        if (const char* account=std::getenv("X360_METRO_LIVE_ACCOUNT"); account && *account)
            for (int i=0; i<240 && !live_account::join_ended.load(std::memory_order_acquire); ++i)
                rex::kernel::KernelThread::SleepFor(std::chrono::milliseconds(500));
        if (const char* data=std::getenv("X360_METRO_LAUNCH_DATA"))
            if (!title_loader::restore_launch_data(thread,data)) {
                MetroLine{}<<"METRO_TITLE fail launch_data"<<std::endl;
                thread->Exit(1);
            }
        MetroLine{}<<"METRO_TITLE pass entry "<<entry.title->file<<std::endl;
    }
    attached.store(true, std::memory_order_release);
    MetroLine{} << "METRO_BOOT pass xam_attach\nMETRO_BOOT pass dashboard_entry" << std::endl;
    entry.dashboard(ctx, base);
}


class App final : public rex::app::TitleApp {
public:
    App(const rex::ppc::PPCImage& image, const MetroTitle* running)
        : TitleApp("metro_boot", image), running_(running) {}
protected:
    rex::Result<void> OnTitleLaunch(rex::kernel::TitleRuntime& title) override {
        auto fail = [](const char* stage) -> rex::Result<void> {
            MetroLine{} << "METRO_BOOT fail " << stage << std::endl;
            return rex::Err(rex::ErrorCategory::kRuntime, stage);
        };
        entry = {};
        attached.store(false, std::memory_order_relaxed);
        intro_entered=false;intro_returned=false;intro_control_state=0;
        const char* option=std::getenv("X360_METRO_INTRO");
        const bool with_intro=!running_ && option && std::string_view(option)=="1";
        const rex::u32 image_base=running_?running_->base:kDashBase,
            image_size=running_?running_->size:kDashSize,
            image_entry=running_?running_->entry_point:kDashEntry;
        intro_control_completion.reset();
        if (with_intro) {
            intro_control_completion=rex::platform::Event::CreateManualResetEvent(false);
            if (!intro_control_completion) return fail("intro_completion_event");
        }
        auto& paths = title.GetTitlePaths();
        if (paths.game_root.Get().empty() || paths.entry.Get() != (running_ ? running_->entry : "dash.xex") ||
            paths.game_writable.Get()) return fail("input_settings");
        if (!mount_flash(title)) return fail("flash_mount");
        MetroLine{} << "METRO_BOOT pass flash_mount" << std::endl;
        if (!mount_hdd_cache(title)) return fail("hdd_cache_mount");
        MetroLine{} << "METRO_BOOT pass hdd_cache_mount" << std::endl;
        if (!mount_dashboard_user(title)) return fail("dashboard_user_mount");
        MetroLine{} << "METRO_BOOT pass dashboard_user_mount" << std::endl;
        if(!mount_offline_device_auth(title))return fail("offline_device_endpoint");
        MetroLine{}<<"METRO_BOOT pass offline_device_endpoint auth_available=0"<<std::endl;
        const char* profiles=std::getenv("X360_METRO_LOCAL_PROFILES");
        if(!profiles || std::string_view(profiles)!="0") {
            if(!mount_local_profiles(title))return fail("local_profile_content_mount");
            MetroLine{}<<"METRO_PROFILE content_mount=ready signin_verified=0"<<std::endl;
        }
        auto& registry = title.GetModuleRegistry();
        const auto executable = registry.GetExecutable();
        if (!executable) return fail("dashboard_handle");
        auto dash = title.GetObjectTable().Get<rex::kernel::ModuleObject>(*executable);
        auto* dx = dash ? dash->GetXEX() : nullptr;
        if (!dx || dx->GetBaseAddress() != image_base || dx->GetImageSize() != image_size ||
            dx->GetEntryPoint() != image_entry) return fail("dashboard_identity");
        if (find_retail_xam(registry)) return fail("unexpected_preloaded_xam");
        const auto loaded = registry.LoadUserModule(kXamPath, false);
        if (!loaded || !*loaded) return fail("xam_load");
        const auto user = find_retail_xam(registry);
        const auto by_name = registry.FindUserModule("xam.xex");
        if (!user || *user != *loaded || !by_name || *by_name != *loaded)
            return fail("xam_registry");
        const auto kernel = registry.FindKernelModule("xam");
        if (!kernel || *kernel == *loaded) return fail("xam_isolation");
        auto xam = title.GetObjectTable().Get<rex::kernel::ModuleObject>(*loaded);
        auto* xx = xam ? xam->GetXEX() : nullptr;
        if (!xx || xx->GetBaseAddress() != kXamBase || xx->GetImageSize() != kXamSize ||
            xx->GetEntryPoint() != kXamEntry || !xam->user.is_dll_module ||
            !xam->hmodule_ptr || !title.FindFunction(kXamEntry)) return fail("xam_identity");
        if (!verify_kernel_variables(title,*dx,running_?running_->kernel_variables:
                std::span<const KernelVariableBinding>(kDashKernelVariables),running_?running_->file:"dash") ||
            !verify_kernel_variables(title,*xx,kXamKernelVariables,"xam")) return fail("kernel_variables");
        if (!prepare_hosted_heap_flag(title)) return fail("hosted_heap_flag");
        if (!guide_hardware_experiment(title)) return fail("guide_hardware_experiment");
        if (running_) {
            if (!verify_title_routes(title, *dx, *xx, running_->xam_imports))
                return fail("title_export_mapping");
        } else {
            if (!verify_retail_routes(title, *dx, *xx)) return fail("retail_export_mapping");
            if (!verify_live_binding(title, *dx, *xx, kXamDataBinding, true))
                return fail("data_mapping");
            for (const auto& other:kMetroTitles) title.AllowTitleLaunch(other.id);
        }
        if (!title.SelectRetailXam(*loaded) ||
            title.FindGuestModule("xam.xex") != *loaded ||
            title.FindGuestModule("flash:\\xam.xex") != *loaded ||
            registry.FindKernelModule("xam") != kernel) return fail("dynamic_xam_identity");
        MetroLine{} << "METRO_BOOT pass dynamic_xam_identity" << std::endl;
        const auto original = title.FindFunction(image_entry);
        auto* dispatcher = dx->GetFunctionDispatcher();
        if (!original || !dispatcher || *original == &startup) return fail("entry_binding");
        entry = {*original, dispatcher, xam->hmodule_ptr};
        entry.title = running_;
        if (with_intro) {
            if (!metro_intro::load(title,&entry.intro_handle))return fail("intro_mapping");
            auto control=title.FindFunction(metro_intro::kControl);
            if (!control || *control==&intro_control ||
                !title.GetGuestMemory().GetWritableSpan(metro_intro::kControlFlagA,2))
                return fail("intro_control_mapping");
            entry.intro_control=*control;
            if (!dispatcher->SetFunction(metro_intro::kControl,&intro_control))
                return fail("intro_control_install");
            // Hosted diagnostic reserves the minimum tested intro stack.
            // Never alter the on-disk dashboard XEX or its actual entry.
            if (dash->user.stack_size<256u*1024u)dash->user.stack_size=256u*1024u;
            MetroLine{}<<"METRO_INTRO pass prepared diagnostic_flags=0"<<std::endl;
        }
        // The Avatar Editor has a store of its own; the list is of the dashboard's.
        if (!running_) MetroLine{}<<"METRO_BOOT shader_store "
            <<metro_shader_seeds::prepare(title,with_intro)<<std::endl;
        if (!dispatcher->SetFunction(image_entry, &startup)) return fail("entry_install");
        MetroLine{} << "METRO_BOOT pass mapped" << std::endl;
        return rex::Ok();
    }
    void OnRun() override {
        std::uint64_t dash_reported=0, intro_baseline=0, intro_reported=0, dash_baseline=0;
        bool intro_seen=false, dash_seen=false, restarting=false;
        rex::u32 launch_sequence=0;
        while (RunFrame()) {
            const auto frames = GetGraphics().GetFrameStats().frame_count;
            if (intro_entered.load(std::memory_order_acquire) &&
                !intro_returned.load(std::memory_order_acquire)) {
                if (!intro_seen) {intro_seen=true;intro_baseline=frames;}
                const auto intro_frames=frames>=intro_baseline?frames-intro_baseline:0;
                if (intro_frames>intro_reported) {
                    intro_reported=intro_frames;
                    MetroLine{}<<"METRO_INTRO frames "<<intro_frames<<std::endl;
                }
                // Observe only an existing original notification event.
                // Do not create, reset or consume a synchronization event.
                // Frame counts are telemetry, never a completion predicate.
                auto& runtime=GetTitleRuntime();
                if (intro_control_state.load(std::memory_order_acquire)==0) {
                    rex::kernel::Pinned<rex::kernel::EventObject> ready(
                        runtime.GetObjectTable().GetByAddress(metro_intro::kInitialUpdateEvent));
                    rex::u32 signaled=0;
                    if (ready && ready->manual_reset.load(std::memory_order_acquire))
                        ready->Query(nullptr,&signaled);
                    unsigned expected=0;
                    if (signaled && !intro_returned.load(std::memory_order_acquire) &&
                        intro_control_state.compare_exchange_strong(expected,1,std::memory_order_acq_rel)) {
                        MetroLine{}<<"METRO_INTRO original_initial_update_event signaled"<<std::endl;
                        auto control=runtime.GetThreadRegistry().CreateTaskThread(metro_intro::kControl,0);
                        if (!control) {
                            finish_intro_control(3);
                            MetroLine{}<<"METRO_INTRO fail control_thread_launch"<<std::endl;
                            rex::app::RequestShutdown(1);
                        } else rex::kernel::CloseOwned(runtime.GetObjectTable(),*control);
                    }
                }
            }
            if (attached.load(std::memory_order_acquire) && !dash_seen) {
                dash_seen=true;dash_baseline=frames;
                launch_sequence=title_loader::sequence(GetTitleRuntime());
                MetroLine{}<<"METRO_BOOT dashboard_frame_baseline "<<dash_baseline<<std::endl;
            }
            if (dash_seen && !restarting &&
                title_loader::requested(GetTitleRuntime(),launch_sequence)) {
                restarting=true;
                rex::app::RequestShutdown(title_loader::hand_over(GetTitleRuntime()));
            }
            if (dash_seen && frames<dash_baseline) {
                // A driver reset creates a new counter generation. Do not
                // subtract across generations or recycle the intro count.
                dash_baseline=frames;dash_reported=0;
                MetroLine{}<<"METRO_BOOT dashboard_frame_reset "<<frames<<std::endl;
            }
            if (dash_seen) {
                const auto dash_frames=frames-dash_baseline;
                // The dashboard walk holds each key for one frame, so it needs to see every one.
                static const auto every=std::getenv("X360_METRO_LOG_FRAMES")?1u:5u;
                if (dash_frames>0 && (dash_reported==0 || dash_frames>=dash_reported+every)) {
                    dash_reported=dash_frames;
                    if(entry.intro_handle)
                        MetroLine{}<<"METRO_INTRO post_handoff_frames "<<dash_frames<<std::endl;
                    MetroLine{}<<"METRO_BOOT frames "<<dash_frames<<std::endl;
                }
            }
        }
    }
    void OnTitleExit(rex::kernel::TitleExitReason reason) override {
        using Reason=rex::kernel::TitleExitReason;
        const char* category="unknown";
        switch(reason) {
            case Reason::kNormalExit: category="normal"; break;
            case Reason::kHardExit: category="hard_exit"; break;
            case Reason::kTitleDataError: category="title_data_error"; break;
            case Reason::kBugCheck: category="bugcheck"; break;
        }
        MetroLine{} << "METRO_BOOT exit_reason=" << category << std::endl;
        MetroLine{} << "METRO_BOOT guest_exit" << std::endl;
        rex::app::RequestShutdown(1);
    }
private:
    const MetroTitle* running_;
};

inline int run(const rex::CLIArgList& args) {
    // X360_METRO_TITLE starts a title in the dashboard's place. Its code is in a library of its own;
    // the modules it loads, XAM first, are the ones this program registers for the dashboard.
    rex::ppc::PPCImage image=kPPCImageConfig;
    const MetroTitle* running=nullptr;
    static rex::platform::DynamicLibrary library;
    if (const char* wanted=std::getenv("X360_METRO_TITLE"); wanted && *wanted) {
        for (const auto& title:kMetroTitles)
            if (std::string_view(wanted)==title.file) running=&title;
        using GetImage=const rex::ppc::PPCImage* (*)();
        GetImage get=nullptr;
        if (running && library.LoadNamed(running->library,rex::platform::SymbolResolution::kImmediate))
            get=reinterpret_cast<GetImage>(library.GetRawSymbol("ReXGetModuleImage"));
        const auto* found=get?get():nullptr;
        if (!found || found->image_base!=running->base || found->image_size!=running->size) {
            MetroLine{}<<"METRO_TITLE fail library "<<wanted<<std::endl;
            return 1;
        }
        image=*found;
        image.register_modules=kPPCImageConfig.register_modules;
    }
    App app(image,running);
    if (app.Init(args) && app.LaunchTitle()) app.Run();
    return app.Shutdown();
}
}
