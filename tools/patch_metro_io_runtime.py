#!/usr/bin/env python3
"""Correct native hosted file I/O contracts used by original XAM.

The earlier device-control correction only handled the first observed ATA
request. This revision handles unsupported requests as errors instead of
host assertions, validates guest result buffers, and fixes file cursor
updates when the caller supplies an explicit byte offset.
"""
import argparse
import subprocess
from pathlib import Path
from patch_rexglue_imports import REVISION
from patch_metro_device_control import NEW as ATA_BRANCH, OLD as UNKNOWN_BRANCH
from patch_metro_public_verification import corrected as patch_public_verification, native_test as public_verification_test, corrected_signature_verifier, signature_native_tests

def replace(source, old, new):
    if source.count(old)!=1 or (new and new in source):
        raise ValueError("unexpected I/O patch anchor: "+old[:80])
    return source.replace(old,new,1)

IO_HEADER = '#include <rex/kernel/title_runtime.h>'
IO_HEADER_NEW = IO_HEADER + '\n#include <rex/kernel/guest_memory.h>\n#include <cstring>\n#include <atomic>\n#include <cstdlib>\n#include <string_view>'
IO_START = '  const u32 cache_size = 0xFF000;'
IO_END = '\n}\n\n/**\n * Allocates a device structure'
IO_BODY = """  // An unavailable device endpoint is neither a disk nor an auth provider.
  // Never apply the utility-drive geometry success path to it.
  const auto endpoint_file=kernel::GetCurrent().GetObjectTable().Get<FileObject>(handle);
  if (!endpoint_file) return X_STATUS_INVALID_HANDLE;
  const auto device_info = endpoint_file->file->GetInfo();
  if (HasFlags(device_info.attributes, filesystem::FileAttributes::kDevice)) {
    // Retail 17559 queues 00474000 when the device-notification list is empty
    // (8015A320 -> 8015A1B0 -> 801593E8). A pending request has no output,
    // completion status, signal or APC until a notification is delivered.
    if (io_control_code == 0x00474000 &&
        device_info.absolute_path == R"(\\Device\\DeviceAuth)" &&
        !endpoint_file->is_synchronous && !event_handle && apc_routine) {
      if (input_buffer.GetGuestAddress() || input_buffer_len)
        return X_STATUS_INVALID_PARAMETER;
      if (output_buffer_len < sizeof(be_u32)) return X_STATUS_BUFFER_TOO_SMALL;
      auto* thread = KernelThread::GetCallingThread();
      if (!thread) return X_STATUS_INVALID_PARAMETER;
      auto& memory = kernel::GetCurrent().GetGuestMemory();
      const u32 output = output_buffer.GetGuestAddress();
      if (!output || !io_status_block || !memory.GetWritableSpan(output, sizeof(be_u32)) ||
          !memory.GetWritableSpan(io_status_block, sizeof(X_IO_STATUS_BLOCK)))
        return X_STATUS_ACCESS_VIOLATION;
      if (u64{output} < u64{io_status_block} + sizeof(X_IO_STATUS_BLOCK) &&
          u64{io_status_block} < u64{output} + sizeof(be_u32))
        return X_STATUS_INVALID_PARAMETER;
      {
        std::lock_guard lock(endpoint_file->file_lock);
        auto& pending = endpoint_file->pending_device_notifications;
        for (const auto& request : pending) {
          if (request.io_status_block == io_status_block) return X_STATUS_INVALID_PARAMETER;
        }
        // Bound allocations per open. The file owns the queue and retires it
        // at destruction. The offline endpoint has no notification producer.
        if (pending.size() >= 64) return X_STATUS_INSUFFICIENT_RESOURCES;
        pending.push_back({io_status_block, output, apc_routine, apc_context, thread->GetThreadID()});
      }
      REXKRNL_DEBUG("METRO_OFFLINE_DEVICE pending_ioctl=00474000");
      return X_STATUS_PENDING;
    }
    REXKRNL_WARN("METRO_OFFLINE_DEVICE unsupported_ioctl={:08X} input_bytes={} output_bytes={}",
                 io_control_code,input_buffer_len,output_buffer_len);
    return X_STATUS_NOT_SUPPORTED;
  }
  // Preserve the established utility-drive geometry contract. Other
  // hosted files do not expose a physical device control provider.
  constexpr u32 cache_size = 0xFF000;
  constexpr u32 kGeometry = 0x70000;
  constexpr u32 kPartition = 0x74004;
  if (io_control_code != kGeometry && io_control_code != kPartition) {
    // No physical command is forwarded, and no guest output or completion
    // is fabricated for a request that the hosted provider cannot perform.
    REXKRNL_WARN("METRO_IOCTL unsupported code=0x{:08X} input_bytes={} output_bytes={}",
                 io_control_code, input_buffer_len, output_buffer_len);
    return X_STATUS_NOT_SUPPORTED;
  }

  const u32 information = io_control_code == kGeometry
      ? sizeof(X_DISK_CACHE_GEOMETRY) : sizeof(X_DISK_CACHE_PARTITION);
  if (output_buffer_len < information) return X_STATUS_BUFFER_TOO_SMALL;
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  const u32 output_address = output_buffer.GetGuestAddress();
  if (!output_address || !memory.GetWritableSpan(output_address, information))
    return X_STATUS_ACCESS_VIOLATION;
  if (io_status_block) {
    if (!memory.GetWritableSpan(io_status_block, sizeof(X_IO_STATUS_BLOCK)))
      return X_STATUS_ACCESS_VIOLATION;
    if (u64{output_address} < u64{io_status_block} + sizeof(X_IO_STATUS_BLOCK) &&
        u64{io_status_block} < u64{output_address} + information)
      return X_STATUS_INVALID_PARAMETER;
  }
  auto event = kernel::GetCurrent().GetObjectTable().Get<EventObject>(event_handle);
  if (event_handle && !event) return X_STATUS_INVALID_HANDLE;
  if ((apc_routine & ~3u) && !KernelThread::GetCallingThread())
    return X_STATUS_INVALID_PARAMETER;

  // Checked spans are resolved before mutation. Use a local, endian-aware
  // object rather than dereferencing an unvalidated mapped guest pointer.
  if (io_control_code == kGeometry) {
    X_DISK_CACHE_GEOMETRY geometry{};
    geometry.sector_count = cache_size / 512;
    geometry.sector_size = 512;
    if (!memory.Store(output_address, geometry)) return X_STATUS_ACCESS_VIOLATION;
  } else {
    X_DISK_CACHE_PARTITION partition{};
    partition.start_offset = 0;
    partition.length = cache_size;
    if (!memory.Store(output_address, partition)) return X_STATUS_ACCESS_VIOLATION;
  }
  if (io_status_block) {
    X_IO_STATUS_BLOCK status_block{};
    status_block.status = X_STATUS_SUCCESS;
    status_block.information = information;
    if (!memory.Store(io_status_block, status_block)) return X_STATUS_ACCESS_VIOLATION;
  }
  if (event) event->Set();
  QueueCompletionAPC(apc_routine, apc_context, io_status_block, X_STATUS_SUCCESS);
  return X_STATUS_SUCCESS;"""

READ_OFFSET_OLD = "  u64 byte_offset = byte_offset_ptr ? static_cast<u64>(*byte_offset_ptr) : 0;"
READ_OFFSET_NEW = """  auto& guest_memory = kernel::GetCurrent().GetGuestMemory();
  u64 byte_offset = ~u64{0};
  if (const auto address = byte_offset_ptr.GetGuestAddress()) {
    auto value = guest_memory.Load<be_u64>(address);
    if (!value) return X_STATUS_ACCESS_VIOLATION;
    byte_offset = *value;
  }
  if (const auto address = io_status_block.GetGuestAddress();
      address && !guest_memory.GetWritableSpan(address, sizeof(X_IO_STATUS_BLOCK)))
    return X_STATUS_ACCESS_VIOLATION;"""
WRITE_START = """                      u32 buffer_length, MappedU64 byte_offset_ptr) {
  X_STATUS result = X_STATUS_SUCCESS;"""
WRITE_NEW = """                      u32 buffer_length, MappedU64 byte_offset_ptr) {
  auto& guest_memory = kernel::GetCurrent().GetGuestMemory();
  u64 byte_offset = ~u64{0};
  if (const auto address = byte_offset_ptr.GetGuestAddress()) {
    auto value = guest_memory.Load<be_u64>(address);
    if (!value) return X_STATUS_ACCESS_VIOLATION;
    byte_offset = *value;
  }
  if (const auto address = io_status_block.GetGuestAddress();
      address && !guest_memory.GetWritableSpan(address, sizeof(X_IO_STATUS_BLOCK)))
    return X_STATUS_ACCESS_VIOLATION;
  if (buffer_length && (!buffer.GetGuestAddress() ||
      !guest_memory.GetReadOnlySpan(buffer.GetGuestAddress(), buffer_length)))
    return X_STATUS_ACCESS_VIOLATION;
  X_STATUS result = X_STATUS_SUCCESS;"""
READ_CURSOR_OLD = """            if (byte_offset) {
              position_ = byte_offset;
            }
            position_ += bytes_read;"""
READ_CURSOR_NEW = """            position_ = byte_offset + bytes_read;"""
WRITE_CURSOR_OLD = "    position_ += bytes_written;"
WRITE_CURSOR_NEW = "    position_ = byte_offset + bytes_written;"
VIRTUAL_READ_OLD = """        } else {
          auto read = file->Read(
              std::span<u8>(buffer_physical_heap"""
VIRTUAL_READ_NEW = """        } else if (!buffer_physical_heap &&
                   !runtime.GetGuestMemory().GetWritableSpan(buffer_address, buffer_length)) {
          // Keep the physical coherence path intact; virtual writes must
          // also be checked instead of faulting in the hosted file provider.
          result = X_STATUS_ACCESS_VIOLATION;
        } else {
          auto read = file->Read(
              std::span<u8>(buffer_physical_heap"""

CREATE_START_OLD = """  if (!object_attrs) {
    // object_attrs is not optional, though some titles pass null.
    return X_STATUS_INVALID_PARAMETER;
  }
  if (creation_disposition > std::to_underlying(filesystem::Disposition::kOverwriteIf)) {
    return X_STATUS_INVALID_PARAMETER;
  }
  REX_ASSERT(handle_out != nullptr);

  auto object_name = kernel::GetCurrentState().GetAddressSpace()->TranslateVirtual<X_ANSI_STRING*>(
      object_attrs->name_ptr);

  auto target_path = StripDosDevicePrefix(
      kernel::TranslateAnsiPath(kernel::GetCurrentState().GetAddressSpace(), object_name));"""
CREATE_START_NEW = r"""  const u32 attributes_address = object_attrs.GetGuestAddress();
  const u32 handle_address = handle_out.GetGuestAddress();
  const u32 status_address = io_status_block.GetGuestAddress();
  if (!attributes_address || !handle_address ||
      creation_disposition > std::to_underlying(filesystem::Disposition::kOverwriteIf))
    return X_STATUS_INVALID_PARAMETER;
  auto& guest = kernel::GetCurrent().GetGuestMemory();
  if (!guest.GetWritableSpan(handle_address, sizeof(be_u32)) ||
      (status_address && !guest.GetWritableSpan(status_address, sizeof(X_IO_STATUS_BLOCK))))
    return X_STATUS_ACCESS_VIOLATION;
  if (status_address &&
      u64{handle_address} < u64{status_address} + sizeof(X_IO_STATUS_BLOCK) &&
      u64{status_address} < u64{handle_address} + sizeof(be_u32))
    return X_STATUS_INVALID_PARAMETER;
  const auto attributes = guest.Load<X_OBJECT_ATTRIBUTES>(attributes_address);
  if (!attributes) return X_STATUS_ACCESS_VIOLATION;
  std::string target_path;
  if (const auto status = CheckedAnsiPath(attributes->name_ptr, target_path);
      status != X_STATUS_SUCCESS) return status;"""
CREATE_HELPER = r"""// Read a counted guest name without translating unchecked guest pointers.
static X_STATUS CheckedAnsiPath(u32 address, std::string& path) {
  auto& guest = kernel::GetCurrent().GetGuestMemory();
  if (!address) return X_STATUS_INVALID_PARAMETER;
  auto name = guest.Load<X_ANSI_STRING>(address);
  if (!name) return X_STATUS_ACCESS_VIOLATION;
  const u16 length = name->length;
  if (length > static_cast<u16>(name->maximum_length))
    return X_STATUS_INVALID_PARAMETER;
  if (!length) return X_STATUS_OBJECT_NAME_INVALID;
  if (!name->pointer) return X_STATUS_ACCESS_VIOLATION;
  auto bytes = guest.GetReadOnlySpan(name->pointer, length);
  if (!bytes) return X_STATUS_ACCESS_VIOLATION;
  std::string copied(reinterpret_cast<const char*>(bytes->data()), bytes->size());
  if (copied.find('\0') != std::string::npos) return X_STATUS_OBJECT_NAME_INVALID;
  path = StripDosDevicePrefix(rex::string::TrimString(std::move(copied)));
  return X_STATUS_SUCCESS;
}

"""
CREATE_END_OLD = """  if (io_status_block) {
    io_status_block->status = result;
    io_status_block->information = static_cast<u32>(file_action);
  }

  *handle_out = handle;"""
CREATE_END_NEW = r"""  if (std::getenv("X360_METRO_BOOT")) {
    const auto slash=target_path.find_last_of("/\\");
    const auto name=std::string_view(target_path).substr(slash==std::string::npos?0:slash+1);
    if(name.ends_with(".xtt") || name.ends_with(".XTT") ||
       name.ends_with(".xzp") || name.ends_with(".XZP") ||
       name.ends_with(".xur") || name.ends_with(".XUR")) {
      static std::atomic_uint count{0};
      const auto n=count.fetch_add(1,std::memory_order_relaxed)+1;
      if(n<=96 || (n&(n-1))==0)
        REXKRNL_INFO("METRO_UI_OPEN name={} status={:08X} handle={:08X} count={} share={:08X} options={:08X}",
                     name,static_cast<u32>(result),handle,n,share_access,create_options);
    }
  }
  if (status_address) {
    X_IO_STATUS_BLOCK block{};
    block.status = result;
    block.information = static_cast<u32>(file_action);
    if (!guest.Store(status_address, block)) return X_STATUS_ACCESS_VIOLATION;
  }
  if (!guest.Store(handle_address, be_u32{handle})) return X_STATUS_ACCESS_VIOLATION;"""

DISMOUNT_OLD = """u32 IoDismountVolumeByFileHandle_entry(u32 handle) {
  REX_KERNEL_STUB("IoDismountVolumeByFileHandle({:#x})", static_cast<u32>(handle));
  return X_STATUS_SUCCESS;
}

u32 IoDismountVolumeByName_entry([[maybe_unused]] GuestPtrT<X_ANSI_STRING> name) {
  REX_KERNEL_STUB("IoDismountVolumeByName");
  return X_STATUS_SUCCESS;
}"""
DISMOUNT_NEW = r"""u32 IoDismountVolumeByFileHandle_entry(u32 handle) {
  const auto file = kernel::GetCurrent().GetObjectTable().Get(handle);
  if (!file) return X_STATUS_INVALID_HANDLE;
  if (file.GetType() != ObjectType::kFile) return X_STATUS_OBJECT_TYPE_MISMATCH;
  // The host-backed mount is not a console volume object. The SDK does not
  // yet track exclusive volume ownership or dismount/reopen transitions.
  REXKRNL_WARN("METRO_DISMOUNT unsupported file handle={:#x}", handle);
  return X_STATUS_NOT_SUPPORTED;
}

u32 IoDismountVolumeByName_entry(GuestPtrT<X_ANSI_STRING> name) {
  std::string path;
  if (const auto status = CheckedAnsiPath(name.GetGuestAddress(), path);
      status != X_STATUS_SUCCESS) return status;
  if (!IsValidPath(path, PathUse::kExisting)) return X_STATUS_OBJECT_NAME_INVALID;
  // Do not unmount the host's active resource tree or pretend it happened.
  auto volume = kernel::GetCurrentState().GetFileSystem()->GetVolume(path);
  if (!volume) return ToXStatus(volume.error());
  REXKRNL_WARN("METRO_DISMOUNT unsupported volume={}", path);
  return X_STATUS_NOT_SUPPORTED;
}"""

OPEN_FILE_OLD = """u32 NtOpenFile_entry(MappedU32 handle_out, u32 desired_access,
                     GuestPtrT<X_OBJECT_ATTRIBUTES> object_attrs,
                     GuestPtrT<X_IO_STATUS_BLOCK> io_status_block, u32 open_options) {
  return NtCreateFile_entry(handle_out, desired_access, object_attrs, io_status_block, nullptr, 0,
                            0, std::to_underlying(filesystem::Disposition::kOpen), open_options);
}"""
OPEN_FILE_NEW = """u32 NtOpenFile_entry(MappedU32 handle_out, u32 desired_access,
                     GuestPtrT<X_OBJECT_ATTRIBUTES> object_attrs,
                     GuestPtrT<X_IO_STATUS_BLOCK> io_status_block, u32 share_access,
                     u32 open_options) {
  // Original PPC 922186D0: r7 is share access (1), r8 is open options (0x60).
  // Losing r8 turns a synchronous regular-file request into directory flags.
  return NtCreateFile_entry(handle_out, desired_access, object_attrs, io_status_block, nullptr, 0,
                            share_access, std::to_underlying(filesystem::Disposition::kOpen), open_options);
}"""

def patch_open_file(source):
    return replace(source,OPEN_FILE_OLD,OPEN_FILE_NEW)

def patch_create_and_dismount(source):
    source=replace(source,CREATE_START_OLD,CREATE_START_NEW)
    source=replace(source,"u32 NtCreateFile_entry(",CREATE_HELPER+"u32 NtCreateFile_entry(")
    # Only the NtCreateFile body may use the validated local attributes.
    start=source.index("u32 NtCreateFile_entry(")
    end=source.index("u32 NtOpenFile_entry(",start)
    body=source[start:end]
    if body.count("object_attrs->root_directory")!=3:
        raise ValueError("unexpected root-directory argument use")
    body=body.replace("object_attrs->root_directory","attributes->root_directory")
    body=replace(body,CREATE_END_OLD,CREATE_END_NEW)
    source=source[:start]+body+source[end:]
    return replace(patch_open_file(source),DISMOUNT_OLD,DISMOUNT_NEW)

# Exact pinned SDK IO completion export bodies. Apply after the I/O
# header patch has made GuestMemory available.
IO_COMPLETION_CREATE_OLD = "u32 NtCreateIoCompletion_entry(MappedU32 handle_out, [[maybe_unused]] u32 desired_access,\n                               [[maybe_unused]] MappedVoid object_attrs,\n                               u32 num_concurrent_threads) {\n  X_HANDLE handle = 0;\n  auto& table = kernel::GetCurrent().GetObjectTable();\n  ObjectBlock block = table.AllocateObjectBlock(kIOCompletionObjectSize, ObjectType::kIOCompletion,\n                                                ObjectBlockHeap::kSystem);\n  if (!block.address) {\n    return X_STATUS_NO_MEMORY;\n  }\n  auto* queue =\n      kernel::GetCurrentState().GetAddressSpace()->TranslateVirtual<XKQueue*>(block.address);\n  queue->header.type = kDispatcherQueue;\n  queue->header.signal_state = 0;\n  queue->header.wait_list_flink = block.address + offsetof(X_DISPATCH_HEADER, wait_list_flink);\n  queue->header.wait_list_blink = queue->header.wait_list_flink;\n  queue->entry_list_head.flink_ptr = block.address + offsetof(XKQueue, entry_list_head);\n  queue->entry_list_head.blink_ptr = queue->entry_list_head.flink_ptr;\n  queue->thread_list_head.flink_ptr = block.address + offsetof(XKQueue, thread_list_head);\n  queue->thread_list_head.blink_ptr = queue->thread_list_head.flink_ptr;\n  queue->current_count = 0;\n  queue->maximum_count = num_concurrent_threads ? num_concurrent_threads : 1;\n  auto added = table.Emplace<IOCompletionObject>(AddOptions{{}, block});\n  if (added) {\n    handle = *added;\n  }\n  X_STATUS status = ToXStatus(added);\n  if (XSUCCEEDED(status) && handle_out) {\n    *handle_out = handle;\n  }\n\n  return status;\n}"
IO_COMPLETION_CREATE_NEW = "u32 NtCreateIoCompletion_entry(MappedU32 handle_out, [[maybe_unused]] u32 desired_access,\n                               [[maybe_unused]] MappedVoid object_attrs,\n                               u32 num_concurrent_threads) {\n  auto& memory=kernel::GetCurrent().GetGuestMemory();\n  const u32 output=handle_out.GetGuestAddress();\n  if (!output) return X_STATUS_INVALID_PARAMETER;\n  if (!memory.GetWritableSpan(output,sizeof(be_u32))) return X_STATUS_ACCESS_VIOLATION;\n  X_HANDLE handle = 0;\n  auto& table = kernel::GetCurrent().GetObjectTable();\n  ObjectBlock block = table.AllocateObjectBlock(kIOCompletionObjectSize, ObjectType::kIOCompletion,\n                                                ObjectBlockHeap::kSystem);\n  if (!block.address) {\n    return X_STATUS_NO_MEMORY;\n  }\n  auto* queue =\n      kernel::GetCurrentState().GetAddressSpace()->TranslateVirtual<XKQueue*>(block.address);\n  queue->header.type = kDispatcherQueue;\n  queue->header.signal_state = 0;\n  queue->header.wait_list_flink = block.address + offsetof(X_DISPATCH_HEADER, wait_list_flink);\n  queue->header.wait_list_blink = queue->header.wait_list_flink;\n  queue->entry_list_head.flink_ptr = block.address + offsetof(XKQueue, entry_list_head);\n  queue->entry_list_head.blink_ptr = queue->entry_list_head.flink_ptr;\n  queue->thread_list_head.flink_ptr = block.address + offsetof(XKQueue, thread_list_head);\n  queue->thread_list_head.blink_ptr = queue->thread_list_head.flink_ptr;\n  queue->current_count = 0;\n  queue->maximum_count = num_concurrent_threads ? num_concurrent_threads : 1;\n  auto added = table.Emplace<IOCompletionObject>(AddOptions{{}, block});\n  if (added) {\n    handle = *added;\n  }\n  X_STATUS status = ToXStatus(added);\n  if (XSUCCEEDED(status) && !memory.Store(output,be_u32{handle})) {\n    (void)table.Close(handle);\n    return X_STATUS_ACCESS_VIOLATION;\n  }\n\n  return status;\n}"
IO_COMPLETION_REMOVE_OLD = "u32 NtRemoveIoCompletion_entry(u32 handle, MappedU32 key_context, MappedU32 apc_context,\n                               GuestPtrT<X_IO_STATUS_BLOCK> io_status_block, MappedU64 timeout) {\n  X_STATUS status = X_STATUS_SUCCESS;\n\n  REX_KERNEL_LOOKUP(port, IOCompletionObject, handle);\n\n  u64 timeout_ticks =\n      timeout ? static_cast<u32>(*timeout) : static_cast<u64>(std::numeric_limits<i64>::min());\n  IONotification notification;\n  if (port->Wait(timeout_ticks, &notification)) {\n    if (key_context) {\n      *key_context = notification.key;\n    }\n    if (apc_context) {\n      *apc_context = notification.apc_context;\n    }\n\n    if (io_status_block) {\n      io_status_block->status = notification.status;\n      io_status_block->information = notification.num_bytes;\n    }\n  } else {\n    status = X_STATUS_TIMEOUT;\n  }\n\n  return status;\n}"
IO_COMPLETION_REMOVE_NEW = "u32 NtRemoveIoCompletion_entry(u32 handle, MappedU32 key_context, MappedU32 apc_context,\n                               GuestPtrT<X_IO_STATUS_BLOCK> io_status_block, MappedU64 timeout) {\n  REX_KERNEL_LOOKUP(port, IOCompletionObject, handle);\n  auto& memory=kernel::GetCurrent().GetGuestMemory();\n  const u32 key=key_context.GetGuestAddress(), context=apc_context.GetGuestAddress();\n  const u32 status=io_status_block.GetGuestAddress();\n  // Validate before waiting: an invalid output must not consume a queued\n  // notification, and timeout is an entire signed 64-bit guest interval.\n  if ((key && !memory.GetWritableSpan(key,sizeof(be_u32))) ||\n      (context && !memory.GetWritableSpan(context,sizeof(be_u32))) ||\n      (status && !memory.GetWritableSpan(status,sizeof(X_IO_STATUS_BLOCK))))\n    return X_STATUS_ACCESS_VIOLATION;\n  u64 timeout_ticks=static_cast<u64>(std::numeric_limits<i64>::min());\n  if (const u32 address=timeout.GetGuestAddress()) {\n    auto value=memory.Load<be_u64>(address);\n    if (!value) return X_STATUS_ACCESS_VIOLATION;\n    timeout_ticks=*value;\n  }\n  IONotification notification{};\n  if (!port->Wait(timeout_ticks,&notification)) return X_STATUS_TIMEOUT;\n  // The guest owns the buffers for the duration of this call. Check again\n  // at publication rather than blindly dereferencing a stale mapped view.\n  if (key && !memory.Store(key,be_u32{notification.key}))\n    return X_STATUS_ACCESS_VIOLATION;\n  if (context && !memory.Store(context,be_u32{notification.apc_context}))\n    return X_STATUS_ACCESS_VIOLATION;\n  if (status) {\n    X_IO_STATUS_BLOCK result{};\n    result.status=notification.status;\n    result.information=notification.num_bytes;\n    if (!memory.Store(status,result)) return X_STATUS_ACCESS_VIOLATION;\n  }\n  return X_STATUS_SUCCESS;\n}"

def patch_io_completion(source):
    source=replace(source,IO_COMPLETION_CREATE_OLD,IO_COMPLETION_CREATE_NEW)
    return replace(source,IO_COMPLETION_REMOVE_OLD,IO_COMPLETION_REMOVE_NEW)


# The host semaphore has a fixed maximum count. A producer must not publish
# an uncounted queue entry when that maximum is reached or Release fails.
def patch_completion_queue(header, implementation, io, file):
    header=replace(header,"#include <queue>","#include <deque>")
    header=replace(header,"std::queue<IONotification> notifications;",
                   "std::deque<IONotification> notifications;")
    header=replace(header,"/** Queues a notification and wakes one waiter. */",
                   "/** Queues a notification and wakes one waiter; false if full. */")
    header=replace(header,"REX_KERNEL_API void Queue(const IONotification& notification);",
                   "REX_KERNEL_API bool Queue(const IONotification& notification);")
    implementation=replace(implementation,
        """void IOCompletionObject::Queue(const IONotification& notification) {
  std::unique_lock<std::mutex> lock(notification_lock);

  notifications.push(notification);
  notification_semaphore->Release(1, nullptr);
}""",
        """bool IOCompletionObject::Queue(const IONotification& notification) {
  std::unique_lock<std::mutex> lock(notification_lock);
  if (notifications.size() >= kMaxNotifications) return false;
  notifications.push_back(notification);
  if (!notification_semaphore->Release(1, nullptr)) {
    notifications.pop_back();
    return false;
  }
  return true;
}""")
    implementation=replace(implementation,"notifications.pop();","notifications.pop_front();")
    io=replace(io,"  port->Queue(notification);\n  return X_STATUS_SUCCESS;",
                  "  return port->Queue(notification) ? X_STATUS_SUCCESS : X_STATUS_INSUFFICIENT_RESOURCES;")
    file=replace(file,"      pin->Queue(notification);",
                 """      if (!pin->Queue(notification))
        REXSYS_WARN("IO completion port is full; file notification not delivered");""")
    return header,implementation,io,file

def patch_io(source):
    if source.count(ATA_BRANCH)!=1:
        raise ValueError("expected prior narrow ATA correction")
    start=source.index(IO_START)
    end=source.index(IO_END,start)
    if source.find(IO_START,start+1)!=-1 or "QueueCompletionAPC" not in source[start:end]:
        raise ValueError("unexpected device-control body")
    source=source[:start]+IO_BODY+source[end:]
    source=replace(source,IO_HEADER,IO_HEADER_NEW)
    source=replace(source,READ_OFFSET_OLD,READ_OFFSET_NEW)
    source=replace(source,WRITE_START,WRITE_NEW)
    old="byte_offset_ptr ? static_cast<u64>(*byte_offset_ptr) : -1"
    # There is a third use in NtReadFileScatter. Patch its own argument
    # validation first, so no uninitialized local is introduced.
    scatter = """                            MappedU32 segment_array, u32 length, MappedU64 byte_offset_ptr) {
  X_STATUS result = X_STATUS_SUCCESS;"""
    scatter_new = """                            MappedU32 segment_array, u32 length, MappedU64 byte_offset_ptr) {
""" + READ_OFFSET_NEW + """
  X_STATUS result = X_STATUS_SUCCESS;"""
    source=replace(source,scatter,scatter_new)
    if source.count(old)!=3:raise ValueError("unexpected offset use")
    return patch_create_and_dismount(source.replace(old,"byte_offset"))

# File names only; no resource bytes, arbitrary host paths or user files.
RESOURCE_TRACE = r'''
static bool IsMetroUIResource(std::string_view name) {
  return name.ends_with(".xtt") || name.ends_with(".XTT") ||
         name.ends_with(".xzp") || name.ends_with(".XZP") ||
         name.ends_with(".xur") || name.ends_with(".XUR");
}
'''

def patch_file_information(source):
    source=replace(source,"#include <rex/kernel/title_runtime.h>",
        "#include <rex/kernel/title_runtime.h>\n#include <rex/kernel/guest_memory.h>")
    start=source.index("u32 NtQueryInformationFile_entry(")
    end=source.index("u32 GetSetFileMinimumLength(",start)
    prefix,query,suffix=source[:start],source[start:end],source[end:]
    source=replace(query,"  info_ptr.Zero(info_length);",
        """  auto& guest=kernel::GetCurrent().GetGuestMemory();
  const u32 output=info_ptr.GetGuestAddress(), iosb=io_status_block.GetGuestAddress();
  if (!output || !guest.GetWritableSpan(output,info_length) ||
      (iosb && !guest.GetWritableSpan(iosb,sizeof(X_IO_STATUS_BLOCK))))
    return X_STATUS_ACCESS_VIOLATION;
  if (iosb && u64{output}<u64{iosb}+sizeof(X_IO_STATUS_BLOCK) &&
      u64{iosb}<u64{output}+info_length)
    return X_STATUS_INVALID_PARAMETER;
  // Only the returned structure is owned by this query, not spare bytes
  // the caller may have reserved after it.
  info_ptr.Zero(minimum_length);""")
    source=replace(source,"    case XFileNetworkOpenInformation: {",
        """    case XFileBasicInformation: {
      file->file->Refresh();
      const auto entry=file->file->GetInfo();
      auto info=info_ptr.As<X_FILE_BASIC_INFORMATION*>();
      info->creation_time=entry.create_time;
      info->last_access_time=entry.access_time;
      info->last_write_time=entry.write_time;
      info->change_time=entry.write_time;
      info->attributes=std::to_underlying(entry.attributes);
      out_length=sizeof(*info);
      break;
    }
    case XFileAllocationInformation: {
      file->file->Refresh();
      auto info=info_ptr.As<X_FILE_ALLOCATION_INFORMATION*>();
      info->allocation_size=file->file->GetInfo().allocation_size;
      out_length=sizeof(*info);
      break;
    }
    case XFileNetworkOpenInformation: {""")
    return prefix+source+suffix

def patch_scatter(source):
    old="""  be_u32* segments = reinterpret_cast<be_u32*>(
      StateOf(runtime).GetAddressSpace()->TranslateVirtual(segments_address));

  u32 page_size = kPageSize4KiB;"""
    new="""  auto& guest=runtime.GetGuestMemory();
  constexpr u32 page_size=kPageSize4KiB;
  const u64 count=(u64{length}+page_size-1)/page_size;
  if (count && (!segments_address ||
      !guest.GetReadOnlySpan(segments_address,count*sizeof(be_u32)))) {
    if (out_bytes_read) *out_bytes_read=0;
    return X_STATUS_ACCESS_VIOLATION;
  }
  u32 segment_index=0;"""
    source=replace(source,old,new)
    old="""    u32 read_length = read_remain;
    u32 read_buffer = *segments;
    if (read_length > page_size) {
      read_length = page_size;
      segments++;
    }"""
    new="""    const u32 read_length=std::min(read_remain,page_size);
    const auto segment=guest.Load<be_u32>(segments_address+segment_index*sizeof(be_u32));
    if (!segment || !static_cast<u32>(*segment)) {
      result=X_STATUS_ACCESS_VIOLATION;
      break;
    }
    const u32 read_buffer=*segment;
    ++segment_index;"""
    source=replace(source,old,new)
    old="""        byte_offset ? ((byte_offset != ~u64{0} && byte_offset != ~u64{1}) ? byte_offset + read_total
                                                                          : byte_offset)
                    : -1,"""
    new="""        byte_offset==~u64{0} ? byte_offset : byte_offset+read_total,"""
    source=replace(source,old,new)
    source=replace(source,"    read_total += bytes_read;\n    read_remain -= read_length;",
        "    read_total += bytes_read;\n    if (bytes_read < read_length) break; // stop at a short read/EOF\n    read_remain -= read_length;")
    return source

def patch_file_cursor(source):
    source=replace(source,'#include <rex/kernel/title_runtime.h>',
                   '#include <rex/kernel/title_runtime.h>\n#include <rex/kernel/guest_memory.h>')
    source=replace(source,READ_CURSOR_OLD,READ_CURSOR_NEW)
    source=replace(source,WRITE_CURSOR_OLD,WRITE_CURSOR_NEW)
    return replace(source,VIRTUAL_READ_OLD,VIRTUAL_READ_NEW)

def patch_file(source):
    source=patch_file_cursor(source)
    source=replace(source,"#include <span>","#include <span>\n#include <algorithm>\n#include <atomic>\n#include <cstdlib>\n#include <string_view>")
    source=replace(source,"namespace {\n\nvoid NotifyIOCompletionPorts","namespace {\n"+RESOURCE_TRACE+"\nvoid NotifyIOCompletionPorts")
    source=replace(source,"  if (out_bytes_read) {\n    *out_bytes_read = static_cast<u32>(bytes_read);",
        """  if (std::getenv("X360_METRO_BOOT") && IsMetroUIResource(file->GetInfo().name)) {
    static std::atomic_uint count{0};
    const auto n=count.fetch_add(1,std::memory_order_relaxed)+1;
    if(n<=96 || (n & (n-1))==0)
      REXSYS_INFO("METRO_UI_FILE name={} size={} offset={} requested={} actual={} status={:08X} count={}",
                  file->GetInfo().name,file->GetInfo().size,byte_offset,buffer_length,
                  bytes_read,static_cast<u32>(result),n);
  }
  if (out_bytes_read) {
    *out_bytes_read = static_cast<u32>(bytes_read);""")
    return patch_scatter(source)

NOTIFICATION_STUB = "REX_EXPORT_STUB(__imp__DrvGetContentStorageNotification);"
NOTIFICATION_ENTRY = """namespace rex::kernel::xboxkrnl {
u32 DrvGetContentStorageNotification_entry([[maybe_unused]] u32 notification_address) {
  // Retail 17559 checks its queue before touching the caller's destination
  // and returns STATUS_NO_MORE_ENTRIES at 8012BDD8 when the queue is empty.
  // The hosted runtime has no content-device notification producer yet.
  return 0x8000001Au;
}
}  // hosted storage notification namespace
REX_EXPORT(__imp__DrvGetContentStorageNotification,
           rex::kernel::xboxkrnl::DrvGetContentStorageNotification_entry)"""

def patch_storage_notifications(source):
    return replace(source, NOTIFICATION_STUB, NOTIFICATION_ENTRY)

# Preserve explicit writable child aliases for absolute and directory-relative opens.
RELATIVE_OPEN_OLD = """  return OpenFrom(&file->GetNode(), path, options);"""
RELATIVE_OPEN_NEW = """  // Explicit child aliases (such as the Metro Content and Cache mounts)
  // must work from an existing partition directory handle as well as from
  // absolute paths. Keep ordinary same-provider relative opens unchanged.
  std::lock_guard lock(mutex_);
  auto& root_node = file->GetNode();
  const auto absolute = string::utf8_canonicalize_guest_path(
      string::utf8_join_guest_paths(root_node.GetAbsolutePath(), path));
  if (root_node.IsDirectory() && StartsWithComponents(absolute, root_node.GetAbsolutePath()) &&
      FindLink(absolute)) {
    auto resolved = ResolveMount(absolute, false);
    if (resolved && resolved->provider != &root_node.GetProvider())
      return OpenFrom(nullptr, absolute, options);
  }
  return OpenFrom(&root_node, path, options);"""
CROSS_PROVIDER_CHILD_OLD = """    if (parent && parent->HasChildVanished(*node)) {"""
CROSS_PROVIDER_CHILD_NEW = """    // A linked mount root is not a child of the underlying provider.
    // Never ask the firmware provider to detach a node owned elsewhere.
    if (parent && &parent->GetProvider() == &node->GetProvider() &&
        parent->HasChildVanished(*node)) {"""
CROSS_PROVIDER_READONLY_OLD = """  if (wants_write && ((parent && parent->IsReadOnly()) || (node && node->IsReadOnly()))) {"""
CROSS_PROVIDER_READONLY_NEW = """  if (wants_write && ((parent && (!node || &parent->GetProvider() == &node->GetProvider()) &&
                       parent->IsReadOnly()) || (node && node->IsReadOnly()))) {"""

MOUNT_ROOT_OLD = r"""  } else {
    if (!base.empty()) {
      auto resolved_parent = ResolveNode(base);
      if (!resolved_parent) {
        const bool missing = CodeOf(resolved_parent.error()) == FileSystemError::kNotFound;
        return missing ? path_not_found() : Err<Opened>(resolved_parent.error());
      }
      parent = *resolved_parent;
      if (!parent->IsDirectory()) {
        return path_not_found();
      }
    }
    if (auto resolved = ResolveNode(path)) {
      node = *resolved;
    }
  }"""
MOUNT_ROOT_NEW = r"""  } else {
    // An exact provider root is a valid open target even when its virtual
    // parent (e.g. \\Device) is not backed by a mounted filesystem.
    // ResolveMount preserves the existing first-provider and link rules.
    if (auto mount = ResolveMount(path, false); mount && mount->relative.empty()) {
      node = &mount->provider->GetRoot();
    } else {
      if (!base.empty()) {
        auto resolved_parent = ResolveNode(base);
        if (!resolved_parent) {
          const bool missing = CodeOf(resolved_parent.error()) == FileSystemError::kNotFound;
          return missing ? path_not_found() : Err<Opened>(resolved_parent.error());
        }
        parent = *resolved_parent;
        if (!parent->IsDirectory()) {
          return path_not_found();
        }
      }
      if (auto resolved = ResolveNode(path)) {
        node = *resolved;
      }
    }
  }"""

RELATIVE_RENAME_OLD = r"""  if (root) {
    parent =
        base.empty()
            ? root
            : root->GetProvider().Resolve(string::utf8_join_guest_paths(root->GetPath(), base));
  } else if (base.empty()) {"""
RELATIVE_RENAME_NEW = r"""  if (root) {
    if (!root->IsDirectory()) {
      return Err(BuildError(FileSystemError::kNotDirectory, "rename root is not a directory"));
    }
    const auto root_path = root->GetAbsolutePath();
    const auto target_parent = base.empty() ? root_path : string::utf8_canonicalize_guest_path(
        string::utf8_join_guest_paths(root_path, base));
    if (!StartsWithComponents(target_parent, root_path)) {
      return Err(BuildError(FileSystemError::kInvalidPath, "rename escapes its root directory"));
    }
    // Partition-relative Content/Cache names can resolve into an explicit
    // child provider. The source and resolved destination must still be on
    // the same actual filesystem: no cross-volume move or firmware write.
    REX_TRY(Resolved resolved, ResolveMount(target_parent));
    if (resolved.provider != &node.GetProvider()) {
      return Err(BuildError(FileSystemError::kNotSameDevice, "rename crosses a mounted volume"));
    }
    parent = resolved.provider->Resolve(resolved.relative);
  } else if (base.empty()) {"""
RELATIVE_RENAME_REJECT_OLD = r"""  if (root && &root->GetProvider() != &node.GetProvider()) {
    return Err(
        BuildError(FileSystemError::kNotSameDevice,
                   std::format("'{}' is not on the mount of '{}'", to, node.GetAbsolutePath())));
  }"""

def patch_relative_rename(source):
    source=replace(source,RELATIVE_RENAME_OLD,RELATIVE_RENAME_NEW)
    if source.count(RELATIVE_RENAME_REJECT_OLD)!=1:
        raise ValueError("unexpected relative rename provider check")
    return source.replace(RELATIVE_RENAME_REJECT_OLD,"",1)

def patch_filesystem(source):
    source=patch_relative_rename(source)
    source=replace(source,MOUNT_ROOT_OLD,MOUNT_ROOT_NEW)
    source=replace(source,RELATIVE_OPEN_OLD,RELATIVE_OPEN_NEW)
    source=replace(source,CROSS_PROVIDER_CHILD_OLD,CROSS_PROVIDER_CHILD_NEW)
    source=replace(source,CROSS_PROVIDER_READONLY_OLD,CROSS_PROVIDER_READONLY_NEW)
    # Directly nested provider roots are already resolved by absolute opens;
    # relative opens must not lose them just because they are not links.
    source=replace(source,"StartsWithComponents(absolute, root_node.GetAbsolutePath()) &&\n      FindLink(absolute))","StartsWithComponents(absolute, root_node.GetAbsolutePath()))")
    source=replace(source,"  return Opened{std::make_unique<NodeFile>(*node, access, std::move(stream)), action};",
        "  return Opened{std::make_unique<NodeFile>(*node, access, std::move(stream), ChildMountEntries(*node)), action};")
    source=replace(source,"  return std::unique_ptr<IDirectory>(std::make_unique<NodeDirectory>(*node, pattern));",
        "  return std::unique_ptr<IDirectory>(std::make_unique<NodeDirectory>(*node, pattern, ChildMountEntries(*node)));")
    return replace(source,"Result<void> FileSystem::Mount(const MountEntry& entry) {",r"""std::vector<FileStat> FileSystem::ChildMountEntries(Node& directory) const {
  std::vector<FileStat> result;
  if (!directory.IsDirectory()) return result;
  // Called under the mount-table lock. Snapshot only direct child names
  // whose current resolution really leads to a different provider.
  const auto parent = directory.GetAbsolutePath();
  auto add = [&](std::string_view candidate) {
    if (candidate.size() <= parent.size() ||
        !StartsWithComponents(candidate, parent)) return;
    const auto base = string::utf8_find_base_guest_path(candidate);
    if (!string::utf8_equal_case(base, parent)) return;
    auto resolved = ResolveMount(candidate, false);
    if (!resolved || resolved->provider == &directory.GetProvider()) return;
    std::lock_guard target_lock(resolved->provider->GetMutex());
    Node* node = resolved->provider->Resolve(resolved->relative);
    if (!node || !node->IsDirectory()) return;
    auto entry = node->GetInfo();
    entry.name = std::string(string::utf8_find_name_from_guest_path(candidate));
    if (entry.name.empty() || std::ranges::any_of(result, [&](const auto& previous) {
          return string::utf8_equal_case(previous.name, entry.name);
        })) return;
    entry.path = string::utf8_join_guest_paths(directory.GetPath(), entry.name);
    entry.absolute_path = std::string(candidate);
    result.push_back(std::move(entry));
  };
  for (const auto& link : links_) add(link.first);
  for (const auto& provider : providers_) add(provider->GetMountPath());
  return result;
}

Result<void> FileSystem::Mount(const MountEntry& entry) {""")

def patch_filesystem_header(source):
    return replace(source,"  [[nodiscard]] Result<Node*> ResolveNode(std::string_view path) const;",
                   "  [[nodiscard]] Result<Node*> ResolveNode(std::string_view path) const;\n  [[nodiscard]] std::vector<FileStat> ChildMountEntries(Node& directory) const;")

def patch_node_file_header(source):
    source=replace(source,"#include <string_view>","#include <string_view>\n#include <vector>")
    source=replace(source,"NodeFile(Node& node, Access access, std::unique_ptr<NodeStream> stream);",
        "NodeFile(Node& node, Access access, std::unique_ptr<NodeStream> stream,\n           std::vector<FileStat> child_mounts = {});")
    source=replace(source,"  std::unique_ptr<NodeStream> stream_;",
        "  std::unique_ptr<NodeStream> stream_;\n  // Mount namespace snapshot taken when this handle was opened.\n  std::vector<FileStat> child_mounts_;")
    source=replace(source,"NodeDirectory(Node& node, std::string_view pattern);",
        "NodeDirectory(Node& node, std::string_view pattern, std::vector<FileStat> child_mounts = {});")
    source=replace(source,"  void Restart() override { index_ = 0; }\n  [[nodiscard]] u64 GetPosition() const override { return index_; }",
        "  void Restart() override { index_ = mount_index_ = 0; }\n  [[nodiscard]] u64 GetPosition() const override { return index_ + mount_index_; }")
    return replace(source,"  size_t index_ = 0;",
        "  size_t index_ = 0;\n  std::vector<FileStat> child_mounts_;\n  size_t mount_index_ = 0;")

def patch_node_file(source):
    source=replace(source,"#include <format>","#include <format>\n#include <algorithm>\n#include <utility>\n#include <rex/string/text.h>")
    source=replace(source,"NodeFile::NodeFile(Node& node, Access access, std::unique_ptr<NodeStream> stream)",
        "NodeFile::NodeFile(Node& node, Access access, std::unique_ptr<NodeStream> stream,\n                   std::vector<FileStat> child_mounts)")
    source=replace(source,"      stream_(std::move(stream)) {",
        "      stream_(std::move(stream)), child_mounts_(std::move(child_mounts)) {")
    source=replace(source,"std::make_unique<NodeDirectory>(*node_, pattern)",
        "std::make_unique<NodeDirectory>(*node_, pattern, child_mounts_)")
    source=replace(source,"NodeDirectory::NodeDirectory(Node& node, std::string_view pattern)\n    : provider_(node.GetProvider().shared_from_this()), node_(&node), matcher_(pattern) {",
        "NodeDirectory::NodeDirectory(Node& node, std::string_view pattern, std::vector<FileStat> child_mounts)\n    : provider_(node.GetProvider().shared_from_this()), node_(&node), matcher_(pattern),\n      child_mounts_(std::move(child_mounts)) {")
    return replace(source, r"""  Node* child = node_->IterateChildren(matcher_, &index_);
  if (!child) {
    return std::nullopt;
  }
  return child->GetInfo();""",r"""  while (Node* child = node_->IterateChildren(matcher_, &index_)) {
    auto info = child->GetInfo();
    // A physical name hidden by a mount alias is never returned twice.
    if (!std::ranges::any_of(child_mounts_, [&](const auto& mount) {
          return string::utf8_equal_case(mount.name, info.name);
        })) return info;
  }
  while (mount_index_ < child_mounts_.size()) {
    const auto& entry = child_mounts_[mount_index_++];
    if (matcher_.Match(entry.name)) return entry;
  }
  return std::nullopt;""")

STFS_OLD = r"""u32 StfsCreateDevice_entry([[maybe_unused]] MappedVoid device_object, [[maybe_unused]] u32 flags,
                           [[maybe_unused]] MappedU32 out_device) {
  REX_KERNEL_STUB("StfsCreateDevice");
  return X_STATUS_SUCCESS;
}

u32 StfsControlDevice_entry([[maybe_unused]] MappedVoid device_object, u32 ioctl,
                            [[maybe_unused]] MappedVoid input_buffer,
                            [[maybe_unused]] u32 input_length,
                            [[maybe_unused]] MappedVoid output_buffer,
                            [[maybe_unused]] u32 output_length) {
  REX_KERNEL_STUB("StfsControlDevice({:#x})", static_cast<u32>(ioctl));
  return X_STATUS_SUCCESS;
}"""
STFS_NEW = r"""u32 StfsCreateDevice_entry(u32 request, u32 request_bytes) {
  // Three original 17559 XAM callers pass the same 88-byte in/out request.
  // +72 and +76 are outputs consumed immediately after nonnegative status.
  // Until their exact device-object ownership is reconstructed, do not
  // return success with untouched outputs or invent a host device pointer.
  if (!request || request_bytes != 88) return X_STATUS_INVALID_PARAMETER;
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  const auto input = memory.GetReadOnlySpan(request, request_bytes);
  if (!input || !memory.GetWritableSpan(request, request_bytes))
    return X_STATUS_ACCESS_VIOLATION;
  // Retail 17559 (800B04EC) checks this selector before querying the
  // volume for the backing file handle at +24.
  if (static_cast<unsigned>((*input)[80]) < 5u)
    return X_STATUS_INVALID_PARAMETER;
  return X_STATUS_NOT_SUPPORTED;
}

u32 StfsControlDevice_entry(u32 device_object, u32 ioctl) {
  // Original command values 0..5 are verified, but their buffer/device
  // lifetime contracts are incomplete. Do not dereference unknown state.
  if (!device_object || ioctl > 5) return X_STATUS_INVALID_PARAMETER;
  return X_STATUS_NOT_SUPPORTED;
}"""

def patch_stfs_contract(source):
    return replace(source, STFS_OLD, STFS_NEW)

PROFILE_MOUNT_TEST = r'''
REX_TEST_CASE_METHOD(Fixture, "Metro explicit content mount supports relative opens",
                     "[metro_profile_mount]") {
  const auto firmware = GetTemp() / "firmware";
  const auto storage = GetTemp() / "storage";
  WriteHost(firmware / "dash.xex", "original");
  WriteHost(firmware / "Content" / "shadowed.bin", "never exposed");
  WriteHost(storage / "profile" / "fixture.bin", "local");
  auto& fs = GetFileSystem();
  REQUIRE(fs.Mount({"\\Device\\Harddisk0\\Partition1", ProviderType::kHostDirectory,
                    firmware, MountFlags::kNone, {}}));
  REQUIRE(fs.Mount({"\\Device\\MetroProfileContent", ProviderType::kHostDirectory,
                    storage, MountFlags::kWritable, {}}));
  REQUIRE(fs.Link("game:", "\\Device\\Harddisk0\\Partition1"));
  REQUIRE(fs.Link("\\Device\\Harddisk0\\Partition1\\Content",
                  "\\Device\\MetroProfileContent"));
  auto partition = Open("game:");
  auto absolute = Open("game:\\Content");
  CHECK(absolute.file->GetInfo().absolute_path == "\\Device\\MetroProfileContent");
  auto content = fs.OpenRelative(*partition.file, "Content", {});
  REQUIRE(content);
  auto file = fs.OpenRelative(*content->file, "profile\\fixture.bin", {});
  REQUIRE(file);
  CHECK(ReadText(*file->file) == "local");
  auto nested = fs.OpenRelative(*partition.file, "Content\\profile\\fixture.bin", {});
  REQUIRE(nested);
  CHECK(ReadText(*nested->file) == "local");
  auto created = fs.OpenRelative(*partition.file, "Content\\profile\\new.bin",
      {.disposition = Disposition::kCreate, .access = Access::kWriteAccess});
  REQUIRE(created);
  CHECK(std::filesystem::exists(storage / "profile" / "new.bin"));
  // XAM can commit a temporary profile/cache file with a partition-relative
  // rename. The source is already in the Content mount; do not reject it
  // simply because the caller's root handle belongs to the firmware mount.
  REQUIRE(fs.Rename(*created->file, "Content\\profile\\final.bin", false, partition.file.get()));
  CHECK_FALSE(std::filesystem::exists(storage / "profile" / "new.bin"));
  CHECK(std::filesystem::exists(storage / "profile" / "final.bin"));
  CHECK_FALSE(fs.Rename(*created->file, "forbidden.bin", false, partition.file.get()));
  CHECK_FALSE(std::filesystem::exists(firmware / "forbidden.bin"));
  CHECK_FALSE(fs.Rename(*created->file, "ContentOther\\final.bin", false, partition.file.get()));
  CHECK_FALSE(std::filesystem::exists(firmware / "Content" / "profile" / "final.bin"));
  CHECK_FALSE(std::filesystem::exists(firmware / "Content" / "profile" / "new.bin"));
  CHECK_FALSE(fs.OpenRelative(*partition.file, "forbidden.bin",
      {.disposition = Disposition::kCreate, .access = Access::kWriteAccess}));
  CHECK(ReadText(*Open("game:\\dash.xex").file) == "original");
  CHECK_FALSE(fs.OpenRelative(*partition.file, "ContentOther\\fixture.bin", {}));
  // Directory enumeration must expose the actual Content alias, not just
  // make explicit opens work. Both the VFS and open-handle APIs are tested.
  auto check_listing = [](auto& listing) {
    REQUIRE(listing);
    auto entry = (*listing)->Next();
    REQUIRE(entry);
    CHECK(entry->name == "Content");
    CHECK(entry->absolute_path == "\\Device\\Harddisk0\\Partition1\\Content");
    CHECK(rex::HasFlags(entry->attributes, rex::filesystem::FileAttributes::kDirectory));
    CHECK_FALSE((*listing)->Next());
    (*listing)->Restart();
    CHECK((*listing)->GetPosition() == 0);
    REQUIRE((*listing)->Next());
    CHECK_FALSE((*listing)->Next());
  };
  auto handle_listing = partition.file->List("cOnT*");
  check_listing(handle_listing);
  auto path_listing = fs.List("game:", "Content");
  check_listing(path_listing);
  auto no_match = partition.file->List("ContentOther");
  REQUIRE(no_match);
  CHECK_FALSE((*no_match)->Next());
  // Shadowed physical directory must not duplicate the writable alias.
  auto fresh = Open("game:");
  auto all = fresh.file->List("");
  REQUIRE(all);
  unsigned count = 0;
  while (auto item = (*all)->Next()) if (item->name == "Content") ++count;
  CHECK(count == 1);
  CHECK_FALSE(fs.Open("game:\\Content\\shadowed.bin", {}));
  CHECK(ReadText(*Open("game:\\Content\\profile\\fixture.bin").file) == "local");
  // A real nested mount (not a symbolic link) must be discoverable from
  // its physical parent while preserving registration precedence.
  REQUIRE(fs.Mount({"\\Device\\Harddisk0", ProviderType::kNull, {},
                    MountFlags::kWritable, {"\\Partition0"}}));
  CHECK_FALSE(fs.Stat("\\Device"));
  REQUIRE(fs.Stat("\\Device\\Harddisk0"));
  auto disk=Open("\\Device\\Harddisk0");
  CHECK(disk.file->GetInfo().absolute_path=="\\Device\\Harddisk0");
  auto parts=disk.file->List("Partition1");
  REQUIRE(parts);
  auto partition_entry=(*parts)->Next();
  REQUIRE(partition_entry);
  CHECK(partition_entry->name=="Partition1");
  CHECK_FALSE((*parts)->Next());
  auto relative_partition=fs.OpenRelative(*disk.file,"Partition1",{});
  REQUIRE(relative_partition);
  CHECK(relative_partition->file->GetInfo().absolute_path=="\\Device\\Harddisk0\\Partition1");
}
'''

# Bounded queries at the original storage/resource I/O boundary.
ATTR_QUERY_OLD = r"""  auto object_name = kernel::GetCurrentState().GetAddressSpace()->TranslateVirtual<X_ANSI_STRING*>(
      object_attrs->name_ptr);
  auto path_str =
      kernel::TranslateAnsiPath(kernel::GetCurrentState().GetAddressSpace(), object_name);
  REXKRNL_TRACE(
      "NtQueryFullAttributesFile "
      "path={}",
      path_str);

  Pinned<FileObject> root_file;
  // 0xFFFFFFFD is ObDosDevices.
  if (object_attrs->root_directory != 0xFFFFFFFD && object_attrs->root_directory != 0) {
    root_file = kernel::GetCurrent().GetObjectTable().Get<FileObject>(object_attrs->root_directory);
    if (!root_file) {
      return X_STATUS_INVALID_HANDLE;
    }
  }

  auto target_path = StripDosDevicePrefix(
      kernel::TranslateAnsiPath(kernel::GetCurrentState().GetAddressSpace(), object_name));

"""
ATTR_QUERY_NEW = r"""  auto& guest = kernel::GetCurrent().GetGuestMemory();
  const auto output = file_info.GetGuestAddress();
  if (!output || !guest.GetWritableSpan(output,sizeof(X_FILE_NETWORK_OPEN_INFORMATION)))
    return X_STATUS_ACCESS_VIOLATION;
  if (!object_attrs.GetGuestAddress()) return X_STATUS_INVALID_PARAMETER;
  const auto attributes = guest.Load<X_OBJECT_ATTRIBUTES>(object_attrs.GetGuestAddress());
  if (!attributes) return X_STATUS_ACCESS_VIOLATION;
  std::string target_path;
  if (const auto status=CheckedAnsiPath(attributes->name_ptr,target_path);
      status!=X_STATUS_SUCCESS) return status;
  Pinned<FileObject> root_file;
  if (attributes->root_directory!=0xFFFFFFFD && attributes->root_directory!=0) {
    root_file=kernel::GetCurrent().GetObjectTable().Get<FileObject>(attributes->root_directory);
    if (!root_file) return X_STATUS_INVALID_HANDLE;
  }

"""
DIRECTORY_QUERY_OLD = r"""  X_STATUS result = X_STATUS_UNSUCCESSFUL;
  u32 info = 0;

  auto file = kernel::GetCurrent().GetObjectTable().Get<FileObject>(file_handle);
  auto name = kernel::TranslateAnsiPath(kernel::GetCurrentState().GetAddressSpace(), file_name);

  if (!IsValidPath(name, PathUse::kPattern)) {
    return X_STATUS_INVALID_PARAMETER;
  }

"""
DIRECTORY_QUERY_NEW = r"""  auto& guest=kernel::GetCurrent().GetGuestMemory();
  const u32 output=file_info_ptr.GetGuestAddress();
  const u32 iosb=io_status_block.GetGuestAddress();
  if (!output || !guest.GetWritableSpan(output,length) ||
      (iosb && !guest.GetWritableSpan(iosb,sizeof(X_IO_STATUS_BLOCK))))
    return X_STATUS_ACCESS_VIOLATION;
  if (iosb && u64{output}<u64{iosb}+sizeof(X_IO_STATUS_BLOCK) &&
      u64{iosb}<u64{output}+length) return X_STATUS_INVALID_PARAMETER;
  auto event=kernel::GetCurrent().GetObjectTable().Get<EventObject>(event_handle);
  if (event_handle && !event) return X_STATUS_INVALID_HANDLE;
  if ((apc_routine & ~3u) && !KernelThread::GetCallingThread())
    return X_STATUS_INVALID_PARAMETER;
  std::string name;
  if (const u32 address=file_name.GetGuestAddress()) {
    const auto desc=guest.Load<X_ANSI_STRING>(address);
    if (!desc) return X_STATUS_ACCESS_VIOLATION;
    const u16 count=desc->length;
    if (count>static_cast<u16>(desc->maximum_length)) return X_STATUS_INVALID_PARAMETER;
    if (count) {
      if (!desc->pointer) return X_STATUS_ACCESS_VIOLATION;
      auto bytes=guest.GetReadOnlySpan(desc->pointer,count);
      if (!bytes) return X_STATUS_ACCESS_VIOLATION;
      name.assign(reinterpret_cast<const char*>(bytes->data()),bytes->size());
    }
  }
  if (name.find('\0')!=std::string::npos || name.find_first_of("\\/")!=std::string::npos ||
      !IsValidPath(name,PathUse::kPattern)) return X_STATUS_INVALID_PARAMETER;
  X_STATUS result=X_STATUS_UNSUCCESSFUL;
  u32 info=0;
  auto file=kernel::GetCurrent().GetObjectTable().Get<FileObject>(file_handle);

"""
DIRECTORY_COUNT_OLD = r"""      info = length;"""
DIRECTORY_COUNT_NEW = r"""      info = offsetof(X_FILE_DIRECTORY_INFORMATION,file_name) +
             static_cast<u32>(file_info_ptr->file_name_length);"""
VOLUME_QUERY_OLD = r"""  info_ptr.Zero(info_length);"""
VOLUME_QUERY_NEW = r"""  auto& guest=kernel::GetCurrent().GetGuestMemory();
  const u32 output=info_ptr.GetGuestAddress(), iosb=io_status_block.GetGuestAddress();
  if (!output || !guest.GetWritableSpan(output,info_length) ||
      (iosb && !guest.GetWritableSpan(iosb,sizeof(X_IO_STATUS_BLOCK))))
    return X_STATUS_ACCESS_VIOLATION;
  if (iosb && u64{output}<u64{iosb}+sizeof(X_IO_STATUS_BLOCK) &&
      u64{iosb}<u64{output}+info_length) return X_STATUS_INVALID_PARAMETER;
  info_ptr.Zero(minimum_length);"""
DIRECTORY_OBJECT_OLD = r"""  REX_ASSERT(out_info != nullptr);

  std::optional<filesystem::FileStat> entry;"""
DIRECTORY_OBJECT_NEW = r"""  if (!out_info) return X_STATUS_ACCESS_VIOLATION;
  if (length<offsetof(X_FILE_DIRECTORY_INFORMATION,file_name))
    return X_STATUS_INFO_LENGTH_MISMATCH;
  if (!HasFlags(file->GetInfo().attributes,filesystem::FileAttributes::kDirectory))
    return X_STATUS_NOT_A_DIRECTORY;

  std::optional<filesystem::FileStat> entry;"""
DIRECTORY_OVERFLOW_OLD = r"""  auto end = reinterpret_cast<u8*>(out_info) + length;
  const std::string& entry_name = entry->name;
  if (reinterpret_cast<u8*>(&out_info->file_name[0]) + entry_name.size() > end) {
    REX_ASSERT_ALWAYS("Buffer overflow?");
    return X_STATUS_BUFFER_OVERFLOW;
  }"""
DIRECTORY_OVERFLOW_NEW = r"""  const std::string& entry_name=entry->name;
  if (entry_name.size()>length-offsetof(X_FILE_DIRECTORY_INFORMATION,file_name)) {
    pending_directory_entry=std::move(entry);
    return X_STATUS_BUFFER_OVERFLOW;
  }"""
DIRECTORY_RETRY_OLD = r"""    } else if (restart) {
      find->Restart();
    }
    entry = FindNext();"""
DIRECTORY_RETRY_NEW = r"""    } else if (restart) {
      pending_directory_entry.reset();
      find->Restart();
    }
    if (pending_directory_entry) {
      entry=std::move(pending_directory_entry);
      pending_directory_entry.reset();
    } else {
      entry=FindNext();
    }"""
DIRECTORY_PATTERN_OLD = r"""    REX_ASSERT(rex::string::utf8_find_any_of(file_name, "\\") == std::string_view::npos);"""
DIRECTORY_PATTERN_NEW = r"""    if (file_name.find_first_of("\\/")!=std::string_view::npos)
      return X_STATUS_INVALID_PARAMETER;"""
DIRECTORY_SET_FIND_OLD = r"""void FileObject::SetFindPattern(std::string_view pattern) {
"""
DIRECTORY_SET_FIND_NEW = r"""void FileObject::SetFindPattern(std::string_view pattern) {
  pending_directory_entry.reset();
"""
DIRECTORY_HEADER_OLD = r"""  PropagateConst<std::unique_ptr<filesystem::IDirectory>> find;"""
DIRECTORY_HEADER_NEW = r"""  PropagateConst<std::unique_ptr<filesystem::IDirectory>> find;
  std::optional<filesystem::FileStat> pending_directory_entry;"""

def patch_symbolic_link_and_flush(source):
    # Preserve the SDK's existing symbolic-link name and short-buffer
    # semantics; validate all guest pointers before allocation or writes.
    start=source.index("u32 NtOpenSymbolicLinkObject_entry(")
    end=source.index("u32 FscGetCacheElementCount_entry(",start)
    body=source[start:end]
    body=replace(body,r"""  REX_KERNEL_REQUIRE_NONNULL(object_attrs);
  REX_ASSERT(handle_out != nullptr);

  auto object_name = kernel::GetCurrentState().GetAddressSpace()->TranslateVirtual<X_ANSI_STRING*>(
      object_attrs->name_ptr);

  auto target_path = StripDosDevicePrefix(
      kernel::TranslateAnsiPath(kernel::GetCurrentState().GetAddressSpace(), object_name));""",
        r"""  auto& guest=kernel::GetCurrent().GetGuestMemory();
  const u32 output=handle_out.GetGuestAddress();
  const u32 attributes=object_attrs.GetGuestAddress();
  if (!attributes || !output) return X_STATUS_INVALID_PARAMETER;
  if (!guest.GetWritableSpan(output,sizeof(be_u32))) return X_STATUS_ACCESS_VIOLATION;
  const auto attrs=guest.Load<X_OBJECT_ATTRIBUTES>(attributes);
  if (!attrs) return X_STATUS_ACCESS_VIOLATION;
  std::string target_path;
  if (const auto status=CheckedAnsiPath(attrs->name_ptr,target_path);
      status!=X_STATUS_SUCCESS) return status;""")
    body=replace(body,"  *handle_out = handle;",
        """  if (!guest.Store(output,be_u32{handle})) {
    (void)table.Close(handle);
    return X_STATUS_ACCESS_VIOLATION;
  }""")
    body=replace(body,r"""  auto length = std::min(static_cast<size_t>(target->maximum_length), symlink->target.size());
  if (length > 0) {
    auto target_buf =
        kernel::GetCurrentState().GetAddressSpace()->TranslateVirtual(target->pointer);
    std::memcpy(target_buf, symlink->target.c_str(), length);
  }
  target->length = static_cast<u16>(length);""",
        r"""  auto& guest=kernel::GetCurrent().GetGuestMemory();
  const u32 address=target.GetGuestAddress();
  if (!address || !guest.GetWritableSpan(address,sizeof(X_ANSI_STRING)))
    return X_STATUS_ACCESS_VIOLATION;
  auto descriptor=guest.Load<X_ANSI_STRING>(address);
  if (!descriptor) return X_STATUS_ACCESS_VIOLATION;
  const size_t length=std::min(static_cast<size_t>(static_cast<u16>(descriptor->maximum_length)),
                               symlink->target.size());
  if (length) {
    const u32 buffer=descriptor->pointer;
    if (!buffer) return X_STATUS_ACCESS_VIOLATION;
    if (u64{buffer}<u64{address}+sizeof(X_ANSI_STRING) &&
        u64{address}<u64{buffer}+length) return X_STATUS_INVALID_PARAMETER;
    auto bytes=guest.GetWritableSpan(buffer,static_cast<u32>(length));
    if (!bytes) return X_STATUS_ACCESS_VIOLATION;
    std::memcpy(bytes->data(),symlink->target.data(),length);
  }
  descriptor->length=static_cast<u16>(length);
  if (!guest.Store(address,*descriptor)) return X_STATUS_ACCESS_VIOLATION;""")
    source=source[:start]+body+source[end:]
    return replace(source,r"""  X_STATUS result = X_STATUS_INVALID_HANDLE;
  if (auto file = kernel::GetCurrent().GetObjectTable().Get<FileObject>(file_handle)) {
    auto flushed = file->file->Flush();""",
        r"""  auto& guest=kernel::GetCurrent().GetGuestMemory();
  const u32 output=io_status_block.GetGuestAddress();
  if (output && !guest.GetWritableSpan(output,sizeof(X_IO_STATUS_BLOCK)))
    return X_STATUS_ACCESS_VIOLATION;
  X_STATUS result = X_STATUS_INVALID_HANDLE;
  if (auto file = kernel::GetCurrent().GetObjectTable().Get<FileObject>(file_handle)) {
    // Flush shares the same lock as writes, rename and truncate.
    std::lock_guard lock(file->file_lock);
    auto flushed = file->file->Flush();""")


def patch_link_translation(source):
    anchor = """  return it->second;
}

Result<void> FileSystem::ConfigureStandardMounts("""
    return replace(source, anchor, """  return it->second;
}

std::optional<std::string> FileSystem::TranslateLink(std::string_view path) const {
  const auto canonical = string::utf8_canonicalize_guest_path(path);
  std::lock_guard lock(mutex_);
  const auto it = std::ranges::find_if(
      links_, [&](const auto& entry) { return StartsWithComponents(canonical, entry.first); });
  if (it == links_.end()) {
    return std::nullopt;
  }
  return it->second + canonical.substr(it->first.size());
}

Result<void> FileSystem::ConfigureStandardMounts(""")


def patch_link_translation_interface(source):
    anchor = "  [[nodiscard]] virtual Result<VolumeStat> GetVolume(std::string_view path) = 0;"
    return replace(source, anchor, anchor + """

  /** Translates a matching link prefix while preserving the remaining guest path. */
  [[nodiscard]] virtual std::optional<std::string> TranslateLink(std::string_view path) const = 0;""")


def patch_link_translation_header(source):
    anchor = "  [[nodiscard]] Result<VolumeStat> GetVolume(std::string_view path) override;"
    return replace(source, anchor, anchor + """
  [[nodiscard]] std::optional<std::string> TranslateLink(std::string_view path) const override;""")


def patch_ob_translate(io, ob):
    checked_lookup = r"""static X_STATUS LookupSymbolicLinkTarget(u32 attributes, std::string& path,
                                         std::string& resolved, bool translate_path = false) {
  if (!attributes) return X_STATUS_INVALID_PARAMETER;
  auto& guest=kernel::GetCurrent().GetGuestMemory();
  const auto attrs=guest.Load<X_OBJECT_ATTRIBUTES>(attributes);
  if (!attrs) return X_STATUS_ACCESS_VIOLATION;
  if (const auto status=CheckedAnsiPath(attrs->name_ptr,path);
      status!=X_STATUS_SUCCESS) return status;
  if (!IsValidPath(path,PathUse::kExisting)) return X_STATUS_OBJECT_NAME_INVALID;
  auto& fs=*kernel::GetCurrentState().GetFileSystem();
  auto link=translate_path ? fs.TranslateLink(path) : fs.FindLink(path);
  if (!link) return X_STATUS_OBJECT_NAME_NOT_FOUND;
  resolved=std::move(*link);
  return X_STATUS_SUCCESS;
}

"""
    start=io.index("u32 NtOpenSymbolicLinkObject_entry(")
    lookup=io.index("  const auto attrs=guest.Load<X_OBJECT_ATTRIBUTES>(attributes);",start)
    handle=io.index("  X_HANDLE handle = kXInvalidHandleValue;",lookup)
    io=io[:start]+checked_lookup+io[start:lookup]+r"""  std::string target_path,link_path;
  if (const auto status=LookupSymbolicLinkTarget(attributes,target_path,link_path);
      status!=X_STATUS_SUCCESS) return status;

"""+io[handle:]
    io=replace(io,"static_cast<u32>(link_path->size())","static_cast<u32>(link_path.size())")
    io=replace(io,"block}, target_path, *link_path)","block}, target_path, link_path)")

    start=io.index("u32 NtQuerySymbolicLinkObject_entry(")
    copy=io.index("  auto& guest=kernel::GetCurrent().GetGuestMemory();",start)
    finish=io.index("u32 FscGetCacheElementCount_entry(",copy)
    writer=io[copy:finish]
    writer=replace(writer,"  const u32 address=target.GetGuestAddress();\n","")
    writer=replace(writer,"                               symlink->target.size());",
                   "                               target.size());")
    writer=replace(writer,"std::memcpy(bytes->data(),symlink->target.data(),length);",
                   "std::memcpy(bytes->data(),target.data(),length);")
    io=io[:start]+"""static u32 CopySymbolicLinkTarget(u32 address, std::string_view target) {
"""+writer+io[start:copy]+r"""  return CopySymbolicLinkTarget(target.GetGuestAddress(),symlink->target);
}

u32 ObTranslateSymbolicLink_entry(u32 attributes, u32 output) {
  // The original XAM caller at 8167FD34 passes object attributes and a
  // caller-owned ANSI_STRING, with no symbolic-link handle to close.
  std::string path,target;
  if (const auto status=LookupSymbolicLinkTarget(attributes,path,target,true);
      status!=X_STATUS_SUCCESS) return status;
  return CopySymbolicLinkTarget(output,target);
}

"""+io[finish:]
    io=replace(io,
        "REX_EXPORT(__imp__NtQuerySymbolicLinkObject, rex::kernel::xboxkrnl::NtQuerySymbolicLinkObject_entry)",
        "REX_EXPORT(__imp__NtQuerySymbolicLinkObject, rex::kernel::xboxkrnl::NtQuerySymbolicLinkObject_entry)\n"
        "REX_EXPORT(__imp__ObTranslateSymbolicLink, rex::kernel::xboxkrnl::ObTranslateSymbolicLink_entry)")
    ob=replace(ob,"REX_EXPORT_STUB(__imp__ObTranslateSymbolicLink);\n","")
    return io,ob


def patch_storage_queries(source):
    for old,new in ((ATTR_QUERY_OLD,ATTR_QUERY_NEW),
                    (DIRECTORY_QUERY_OLD,DIRECTORY_QUERY_NEW),
                    (DIRECTORY_COUNT_OLD,DIRECTORY_COUNT_NEW)):
        source=replace(source,old,new)
    return source

SET_START_OLD = r"""  REX_KERNEL_LOOKUP(file, FileObject, file_handle);

  X_STATUS result = X_STATUS_SUCCESS;
  u32 out_length;

  switch (info_class) {"""
SET_START_NEW = r"""  auto& guest=kernel::GetCurrent().GetGuestMemory();
  const u32 input=info_ptr.GetGuestAddress(), iosb=io_status_block.GetGuestAddress();
  if (!input || !guest.GetReadOnlySpan(input,minimum_length) ||
      (iosb && !guest.GetWritableSpan(iosb,sizeof(X_IO_STATUS_BLOCK))))
    return X_STATUS_ACCESS_VIOLATION;
  if (iosb && u64{input}<u64{iosb}+sizeof(X_IO_STATUS_BLOCK) &&
      u64{iosb}<u64{input}+minimum_length) return X_STATUS_INVALID_PARAMETER;
  REX_KERNEL_LOOKUP(file, FileObject, file_handle);

  X_STATUS result = X_STATUS_SUCCESS;
  u32 out_length=0;

  switch (info_class) {"""

SET_RENAME_OLD = r"""      auto target_path = kernel::TranslateAnsiPath(kernel::GetCurrentState().GetAddressSpace(),
                                                   &info->ansi_string);"""
SET_RENAME_NEW = r"""      const auto name=guest.Load<X_ANSI_STRING>(input+offsetof(X_FILE_RENAME_INFORMATION,ansi_string));
      if (!name) return X_STATUS_ACCESS_VIOLATION;
      const u16 length=name->length;
      if (!length || length>static_cast<u16>(name->maximum_length))
        return X_STATUS_OBJECT_NAME_INVALID;
      if (!name->pointer) return X_STATUS_ACCESS_VIOLATION;
      auto bytes=guest.GetReadOnlySpan(name->pointer,length);
      if (!bytes) return X_STATUS_ACCESS_VIOLATION;
      std::string target_path(reinterpret_cast<const char*>(bytes->data()),bytes->size());
      if (target_path.find('\0')!=std::string::npos) return X_STATUS_OBJECT_NAME_INVALID;"""

SET_UNSUPPORTED_OLD = r"""      REXKRNL_WARN("NtSetInformationFile class {} is unsupported", info_class);
      out_length = 0;"""
SET_UNSUPPORTED_NEW = r"""      REXKRNL_WARN("NtSetInformationFile class {} is unsupported", info_class);
      result = X_STATUS_NOT_SUPPORTED;
      out_length = 0;"""

SET_EOF_OLD = r"""      result = file->SetLength(info->end_of_file);"""
SET_EOF_NEW = r"""      if (static_cast<u64>(info->end_of_file)>0x7fffffffffffffffull)
        return X_STATUS_INVALID_PARAMETER;
      result = file->SetLength(info->end_of_file);"""

SET_ALLOCATION_OLD = r"""      result = file->SetAllocation(info->allocation_size);"""
SET_ALLOCATION_NEW = r"""      if (static_cast<u64>(info->allocation_size)>0x7fffffffffffffffull)
        return X_STATUS_INVALID_PARAMETER;
      result = file->SetAllocation(info->allocation_size);"""

SET_POSITION_OLD = r"""      file->SetPosition(info->current_byte_offset);"""
SET_POSITION_NEW = r"""      if (static_cast<u64>(info->current_byte_offset)>0x7fffffffffffffffull)
        return X_STATUS_INVALID_PARAMETER;
      file->SetPosition(info->current_byte_offset);"""

SET_BASIC_OLD = r"""      basic_result &= file->file
                          ->SetAttributes(static_cast<filesystem::FileAttributes>(
                              static_cast<u32>(info->attributes)))
                          .has_value();"""
SET_BASIC_NEW = r"""      // Zero attributes mean leave the existing attributes unchanged.
      if (info->attributes)
        basic_result &= file->file
                            ->SetAttributes(static_cast<filesystem::FileAttributes>(
                                static_cast<u32>(info->attributes)))
                            .has_value();"""

def patch_set_information(source):
    start=source.index('u32 NtSetInformationFile_entry(')
    end=source.index('u32 GetQueryVolumeMinimumLength(',start)
    body=source[start:end]
    for old,new in ((SET_START_OLD,SET_START_NEW),
                    (SET_RENAME_OLD,SET_RENAME_NEW),
                    (SET_UNSUPPORTED_OLD,SET_UNSUPPORTED_NEW),
                    (SET_EOF_OLD,SET_EOF_NEW),
                    (SET_ALLOCATION_OLD,SET_ALLOCATION_NEW),
                    (SET_POSITION_OLD,SET_POSITION_NEW),
                    (SET_BASIC_OLD,SET_BASIC_NEW)):
        body=replace(body,old,new)
    return source[:start]+body+source[end:]

def patch_volume_query(source):
    start=source.index("u32 NtQueryVolumeInformationFile_entry(")
    body=replace(source[start:],VOLUME_QUERY_OLD,VOLUME_QUERY_NEW)
    body=replace(body,"  auto& guest=kernel::GetCurrent().GetGuestMemory();",
        "  if (HasFlags(file->file->GetInfo().attributes,filesystem::FileAttributes::kDevice))\n    return X_STATUS_NOT_SUPPORTED;\n  auto& guest=kernel::GetCurrent().GetGuestMemory();")
    return source[:start]+body

def patch_directory_object(source):
    for old,new in ((DIRECTORY_OBJECT_OLD,DIRECTORY_OBJECT_NEW),
                    (DIRECTORY_OVERFLOW_OLD,DIRECTORY_OVERFLOW_NEW),
                    (DIRECTORY_RETRY_OLD,DIRECTORY_RETRY_NEW),
                    (DIRECTORY_PATTERN_OLD,DIRECTORY_PATTERN_NEW),
                    (DIRECTORY_SET_FIND_OLD,DIRECTORY_SET_FIND_NEW)):
        source=replace(source,old,new)
    return source

def patch_directory_header(source):
    source=replace(source,"#include <rex/platform.h>",
                   "#include <rex/filesystem/file_stat.h>\\n#include <rex/platform.h>".replace("\\n","\n"))
    return replace(source,DIRECTORY_HEADER_OLD,DIRECTORY_HEADER_NEW)

# This replaces an existing deterministic placeholder, not a hardware key
# identity or key-vault implementation. Random bytes remain in guest memory.
RANDOM_HEADER = r"""#include <rex/platform.h>
#include <atomic>
#include <cerrno>
#include <cstdlib>
#if REX_PLATFORM_WIN32
#include <windows.h>
#include <bcrypt.h>
#elif REX_PLATFORM_LINUX
#include <sys/random.h>
#elif REX_PLATFORM_MAC
#include <stdlib.h>
#endif"""
RANDOM_OLD = r"""void XeCryptRandom_entry(MappedVoid buf, u32 buf_size) {
  std::memset(buf, 0xFD, buf_size);
}"""
RANDOM_NEW = r"""void XeCryptRandom_entry(u32 address, u32 buf_size) {
  // Original export is void: zero bytes is a no-op. Never report fake
  // entropy, silently truncate a request, or substitute deterministic data.
  if (!buf_size) return;
  auto& memory = kernel::GetCurrent().GetGuestMemory();
  auto bytes = memory.GetWritableSpan(address, buf_size);
  if (!address || !bytes) {
    REXKRNL_ERROR("XeCryptRandom: invalid guest output extent");
    std::abort();
  }
  auto* output = reinterpret_cast<u8*>(bytes->data());
  size_t remaining = bytes->size();
  while (remaining) {
    const size_t chunk = std::min(remaining, size_t{256 * 1024});
#if REX_PLATFORM_WIN32
    if (BCryptGenRandom(nullptr, output, static_cast<ULONG>(chunk),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
      REXKRNL_ERROR("XeCryptRandom: system entropy failure");
      std::abort();
    }
    const size_t done = chunk;
#elif REX_PLATFORM_LINUX
    // A large request may be interrupted or only partially completed.
    // Retry EINTR and continue from the actual number of bytes written.
    ssize_t count;
    do { count = getrandom(output, chunk, 0); } while (count < 0 && errno == EINTR);
    if (count <= 0 || static_cast<size_t>(count) > chunk) {
      REXKRNL_ERROR("XeCryptRandom: system entropy failure");
      std::abort();
    }
    const size_t done = static_cast<size_t>(count);
#elif REX_PLATFORM_MAC
    arc4random_buf(output, chunk);
    const size_t done = chunk;
#else
#error No approved system entropy provider
#endif
    output += done;
    remaining -= done;
  }
  if (std::getenv("X360_METRO_GUIDE_TRACE")) {
    static std::atomic<unsigned> samples{0};
    const auto count = samples.fetch_add(1, std::memory_order_relaxed) + 1;
    if (count <= 8 || (count & (count - 1)) == 0)
      REXKRNL_INFO("METRO_ENTROPY successful_requests={} bytes={}", count, buf_size);
  }
}"""

def patch_system_entropy(source):
    source=replace(source,"#include <rex/platform.h>",RANDOM_HEADER)
    return replace(source,RANDOM_OLD,RANDOM_NEW)

def patch_entropy_linkage(source):
    return replace(source,"target_link_libraries(${kernel_target} PRIVATE ws2_32 winmm)",
                          "target_link_libraries(${kernel_target} PRIVATE ws2_32 winmm bcrypt)")

# Offline named device endpoints have no authenticated backing. Keep the
# ordinary SDK null disk provider unchanged; an endpoint is not a disk.
OFFLINE_ENDPOINT_PATCHES = {
  "include/rex/filesystem/mount.h": [
    [
      "  kNull,      /**< Answers a fixed list of paths with empty files. */",
      "  kNull,      /**< Answers a fixed list of paths with empty files. */\n  kOfflineEndpoint, /**< Openable device name with no implemented operations. */"
    ]
  ],
  "src/filesystem/provider.cpp": [
    [
      "    case ProviderType::kNull:\n      return NullProvider::Create(entry);",
      "    case ProviderType::kNull:\n    case ProviderType::kOfflineEndpoint:\n      return NullProvider::Create(entry);"
    ]
  ],
  "src/filesystem/null_provider.cpp": [
    [
      "class NullStream final : public NodeStream {",
      "class OfflineEndpointStream final : public NodeStream {\n public:\n  Result<size_t> Read(std::span<u8>, u64) override {\n    return Err<size_t>(BuildError(FileSystemError::kUnsupported, \"offline device cannot read\"));\n  }\n  Result<size_t> Write(std::span<const u8>, u64) override {\n    return Err<size_t>(BuildError(FileSystemError::kUnsupported, \"offline device cannot write\"));\n  }\n  Result<void> SetLength(u64) override {\n    return Err(BuildError(FileSystemError::kUnsupported, \"offline device cannot resize\"));\n  }\n  Result<void> Flush() override {\n    return Err(BuildError(FileSystemError::kUnsupported, \"offline device cannot flush\"));\n  }\n};\n\nclass NullStream final : public NodeStream {"
    ],
    [
      "  auto provider = std::make_unique<NullProvider>(Key{}, entry);",
      "  if (entry.type == ProviderType::kOfflineEndpoint &&\n      (!entry.source.empty() || !entry.null_paths.empty() || entry.flags != MountFlags::kNone)) {\n    return Err<std::unique_ptr<Provider>>(\n        BuildError(FileSystemError::kInvalidPath, \"offline device has no host backing or children\"));\n  }\n  auto provider = std::make_unique<NullProvider>(Key{}, entry);"
    ],
    [
      "  return {\"NullDevice\", 0, 40, 0x10, 0x10, 0x80, 0x200};",
      "  if (GetEntry().type == ProviderType::kOfflineEndpoint) return {};\n  return {\"NullDevice\", 0, 40, 0x10, 0x10, 0x80, 0x200};"
    ],
    [
      "  info_.attributes = parent ? FileAttributes::kNormal : FileAttributes::kDirectory;",
      "  info_.attributes = provider.GetEntry().type == ProviderType::kOfflineEndpoint\n      ? FileAttributes::kDevice\n      : parent ? FileAttributes::kNormal : FileAttributes::kDirectory;"
    ],
    [
      "Result<std::unique_ptr<NodeStream>> NullNode::Open(Access access) {",
      "Result<std::unique_ptr<NodeStream>> NullNode::Open(Access access) {\n  if (GetProvider().GetEntry().type == ProviderType::kOfflineEndpoint)\n    return std::unique_ptr<NodeStream>(std::make_unique<OfflineEndpointStream>());"
    ]
  ],
  "src/filesystem/file_system.cpp": [
    [
      "  if (node) {\n    if (node->IsDirectory() && options.require_file) {",
      "  if (node) {\n    if (HasFlags(node->GetInfo().attributes, FileAttributes::kDevice) &&\n        (options.create_directory || options.disposition != Disposition::kOpen)) {\n      return Err<Opened>(BuildError(FileSystemError::kUnsupported,\n                                    \"offline endpoint supports existing-device opens only\"));\n    }\n    if (node->IsDirectory() && options.require_file) {"
    ]
  ]
}

def patch_offline_endpoint_sources(root,outputs):
    for name,replacements in OFFLINE_ENDPOINT_PATCHES.items():
        path=root/name
        source=outputs.get(path,path.read_text())
        for old,new in replacements:
            source=replace(source,old,new)
        outputs[path]=source

def patch_device_notification_queue(source):
    anchor = "  bool is_synchronous = false;"
    return replace(source, anchor, """  struct PendingDeviceNotification {
    u32 io_status_block;
    u32 output;
    u32 apc_routine;
    u32 apc_context;
    u32 thread_id;
  };
  // Guarded by file_lock. Only the offline device's notification wait uses this queue.
  std::vector<PendingDeviceNotification> pending_device_notifications;
""" + anchor)

RTL_APPEND_STUB = "REX_EXPORT_STUB(__imp__RtlAppendStringToString);"
RTL_APPEND_EXPORT = "REX_EXPORT(__imp__RtlAppendStringToString, rex::kernel::xboxkrnl::RtlAppendStringToString_entry)"
RTL_APPEND_IMPL = r"""// Counted byte strings: do not use strlen and do not reserve a byte for a
// terminator. The original caller owns the buffer and length metadata.
u32 RtlAppendStringToString_entry(u32 destination, u32 source) {
  if (!destination || !source) return X_STATUS_INVALID_PARAMETER;
  auto& memory=kernel::GetCurrent().GetGuestMemory();
  auto dst=memory.Load<X_ANSI_STRING>(destination);
  auto src=memory.Load<X_ANSI_STRING>(source);
  if (!dst || !src || !memory.GetWritableSpan(destination,sizeof(X_ANSI_STRING)))
    return X_STATUS_ACCESS_VIOLATION;
  const u32 used=dst->length, capacity=dst->maximum_length, count=src->length;
  if (used>capacity || count>static_cast<u32>(src->maximum_length))
    return X_STATUS_INVALID_PARAMETER;
  if (count>capacity-used) return X_STATUS_BUFFER_TOO_SMALL;
  if (!count) return X_STATUS_SUCCESS;
  const u32 dst_base=dst->pointer, src_base=src->pointer;
  if (!dst_base || !src_base || u64{dst_base}+used+count>0x100000000ull)
    return X_STATUS_ACCESS_VIOLATION;
  const u32 target=dst_base+used;
  // A malformed destination must not overwrite its own descriptor.
  if (u64{target}<u64{destination}+sizeof(X_ANSI_STRING) &&
      u64{destination}<u64{target}+count) return X_STATUS_INVALID_PARAMETER;
  const auto input=memory.GetReadOnlySpan(src_base,count);
  const auto output=memory.GetWritableSpan(target,count);
  if (!input || !output) return X_STATUS_ACCESS_VIOLATION;
  std::memmove(output->data(),input->data(),count);
  dst->length=static_cast<u16>(used+count);
  if (!memory.Store(destination,*dst)) return X_STATUS_ACCESS_VIOLATION;
  return X_STATUS_SUCCESS;
}

"""

RTL_BYTE_COMPARE_OLD = """u32 RtlCompareMemory_entry(MappedVoid source1, MappedVoid source2, u32 length) {
  u8* p1 = source1;
  u8* p2 = source2;

  // Counts the matching bytes at every position, so memcmp does not apply.
  u32 c = 0;
  for (u32 n = 0; n < length; n++, p1++, p2++) {
    if (*p1 == *p2) {
      c++;
    }
  }

  return c;
}"""
RTL_BYTE_COMPARE_NEW = """u32 RtlCompareMemory_entry(MappedVoid source1, MappedVoid source2, u32 length) {
  // Retail 17559 export 011A / 80087DB0: matching prefix bytes.
  const u8* p1 = source1;
  const u8* p2 = source2;
  u32 n = 0;
  while (n < length && p1[n] == p2[n]) {
    ++n;
  }
  return n;
}"""

RTL_COMPARE_OLD = """u32 RtlCompareMemoryUlong_entry(MappedVoid source, u32 length, u32 pattern) {
  if (source.GetGuestAddress() % 4 || length % 4) {
    return 0;
  }

  u32 n = 0;
  for (u32 i = 0; i < (length / 4); i++) {
    u32 val = source.AsArray<u32>()[i];
    if (val == pattern) {
      n++;
    }
  }

  return n;
}"""
RTL_COMPARE_NEW = """u32 RtlCompareMemoryUlong_entry(MappedVoid source, u32 length, u32 pattern) {
  // Retail 17559 export 011B / 8008859C: matching prefix BYTES,
  // stopping at first unequal word and ignoring a partial final word.
  // Unaligned guest pointers retain the existing hosted boundary policy.
  if (source.GetGuestAddress() % 4) {
    return 0;
  }
  u32 i = 0;
  for (; i < length / 4; ++i) {
    if (static_cast<u32>(source.AsArray<u32>()[i]) != pattern) {
      break;
    }
  }
  return i * 4;
}"""

RTL_STRING_N_OLD = """u32 RtlCompareStringN_entry(MappedString string_1, u32 string_1_len, MappedString string_2,
                            u32 string_2_len, u32 case_insensitive) {
  u32 len1 = string_1_len;
  u32 len2 = string_2_len;

  if (string_1_len == 0xFFFF) {
    len1 = static_cast<u32>(std::strlen(string_1));
  }
  if (string_2_len == 0xFFFF) {
    len2 = static_cast<u32>(std::strlen(string_2));
  }
  auto len = std::min(len1, len2);

  int ret = case_insensitive ? rex::string::CompareIgnoreCaseN(string_1, string_2, len)
                             : std::strncmp(string_1, string_2, len);

  return ret;
}"""
RTL_STRING_N_NEW = """u32 RtlCompareStringN_entry(MappedString string_1, u32 string_1_len, MappedString string_2,
                            u32 string_2_len, u32 case_insensitive) {
  u32 len1 = string_1_len;
  u32 len2 = string_2_len;

  if (string_1_len == 0xFFFF) {
    len1 = static_cast<u32>(std::strlen(string_1));
  }
  if (string_2_len == 0xFFFF) {
    len2 = static_cast<u32>(std::strlen(string_2));
  }
  auto len = std::min(len1, len2);

  int ret = case_insensitive ? rex::string::CompareIgnoreCaseN(string_1, string_2, len)
                             : std::strncmp(string_1, string_2, len);

  // Retail 17559 returns the length difference after an equal common prefix.
  // Preserve the existing terminated-string policy for embedded NULs.
  if (ret || (len && std::memchr(static_cast<const char*>(string_1), 0, len))) {
    return static_cast<u32>(ret);
  }
  return len1 - len2;
}"""
RTL_UNICODE_COPY_OLD = """void RtlCopyUnicodeString_entry(GuestPtrT<X_UNICODE_STRING> destination,
                                GuestPtrT<X_UNICODE_STRING> source) {
  if (!source) {
    destination->length = 0;
    return;
  }

  auto length = std::min(destination->maximum_length, source->length);
  if (length > 0) {
    auto dst_buf =
        kernel::GetCurrentState().GetAddressSpace()->TranslateVirtual(destination->pointer);
    auto src_buf = kernel::GetCurrentState().GetAddressSpace()->TranslateVirtual(source->pointer);
    std::memcpy(dst_buf, src_buf, length);
  }
  destination->length = length;
}"""
RTL_UNICODE_COPY_NEW = """void RtlCopyUnicodeString_entry(GuestPtrT<X_UNICODE_STRING> destination,
                                GuestPtrT<X_UNICODE_STRING> source) {
  if (!source) {
    destination->length = 0;
    return;
  }

  auto length = std::min(destination->maximum_length, source->length);
  // Retail 17559 writes a UTF-16 terminator when spare capacity permits.
  const bool terminate = static_cast<u32>(destination->maximum_length) >= static_cast<u32>(length) + 2;
  if (length > 0 || terminate) {
    auto dst_buf =
        kernel::GetCurrentState().GetAddressSpace()->TranslateVirtual(destination->pointer);
    if (length > 0) {
      auto src_buf = kernel::GetCurrentState().GetAddressSpace()->TranslateVirtual(source->pointer);
      std::memcpy(dst_buf, src_buf, length);
    }
    if (terminate) {
      std::memset(dst_buf + static_cast<u32>(length), 0, 2);
    }
  }
  destination->length = length;
}"""

def patch_rtl_append(source):
    source=replace(source,RTL_STRING_N_OLD,RTL_STRING_N_NEW)
    source=replace(source,RTL_UNICODE_COPY_OLD,RTL_UNICODE_COPY_NEW)
    source=replace(source,RTL_BYTE_COMPARE_OLD,RTL_BYTE_COMPARE_NEW)
    source=replace(source,RTL_COMPARE_OLD,RTL_COMPARE_NEW)
    source=replace(source,"#include <rex/kernel/title_runtime.h>",
        "#include <rex/kernel/title_runtime.h>\n#include <rex/kernel/guest_memory.h>\n#include <cstring>")
    source=replace(source,"void RtlCopyString_entry(",RTL_APPEND_IMPL+"void RtlCopyString_entry(")
    return replace(source,RTL_APPEND_STUB,RTL_APPEND_EXPORT)

DEVICE_CREATE_OLD = "u32 IoCreateDevice_entry([[maybe_unused]] u32 device_struct, [[maybe_unused]] u32 r4,\n                         [[maybe_unused]] u32 r5, [[maybe_unused]] u32 r6, [[maybe_unused]] u32 r7,\n                         MappedU32 out_struct) {\n  auto out_guest = kernel::GetCurrentState().GetAddressSpace()->SystemHeapAlloc(0x24);\n\n  auto out = kernel::GetCurrentState().GetAddressSpace()->TranslateVirtual<u8*>(out_guest);\n  memset(out, 0, 0x24);\n\n  auto out_guest2 = kernel::GetCurrentState().GetAddressSpace()->SystemHeapAlloc(0x1000);\n  memory::store<be_u32>(out + 0x18, out_guest2);\n\n  *out_struct = out_guest;\n  return X_STATUS_SUCCESS;\n}"
DEVICE_CREATE_NEW = "// Compatibility allocation for the utility-drive caller. Original XAM\n// writes a DWORD at device+0x24 and reads the extension at +0x18.\n// This is storage only, not a registered STFS or hardware device.\nu32 IoCreateDevice_entry([[maybe_unused]] u32 driver, u32 extension_bytes,\n                         [[maybe_unused]] u32 name, [[maybe_unused]] u32 type,\n                         [[maybe_unused]] u32 exclusive, u32 out_struct) {\n  auto& state = kernel::GetCurrentState();\n  auto& guest = kernel::GetCurrent().GetGuestMemory();\n  if (!out_struct || !guest.GetWritableSpan(out_struct, sizeof(be_u32)))\n    return X_STATUS_ACCESS_VIOLATION;\n  constexpr u32 kDeviceBytes = 0x28;\n  constexpr u32 kLegacyExtensionBytes = 0x1000;\n  constexpr u32 kMaximumExtensionBytes = 0x100000;\n  if (extension_bytes > kMaximumExtensionBytes)\n    return X_STATUS_INVALID_PARAMETER;\n  const u32 bytes = extension_bytes > kLegacyExtensionBytes\n                        ? extension_bytes : kLegacyExtensionBytes;\n  std::lock_guard lock(state.metro_utility_device_mutex);\n  auto device = guest.Allocate(kDeviceBytes, 16, GuestProtect::kReadWrite, GuestHeap::kSystem);\n  if (!device) return X_STATUS_NO_MEMORY;\n  auto extension = guest.Allocate(bytes, 16, GuestProtect::kReadWrite, GuestHeap::kSystem);\n  if (!extension) {\n    (void)guest.Free(*device);\n    return X_STATUS_NO_MEMORY;\n  }\n  auto header = guest.GetWritableSpan(*device, kDeviceBytes);\n  auto payload = guest.GetWritableSpan(*extension, bytes);\n  if (!header || !payload) {\n    (void)guest.Free(*extension);\n    (void)guest.Free(*device);\n    return X_STATUS_ACCESS_VIOLATION;\n  }\n  std::memset(header->data(), 0, header->size());\n  std::memset(payload->data(), 0, payload->size());\n  const auto inserted = state.metro_utility_devices.emplace(*device, *extension).second;\n  if (!inserted || !guest.Store(*device + 0x18, be_u32{*extension}) ||\n      !guest.Store(out_struct, be_u32{*device})) {\n    if (inserted) state.metro_utility_devices.erase(*device);\n    (void)guest.Free(*extension);\n    (void)guest.Free(*device);\n    return X_STATUS_ACCESS_VIOLATION;\n  }\n  return X_STATUS_SUCCESS;\n}\n\nvoid IoDeleteDevice_entry(u32 device) {\n  auto& state = kernel::GetCurrentState();\n  std::lock_guard lock(state.metro_utility_device_mutex);\n  const auto it = state.metro_utility_devices.find(device);\n  if (it == state.metro_utility_devices.end()) return;\n  // Do not trust the guest-writable extension pointer when freeing.\n  auto& guest = kernel::GetCurrent().GetGuestMemory();\n  (void)guest.Free(it->second);\n  (void)guest.Free(it->first);\n  state.metro_utility_devices.erase(it);\n}"

def patch_utility_device(source):
    source=replace(source,DEVICE_CREATE_OLD,DEVICE_CREATE_NEW)
    return replace(source,"REX_EXPORT_STUB(__imp__IoDeleteDevice);",
        "REX_EXPORT(__imp__IoDeleteDevice, rex::kernel::xboxkrnl::IoDeleteDevice_entry)")

def patch_utility_device_state(source):
    return replace(source,"  GuestMemory& GetGuestMemory() const { return *guest_memory_; }",
        "  GuestMemory& GetGuestMemory() const { return *guest_memory_; }\n\n"
        "  // Only allocations owned by the compatibility IoCreateDevice export.\n"
        "  std::mutex metro_utility_device_mutex;\n"
        "  std::unordered_map<u32,u32> metro_utility_devices;")

def patch_utility_device_shutdown(source):
    return replace(source,"  delete guest_memory_;",
        "  {\n    std::lock_guard lock(metro_utility_device_mutex);\n"
        "    metro_utility_devices.clear(); // address space is destroyed below\n  }\n"
        "  delete guest_memory_;")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("sdk",type=Path)
    p.add_argument("--tests",type=Path,required=True)
    a=p.parse_args()
    if subprocess.check_output(["git","-C",str(a.sdk),"rev-parse","HEAD"],text=True).strip()!=REVISION:
        raise ValueError("unexpected SDK revision")
    io=a.sdk/"src/kernel/xboxkrnl/xboxkrnl_io.cpp"
    hid=a.sdk/"src/kernel/xboxkrnl/xboxkrnl_hid.cpp"
    file=a.sdk/"src/kernel/object/file_object.cpp"
    test=a.sdk/"tests/unit/kernel/files_test.cpp"
    tests=a.tests.read_text()+"\n"+public_verification_test()+"\n"+signature_native_tests()
    if "metro_io_runtime" in test.read_text():raise ValueError("test already installed")
    info=a.sdk/"src/kernel/xboxkrnl/xboxkrnl_io_info.cpp"
    filesystem=a.sdk/"src/filesystem/file_system.cpp"
    filesystem_test=a.sdk/"tests/unit/filesystem/file_system_test.cpp"
    filesystem_header=a.sdk/"src/filesystem/file_system.h"
    node_file=a.sdk/"src/filesystem/node_file.cpp"
    node_header=a.sdk/"src/filesystem/node_file.h"
    file_header=a.sdk/"include/rex/kernel/object/file_object.h"
    crypt=a.sdk/"src/kernel/xboxkrnl/xboxkrnl_crypt.cpp"
    kernel_cmake=a.sdk/"src/kernel/CMakeLists.txt"
    rtl=a.sdk/"src/kernel/xboxkrnl/xboxkrnl_rtl.cpp"
    outputs={crypt:patch_system_entropy(corrected_signature_verifier(patch_public_verification(crypt.read_text()))),
             kernel_cmake:patch_entropy_linkage(kernel_cmake.read_text()),
             rtl:patch_rtl_append(rtl.read_text()),
             file_header:patch_device_notification_queue(patch_directory_header(file_header.read_text())),
             filesystem:patch_filesystem(filesystem.read_text()),
             filesystem_header:patch_filesystem_header(filesystem_header.read_text()),
             node_file:patch_node_file(node_file.read_text()),
             node_header:patch_node_file_header(node_header.read_text()),
             filesystem_test:filesystem_test.read_text()+"\n"+PROFILE_MOUNT_TEST,
             io:patch_io_completion(patch_utility_device(patch_stfs_contract(patch_symbolic_link_and_flush(patch_storage_queries(patch_io(io.read_text())))))),
             a.sdk/"src/kernel/title_state.h":patch_utility_device_state((a.sdk/"src/kernel/title_state.h").read_text()),
             a.sdk/"src/kernel/title_state.cpp":patch_utility_device_shutdown((a.sdk/"src/kernel/title_state.cpp").read_text()),
             file:patch_directory_object(patch_file(file.read_text())),
             info:patch_set_information(patch_volume_query(patch_file_information(info.read_text()))),
             hid:patch_storage_notifications(hid.read_text()),
             test:test.read_text()+"\n"+tests}
    completion_header=a.sdk/"include/rex/kernel/object/io_completion_object.h"
    completion_impl=a.sdk/"src/kernel/object/io_completion_object.cpp"
    outputs[completion_header],outputs[completion_impl],outputs[io],outputs[file]=patch_completion_queue(
        completion_header.read_text(),completion_impl.read_text(),outputs[io],outputs[file])
    ob=a.sdk/"src/kernel/xboxkrnl/xboxkrnl_ob.cpp"
    outputs[io],outputs[ob]=patch_ob_translate(outputs[io],ob.read_text())
    outputs[filesystem]=patch_link_translation(outputs[filesystem])
    outputs[filesystem_header]=patch_link_translation_header(outputs[filesystem_header])
    filesystem_interface=a.sdk/"include/rex/filesystem/file_system.h"
    outputs[filesystem_interface]=patch_link_translation_interface(filesystem_interface.read_text())
    patch_offline_endpoint_sources(a.sdk,outputs)
    for path,content in outputs.items():path.write_text(content)
    subprocess.run(["git","-C",str(a.sdk),"diff","--check"],check=True)

if __name__=="__main__":main()
