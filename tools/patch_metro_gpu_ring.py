#!/usr/bin/env python3
"""Reset native Xenos ring ownership at original VdInitializeRingBuffer."""
import argparse
import subprocess
from pathlib import Path
from patch_rexglue_imports import REVISION

def replace(source,old,new):
    if source.count(old)!=1:raise ValueError("GPU ring patch anchor: "+old[:100])
    return source.replace(old,new,1)


def patch_upload_resources(sdk):
    pool=sdk/"src/gpu/xenos/host/graphics_upload_buffer_pool.cpp"
    source=pool.read_text()
    source=replace(source,"""  REX_ASSERT(rex::is_pow2(alignment));
  size = rex::RoundUpPow2(size, alignment);
  REX_ASSERT(size <= page_size_);
  if (size > page_size_) {
    return nullptr;
  }""","""  if (!rex::is_pow2(alignment) || !page_size_ || size>page_size_ ||
      ((-size)&(alignment-1))>page_size_-size) return nullptr;
  size += (-size)&(alignment-1);""")
    source=replace(source,"""  size_t current_page_used_aligned = rex::RoundUpPow2(current_page_used_, alignment);
  if (current_page_used_aligned + size > page_size_ || !writable_first_) {""","""  const size_t padding=(-current_page_used_)&(alignment-1);
  size_t current_page_used_aligned=0;
  const bool fits=current_page_used_<=page_size_ &&
      padding<=page_size_-current_page_used_ &&
      size<=page_size_-current_page_used_-padding;
  if (fits) current_page_used_aligned=current_page_used_+padding;
  if (!fits || !writable_first_) {""")
    source=replace(source,"""    if (!writable_first_) {
      std::unique_ptr<Page> created = CreatePageImplementation();""","""    // The old current page has already been retired. Reset its counters
    // before allocation, including the path where the host runs out of memory.
    current_page_used_=0;
    current_page_used_aligned=0;
    current_page_flushed_=0;
    if (!writable_first_) {
      std::unique_ptr<Page> created = CreatePageImplementation();""")
    source=replace(source,"""    current_page_used_ = 0;
    current_page_used_aligned = 0;
    current_page_flushed_ = 0;
  }
  writable_first_->last_submission_index""","""  }
  writable_first_->last_submission_index""")
    source=replace(source,"""  REX_ASSERT(rex::is_pow2(alignment));
  size = rex::RoundUpPow2(size, alignment);
  size = std::min(size, page_size_);
  size_t current_page_used_aligned = rex::RoundUpPow2(current_page_used_, alignment);
  if (current_page_used_aligned + alignment <= page_size_) {
    size = std::min(size, (page_size_ - current_page_used_aligned) & ~(alignment - 1));
  }""","""  if (!size || !rex::is_pow2(alignment)) return nullptr;
  const size_t maximum=page_size_&~(alignment-1);
  if (!maximum) return nullptr;
  size=std::min(size,maximum);
  size+=(-size)&(alignment-1);
  const size_t padding=(-current_page_used_)&(alignment-1);
  if (writable_first_ && current_page_used_<=page_size_ &&
      padding<=page_size_-current_page_used_) {
    const size_t available=(page_size_-current_page_used_-padding)&~(alignment-1);
    if (available) size=std::min(size,available);
  }""")
    page_list=sdk/"src/gpu/xenos/host/page_list.h"
    pages=page_list.read_text()
    pages=replace(pages,"""  if (writable_last) {
    writable_last->next = submitted_first;
  } else {
    writable_first = submitted_first;
  }
  writable_last = submitted_last;""","""  // An empty submitted list must not discard the writable tail.
  if (submitted_first) {
    if (writable_last) writable_last->next=submitted_first;
    else writable_first=submitted_first;
    writable_last=submitted_last;
  }""")
    vk=sdk/"src/gpu/xenos/host/vulkan/vulkan_upload_buffer_pool.cpp"
    vulkan=replace(vk.read_text(),
        """u32 memory_type_expanded = objects::ChooseHostMemoryType(
            vulkan_device_->GetMemoryTypes(), memory_requirements.memoryTypeBits, false);""",
        """u32 memory_type_expanded = objects::ChooseHostMemoryType(
            vulkan_device_->GetMemoryTypes(), memory_requirements_expanded.memoryTypeBits, false);""")
    dx=sdk/"src/gpu/xenos/host/d3d12/d3d12_upload_buffer_pool.cpp"
    d3d=replace(dx.read_text(),"""    buffer->Release();
    return nullptr;""","""    // ComPtr owns this reference and releases it on scope exit.
    return nullptr;""")
    # D3D12 has the same shared-memory validity ordering bug as Vulkan.
    shared=sdk/"src/gpu/xenos/d3d12/shared_memory.cpp"
    sm=replace(shared.read_text(),"""      MarkRangeValid(upload_range_start << GetPageSizeLog2(), static_cast<u32>(upload_buffer_size),
                     false);
      const u8* upload_source =
          GetPhysicalForRead(GetMemory(), upload_range_start << GetPageSizeLog2(),
                             static_cast<u32>(upload_buffer_size));
      if (!upload_source) {
        return false;
      }
      std::memcpy(upload_buffer_mapping, upload_source, upload_buffer_size);""","""      const size_t page_bytes=size_t{1}<<GetPageSizeLog2();
      const size_t remaining=size_t{upload_range_length}<<GetPageSizeLog2();
      if (!upload_buffer_size || upload_buffer_size>remaining ||
          (upload_buffer_size&(page_bytes-1))) return false;
      const u8* upload_source=GetPhysicalForRead(GetMemory(),
          upload_range_start<<GetPageSizeLog2(),static_cast<u32>(upload_buffer_size));
      if (!upload_source) return false;
      MarkRangeValid(upload_range_start<<GetPageSizeLog2(),static_cast<u32>(upload_buffer_size),
                     false);
      std::memcpy(upload_buffer_mapping,upload_source,upload_buffer_size);""")
    cp=sdk/"src/gpu/xenos/d3d12/command_processor.cpp"
    cmd=replace(cp.read_text(),"#include <bit>","#include <array>\n#include <bit>")
    cmd=replace(cmd,"""  const Shader::ConstantRegisterMap& constant_map_vertex = vertex_shader->GetConstantRegisterMap();""",
        """  std::array<std::pair<u32,u32>,kVertexFetchCount> vertex_ranges{};
  std::array<u64,2> vertex_requested{};
  size_t vertex_range_count=0;
  const Shader::ConstantRegisterMap& constant_map_vertex = vertex_shader->GetConstantRegisterMap();""")
    cmd=replace(cmd,"""      u32 vfetch_index = i * 32 + j;
      u64 vfetch_bit = static_cast<u64>(1) << (vfetch_index & 63);
      if (vertex_buffers_in_sync_[vfetch_index >> 6] & vfetch_bit) {
        continue;
      }
      xenos::VertexFetch vfetch_constant = regs.GetVertexFetch(vfetch_index);""","""      const u32 vfetch_index=i*32+j;
      if (vfetch_index>=kVertexFetchCount) return false;
      const u64 vfetch_bit=u64{1}<<(vfetch_index&63);
      const xenos::VertexFetch vfetch_constant=regs.GetVertexFetch(vfetch_index);
      if ((vertex_buffers_in_sync_[vfetch_index>>6]&vfetch_bit) &&
          shared_memory_->IsRangeValid(vfetch_constant.address<<2,vfetch_constant.size<<2)) continue;
      vertex_buffers_in_sync_[vfetch_index>>6]&=~vfetch_bit;""")
    cmd=replace(cmd,"""      if (!shared_memory_->RequestRange(vfetch_constant.address << 2, vfetch_constant.size << 2)) {
        REXGPU_FAIL(false,
                    "Failed to request vertex buffer at 0x{:08X} (size {}) in the "
                    "shared memory",
                    vfetch_constant.address << 2, vfetch_constant.size << 2);
      }
      vertex_buffers_in_sync_[vfetch_index >> 6] |= vfetch_bit;
    }
  }""","""      vertex_ranges[vertex_range_count++]={vfetch_constant.address<<2,vfetch_constant.size<<2};
      vertex_requested[vfetch_index>>6]|=vfetch_bit;
    }
  }
  if (vertex_range_count) {
    if (!shared_memory_->RequestRanges(vertex_ranges.data(),vertex_range_count)) return false;
    for (u32 i=0;i<vertex_requested.size();++i)
      vertex_buffers_in_sync_[i]|=vertex_requested[i];
  }""")
    for path,value in ((pool,source),(page_list,pages),(vk,vulkan),(dx,d3d),(shared,sm),(cp,cmd)):
        path.write_text(value)


def patch_texture_upload_retry(sdk):
    base=sdk/"src/gpu/xenos/pipeline/texture"
    h=base/"cache.h"
    h.write_text(replace(h.read_text(),"virtual void RequestTextures(u32 used_texture_mask);",
        "virtual bool RequestTextures(u32 used_texture_mask);"))
    c=base/"cache.cpp"
    s=replace(c.read_text(),"void TextureCache::RequestTextures(u32 used_texture_mask) {",
        "bool TextureCache::RequestTextures(u32 used_texture_mask) {")
    s=replace(s,"""  if (batched_shared_memory_request_succeeded) {
    for (const PendingTextureLoad& pending_load : pending_texture_loads) {
      CommitPreparedTextureLoad(pending_load);
    }
  } else {
    for (const PendingTextureLoad& pending_load : pending_texture_loads) {
      if (pending_load.texture != nullptr) {
        LoadTextureData(*pending_load.texture);
      }
    }
  }
  if (bindings_changed) {
    UpdateHostTextureBindings(bindings_changed);
  }
}""","""  bool uploaded=true;
  if (batched_shared_memory_request_succeeded) {
    for (const PendingTextureLoad& pending_load : pending_texture_loads) {
      if (!CommitPreparedTextureLoad(pending_load)) uploaded=false;
    }
  } else {
    for (const PendingTextureLoad& pending_load : pending_texture_loads) {
      if (pending_load.texture && !LoadTextureData(*pending_load.texture)) uploaded=false;
    }
  }
  if (!uploaded) {
    // Failed untile/upload is not a usable texture binding. Retain the
    // cache objects and their outdated bits, but retry binding next draw.
    // Also publish any invalid-register transitions in this request.
    ResetTextureBindings();
    if (bindings_changed) UpdateHostTextureBindings(bindings_changed);
    return false;
  }
  if (bindings_changed) {
    UpdateHostTextureBindings(bindings_changed);
  }
  return true;
}""")
    c.write_text(s)
    # Both backends transition images for sampling only after base upload
    # completion. Unsupported texture creation keeps its existing null
    # binding policy; the failure above covers actual allocated textures.
    for folder,cls,tail,failure in (
        ("vulkan","VulkanTextureCache","VkImageView VulkanTextureCache::GetActiveBindingOrNullImageView",
         'return draw_fail("texture_upload");'),
        ("d3d12","D3D12TextureCache","bool D3D12TextureCache::IsActiveTextureSRVKeysUpToDate",
         "return false;")):
        root=sdk/"src/gpu/xenos"/folder
        h=root/"texture_cache.h"
        h.write_text(replace(h.read_text(),"void RequestTextures(u32 used_texture_mask) override;",
            "bool RequestTextures(u32 used_texture_mask) override;"))
        c=root/"texture_cache.cpp"
        s=replace(c.read_text(),f"void {cls}::RequestTextures(u32 used_texture_mask) {{",
            f"bool {cls}::RequestTextures(u32 used_texture_mask) {{")
        s=replace(s,"  TextureCache::RequestTextures(used_texture_mask);",
            "  if (!TextureCache::RequestTextures(used_texture_mask)) return false;")
        s=replace(s,"\n}\n\n"+tail,"\n  return true;\n}\n\n"+tail)
        c.write_text(s)
        cp=root/"command_processor.cpp"
        cmd=replace(cp.read_text(),"  texture_cache_->RequestTextures(used_texture_mask);",
            "  if (!texture_cache_->RequestTextures(used_texture_mask)) "+failure)
        # The normal swap path ends the frame even without a presentation.
        # A missing swap texture used to skip that cleanup entirely.
        if folder=="vulkan":
            cmd=replace(cmd,'''    REXGPU_ERROR("XELOG_GPU PRESENT: swap_texture_view=NULL");
    return;''','''    REXGPU_ERROR("XELOG_GPU PRESENT: swap_texture_view=NULL");
    EndSubmission(true);
    return;''')
            cmd=replace(cmd,'''        // Everything submits before the image returns to the presenter, release barrier included.
        EndSubmission(true);
        return true;''','''        // Do not publish an image whose GPU submission failed.
        return EndSubmission(true);''')
        else:
            cmd=replace(cmd,'''        fetch.dword_0, fetch.dword_1, fetch.dword_2, fetch.dword_3, fetch.dword_4, fetch.dword_5);
    return;
  }
  D3D12_RESOURCE_DESC swap_texture_desc''','''        fetch.dword_0, fetch.dword_1, fetch.dword_2, fetch.dword_3, fetch.dword_4, fetch.dword_5);
    EndSubmission(true);
    return;
  }
  D3D12_RESOURCE_DESC swap_texture_desc''')
            cmd=replace(cmd,'''        // Submit all commands before returning the image, as the presenter submits its own after.
        SubmitBarriers();
        EndSubmission(true);
        return true;''','''        // Submit all commands before returning the image, as the presenter submits its own after.
        SubmitBarriers();
        return EndSubmission(true);''')
        cp.write_text(cmd)

def patch(sdk,tests):
    patch_upload_resources(sdk)
    patch_texture_upload_retry(sdk)
    p=sdk/"src/gpu/xenos/command_processor.cpp"
    source=p.read_text()
    source=replace(source,"""void CommandProcessor::InitializeRingBuffer(u32 ptr, u32 size_log2) {
  CallInThreadNoWait([this, ptr, size_log2]() {
    read_ptr_index_ = 0;
    primary_buffer_ptr_ = ptr;
    primary_buffer_size_ = static_cast<u32>(1) << (size_log2 + 3);
  });
}""","""void CommandProcessor::InitializeRingBuffer(u32 ptr, u32 size_log2) {
  // Reprogramming the primary ring starts a new hardware queue. The old
  // read/write indices and its writeback address belong to the old queue.
  // Serialize initialization before the producer can publish new WPTR.
  CallInThreadAndWait([this, ptr, size_log2]() {
    const auto old_write=write_ptr_index_.load();
    REXGPU_INFO("METRO_GPU ring_init old_base={:08X} old_size={:08X} old_read={:08X} old_write={:08X} old_writeback={:08X} new_base={:08X} size_log2={}",
                primary_buffer_ptr_,primary_buffer_size_,read_ptr_index_,old_write,
                read_ptr_writeback_ptr_,ptr,size_log2);
    if (primary_buffer_size_ && read_ptr_index_!=old_write && old_write!=0xBAADF00D)
      REXGPU_WARN("METRO_GPU explicit ring reinitialization with outstanding old commands");
    read_ptr_index_=0;
    write_ptr_index_.store(0);
    read_ptr_writeback_ptr_=0;
    read_ptr_update_freq_=0;
    primary_buffer_ptr_=ptr;
    primary_buffer_size_=static_cast<u32>(1) << (size_log2+3);
  });
}""")
    source=replace(source,"""void CommandProcessor::EnableReadPointerWriteBack(u32 ptr, u32 block_size_log2) {
  CallInThreadNoWait([this, ptr, block_size_log2]() {
    read_ptr_writeback_ptr_ = ptr;
    read_ptr_update_freq_ = static_cast<u32>(1) << block_size_log2 >> 2;
  });
}""","""void CommandProcessor::EnableReadPointerWriteBack(u32 ptr, u32 block_size_log2) {
  CallInThreadAndWait([this, ptr, block_size_log2]() {
    read_ptr_writeback_ptr_=ptr;
    read_ptr_update_freq_=static_cast<u32>(1) << block_size_log2 >> 2;
    if (ptr) StoreReleaseHost(physical_memory_,ptr,read_ptr_index_);
    REXGPU_INFO("METRO_GPU ring_writeback base={:08X} address={:08X} read={:08X}",
                primary_buffer_ptr_,ptr,read_ptr_index_);
  });
}""")
    source=replace(source,'      REXGPU_ERROR("primary ring buffer failed to execute a packet");',
        '''      REXGPU_ERROR("primary ring buffer failed to execute a packet");
      REXGPU_ERROR("METRO_GPU ring_fault base={:08X} size={:08X} read={:08X} write={:08X} packet_end={:08X} bytes_left={:08X} writeback={:08X}",
                   primary_buffer_ptr_,primary_buffer_size_,read_index,write_index,
                   reader.GetReadOffset(),reader.GetReadCount(),read_ptr_writeback_ptr_);''')
    source=replace(source,'REXGPU_FAIL(false, "ExecutePacketType3 overflow (read count {:08X}, packet count {:08X})",\n                reader->GetReadCount(), count * sizeof(u32));',
        '''REXGPU_FAIL(false, "ExecutePacketType3 overflow (read count {:08X}, packet count {:08X}, header {:08X}, opcode {:02X}, data offset {:08X})",
                reader->GetReadCount(), count * sizeof(u32),packet,opcode,data_start_offset);''')
    # WAIT_REG_MEM deliberately returns false when Shutdown stops the worker.
    # Unwind every enclosing stream without asserting or publishing completion
    # for commands that were not executed. Keep live packet failures fatal.
    source=replace(source,"    read_ptr_index_ = ExecutePrimaryBuffer(read_ptr_index_, write_ptr_index);\n\n    if (read_ptr_writeback_ptr_) {",
        """    const auto completed_index=ExecutePrimaryBuffer(read_ptr_index_, write_ptr_index);
    if (!worker_running_) break;
    read_ptr_index_=completed_index;

    if (read_ptr_writeback_ptr_) {""")
    for marker in ("primary ring buffer failed to execute a packet",
                   "indirect buffer failed to execute a packet",
                   "ExecutePacket failed to execute a packet"):
        source=replace(source,'    if (!ExecutePacket(&reader)) {\n      REXGPU_ERROR("'+marker+'");',
            '    if (!worker_running_) break;\n    if (!ExecutePacket(&reader)) {\n      if (!worker_running_) {\n        REXGPU_INFO("METRO_GPU packet_stream_cancelled during shutdown");\n        break;\n      }\n      REXGPU_ERROR("'+marker+'");')
    source=replace(source,"  OnPrimaryBufferEnd();\n\n  return write_index;",
        """  if (!worker_running_) return read_index;
  OnPrimaryBufferEnd();

  return write_index;""")
    source=replace(source,"  ExecuteIndirectBuffer(GPUToCPU(list_ptr), list_length);\n  return true;",
        "  ExecuteIndirectBuffer(GPUToCPU(list_ptr), list_length);\n  return worker_running_;")
    # In Release, the old void indirect executor allowed a failed child to
    # report success to its parent; the primary queue then published WPTR
    # even when the remainder was never executed. Quarantine the faulted
    # ring generation until an explicit guest ring reinitialization.
    source=replace(source,"    RunPendingFns();\n\n    u32 write_ptr_index = write_ptr_index_.load();",
        """    RunPendingFns();

    if (primary_faulted_) {
      // Keep the worker alive for shutdown and explicit ring reprogramming,
      // but do not repeatedly execute a partially consumed command stream.
      rex::platform::Wait(write_ptr_index_event_.get(), true, std::chrono::milliseconds(5));
      continue;
    }
    u32 write_ptr_index = write_ptr_index_.load();""")
    source=replace(source,"    if (!worker_running_) break;\n    read_ptr_index_=completed_index;",
        "    if (!worker_running_) break;\n    if (primary_faulted_) continue;\n    read_ptr_index_=completed_index;")
    source=replace(source,"    read_ptr_index_=0;\n    write_ptr_index_.store(0);",
        "    primary_faulted_=false;\n    read_ptr_index_=0;\n    write_ptr_index_.store(0);")
    source=replace(source,"    primary_buffer_size_=static_cast<u32>(1) << (size_log2+3);",
        """    if (size_log2>28) {
      primary_buffer_size_=0;
      primary_faulted_=true;
      REXGPU_ERROR("METRO_GPU invalid ring size_log2={}",size_log2);
      return;
    }
    primary_buffer_size_=static_cast<u32>(1) << (size_log2+3);""")
    source=replace(source,"  u8* primary_buffer =\n      GetPhysicalForWrite(physical_memory_, primary_buffer_ptr_, primary_buffer_size_);",
        """  if (!primary_buffer_size_ || read_index>=primary_buffer_size_/sizeof(u32) ||
      write_index>=primary_buffer_size_/sizeof(u32)) {
    primary_faulted_=true;
    REXGPU_ERROR("METRO_GPU invalid ring indices read={} write={} bytes={}",
                 read_index,write_index,primary_buffer_size_);
    return read_index;
  }
  u8* primary_buffer =
      GetPhysicalForWrite(physical_memory_, primary_buffer_ptr_, primary_buffer_size_);""")
    source=replace(source,'    REXGPU_ERROR("primary ring buffer is outside physical memory");\n    return write_index;',
        '    REXGPU_ERROR("primary ring buffer is outside physical memory");\n    primary_faulted_=true;\n    return read_index;')
    source=replace(source,"reader.GetReadOffset(),reader.GetReadCount(),read_ptr_writeback_ptr_);\n      REX_ASSERT_ALWAYS();\n      break;",
        "reader.GetReadOffset(),reader.GetReadCount(),read_ptr_writeback_ptr_);\n      primary_faulted_=true;\n      return read_index;")
    source=replace(source,"void CommandProcessor::ExecuteIndirectBuffer(u32 ptr, u32 count) {",
        """bool CommandProcessor::ExecuteIndirectBuffer(u32 ptr, u32 count) {
  if (!count) return true;
  // The PM4 indirect size field is 20 bits; reject invalid callers before
  // multiplying the count or creating a zero-capacity RingBuffer.
  if (count>0xFFFFF) return false;""")
    source=replace(source,'    REXGPU_ERROR("indirect buffer is outside physical memory");\n    return;',
        '    REXGPU_ERROR("indirect buffer is outside physical memory");\n    return false;')
    source=replace(source,'      REXGPU_ERROR("indirect buffer failed to execute a packet");\n      REX_ASSERT_ALWAYS();\n      break;\n    }\n  } while (reader.GetReadCount());\n}',
        '      REXGPU_ERROR("indirect buffer failed to execute a packet");\n      return false;\n    }\n  } while (reader.GetReadCount());\n  return worker_running_;\n}')
    source=replace(source,"  u32 list_ptr = CPUToGPU(reader->ReadAndSwap<u32>());\n  u32 list_length = reader->ReadAndSwap<u32>();\n  REX_ASSERT((list_length & ~0xFFFFF) == 0);\n  list_length &= 0xFFFFF;\n  ExecuteIndirectBuffer(GPUToCPU(list_ptr), list_length);\n  return worker_running_;",
        """  if (count!=2) REXGPU_FAIL(false,"Invalid PM4 indirect packet count {}",count);
  u32 list_ptr = CPUToGPU(reader->ReadAndSwap<u32>());
  u32 list_length = reader->ReadAndSwap<u32>();
  if (list_length & ~0xFFFFF) REXGPU_FAIL(false,"Invalid PM4 indirect length {}",list_length);
  return ExecuteIndirectBuffer(GPUToCPU(list_ptr),list_length);""")
    source=replace(source,"bool CommandProcessor::ExecutePacket(memory::RingBuffer* reader) {\n  const u32 packet",
        "bool CommandProcessor::ExecutePacket(memory::RingBuffer* reader) {\n  if (reader->GetReadCount()<sizeof(u32)) return false;\n  const u32 packet")
    source=replace(source,"bool CommandProcessor::ExecutePacketType1(memory::RingBuffer* reader, u32 packet) {\n  u32 reg_index_1",
        """bool CommandProcessor::ExecutePacketType1(memory::RingBuffer* reader, u32 packet) {
  if (reader->GetReadCount()<2*sizeof(u32))
    REXGPU_FAIL(false,"Truncated PM4 type-1 packet");
  u32 reg_index_1""")
    # Validate fixed-layout payloads before any handler reads from the next
    # packet. These sizes are the pinned SDK's actual consumed word counts.
    source=replace(source,"  bool result = false;\n  switch (opcode) {",
        """  u32 required_count=0;
  switch (opcode) {
    case PM4_INTERRUPT:
    case PM4_INVALIDATE_STATE:
    case PM4_VIZ_QUERY:
    case PM4_SET_BIN_MASK_LO:
    case PM4_SET_BIN_MASK_HI:
    case PM4_SET_BIN_SELECT_LO:
    case PM4_SET_BIN_SELECT_HI:
    case PM4_CONTEXT_UPDATE:
    case PM4_WAIT_FOR_IDLE: required_count=1; break;
    case PM4_REG_TO_MEM:
    case PM4_EVENT_WRITE_EXT:
    case PM4_IM_LOAD:
    case PM4_SET_BIN_MASK:
    case PM4_SET_BIN_SELECT: required_count=2; break;
    case PM4_REG_RMW:
    case PM4_EVENT_WRITE_SHD:
    case PM4_LOAD_ALU_CONSTANT: required_count=3; break;
    case PM4_WAIT_REG_MEM: required_count=5; break;
    case PM4_COND_WRITE: required_count=6; break;
    default: break;
  }
  if (required_count && count!=required_count)
    REXGPU_FAIL(false,"Invalid fixed PM4 payload opcode {:02X} words {} expected {}",opcode,count,required_count);
  if ((opcode==PM4_XE_SWAP && count<4) ||
      (opcode==PM4_IM_LOAD_IMMEDIATE && count<2))
    REXGPU_FAIL(false,"Truncated PM4 payload opcode {:02X} words {}",opcode,count);

  bool result = false;
  switch (opcode) {""")
    source=replace(source,"""  REX_ASSERT(reader->GetReadOffset() ==
             (data_start_offset + (count * sizeof(u32))) % reader->GetCapacity());
  return result;""",
        """  if (result && reader->GetReadOffset()!=
       (data_start_offset+(count*sizeof(u32)))%reader->GetCapacity())
    REXGPU_FAIL(false,"PM4 handler consumed wrong payload size opcode {:02X} words {}",opcode,count);
  return result;""")
    # The loader copies raw big-endian ucode synchronously. If the inline
    # payload wraps, collect both ring ranges before passing it to the loader.
    source=replace(source,"""  REX_ASSERT(start == 0);
  REX_ASSERT(reader->GetReadCount() >= size_dwords * 4);
  REX_ASSERT(count - 2 >= size_dwords);
  auto shader = LoadShader(shader_type, static_cast<u32>(reader->GetReadPtr()),
                           reinterpret_cast<u32*>(reader->GetBuffer() + reader->GetReadOffset()),
                           size_dwords);""",
        """  if (start!=0 || size_dwords!=count-2 ||
      reader->GetReadCount()<size_dwords*sizeof(u32) ||
      (shader_type!=xenos::ShaderType::kVertex && shader_type!=xenos::ShaderType::kPixel))
    REXGPU_FAIL(false,"Invalid immediate shader payload");
  const auto shader_address=static_cast<u32>(reader->GetReadPtr());
  const auto byte_count=size_dwords*sizeof(u32);
  const u32* shader_words=reinterpret_cast<const u32*>(reader->GetBuffer()+reader->GetReadOffset());
  std::vector<u32> wrapped;
  if (byte_count>reader->GetCapacity()-reader->GetReadOffset()) {
    wrapped.resize(size_dwords);
    const auto range=reader->BeginRead(byte_count);
    std::memcpy(wrapped.data(),range.first,range.first_length);
    std::memcpy(reinterpret_cast<u8*>(wrapped.data())+range.first_length,
                range.second,range.second_length);
    shader_words=wrapped.data();
  }
  auto shader=LoadShader(shader_type,shader_address,shader_words,size_dwords);""")
    # The SDK's circular offsets represent full and empty as the same pair.
    # Linear PM4 submissions must explicitly mark a full read span, rather
    # than relying on a forced first read of an apparently empty ring.
    source=replace(source,"  reader.SetWriteOffset(count * sizeof(u32));\n  do {",
        "  reader.SetFullReadRange();\n  do {") if source.count("  reader.SetWriteOffset(count * sizeof(u32));\n  do {")==1 else source.replace(
        "  reader.SetWriteOffset(count * sizeof(u32));\n  do {","  reader.SetFullReadRange();\n  do {")
    if source.count("  reader.SetFullReadRange();")!=2:
        raise ValueError("expected two original linear PM4 readers")
    source=replace(source,"void CommandProcessor::ExecutePacket(u32 ptr, u32 count) {\n  u8* packet_buffer",
        """void CommandProcessor::ExecutePacket(u32 ptr, u32 count) {
  if (!count || count>0xFFFFF) return;
  u8* packet_buffer""")
    stream=sdk/"include/rex/memory/stream.h"
    sh=stream.read_text()
    sh=replace(sh,"  bool IsEmpty() const { return read_offset_ == write_offset_; }",
        "  bool IsEmpty() const { return !full_read_span_ && read_offset_ == write_offset_; }")
    sh=replace(sh,"  void SetReadOffset(size_t offset) { read_offset_ = static_cast<RingSizeT>(offset) % capacity_; }",
        "  void SetReadOffset(size_t offset) { full_read_span_=false; read_offset_ = static_cast<RingSizeT>(offset) % capacity_; }")
    sh=replace(sh,"  RingSizeT GetReadCount() const {\n    RingSizeT read_offs",
        "  RingSizeT GetReadCount() const {\n    if (full_read_span_) return capacity_;\n    RingSizeT read_offs")
    sh=replace(sh,"  void SetWriteOffset(size_t offset) { write_offset_ = static_cast<RingSizeT>(offset) % capacity_; }",
        """  void SetWriteOffset(size_t offset) { full_read_span_=false; write_offset_ = static_cast<RingSizeT>(offset) % capacity_; }

  // A linear input occupies the entire backing span. The normal circular
  // offset pair (0,0) would otherwise be indistinguishable from empty.
  // This is read-only initialization, consumed on the first actual read.
  void SetFullReadRange() {
    read_offset_=write_offset_=0;
    full_read_span_=capacity_!=0;
  }""")
    sh=replace(sh,"  RingSizeT GetWriteCount() const {\n    RingSizeT read_offs",
        "  RingSizeT GetWriteCount() const {\n    if (full_read_span_) return 0;\n    RingSizeT read_offs")
    sh=replace(sh,"  RingSizeT write_offset_ = 0;\n};\n\n/** Reads a 32 bit value",
        "  RingSizeT write_offset_ = 0;\n  bool full_read_span_ = false;\n};\n\n/** Reads a 32 bit value")
    sh=replace(sh,"  REX_ASSERT(capacity_ >= 4);\n  RingSizeT read_offs",
        "  REX_ASSERT(capacity_ >= 4);\n  full_read_span_=false;\n  RingSizeT read_offs")
    rb=sdk/"src/base/ring_buffer.cpp"
    rs=rb.read_text()
    rs=replace(rs,"void RingBuffer::AdvanceRead(size_t count) {\n  RingSizeT cnt",
        "void RingBuffer::AdvanceRead(size_t count) {\n  if (count) full_read_span_=false;\n  RingSizeT cnt")
    rs=replace(rs,"void RingBuffer::EndRead(ReadRange read_range) {\n  if (read_range.second)",
        "void RingBuffer::EndRead(ReadRange read_range) {\n  if (read_range.first_length || read_range.second_length) full_read_span_=false;\n  if (read_range.second)")
    rs=replace(rs,"  RingSizeT cnt = static_cast<RingSizeT>(count);\n\n  if (read_offset_ < write_offset_) {",
        "  full_read_span_=false;\n  RingSizeT cnt = static_cast<RingSizeT>(count);\n\n  if (read_offset_ < write_offset_) {")
    stream.write_text(sh);rb.write_text(rs)
    h=sdk/"src/gpu/xenos/command_processor.h"
    header=h.read_text()
    header=replace(header,"  void ExecuteIndirectBuffer(u32 ptr, u32 length);",
        "  bool ExecuteIndirectBuffer(u32 ptr, u32 length);")
    header=replace(header,"  u32 primary_buffer_size_ = 0;",
        "  u32 primary_buffer_size_ = 0;\n  // Worker-owned: a failed ring cannot publish completion until reprogrammed.\n  bool primary_faulted_ = false;")
    # Match only the public method's stale asynchronous documentation.
    header=replace(header,"read index is 0 once it returns to its loop, and the call does not wait for the worker.",
        "read and write indices are reset before the call returns, and the old writeback is retired.")
    header=replace(header,"Enables writing the read pointer back to memory. The worker applies it at its next loop, and\n   * the call does not wait for the worker.",
        "Enables writing the read pointer back to memory. Publishes the current read index before\n   * returning, so the producer may safely start the new queue.")
    t=sdk/"tests/unit/gpu/fence_endianness_test.cpp"
    test=t.read_text()
    if "metro_gpu_ring" in test:raise ValueError("already staged")
    # Opt-in bounded diagnostics for guest text clipping at 720p.  No draw
    # state is modified and no vertex data, textures or strings are logged.
    vk=sdk/"src/gpu/xenos/vulkan/command_processor.cpp"
    v=vk.read_text()
    v=replace(v,"#include <cstdint>","#include <cstdint>\n#include <cstdlib>\n#include <set>")
    v=replace(v,"  UpdateDynamicState(viewport_info, primitive_polygonal, normalized_depth_control);",r"""  UpdateDynamicState(viewport_info, primitive_polygonal, normalized_depth_control);

  // This is after guest scissor conversion, before the actual draw.
  // Keep a bounded census of distinct draw states intersecting the top UI band.
  static const bool metro_clip_trace = [] {
    const char* v = std::getenv("X360_METRO_TEXT_CLIP_TRACE");
    return v && v[0] == '1' && !v[1];
  }();
  if (metro_clip_trace && draw_resolution_scale_x == 1 && draw_resolution_scale_y == 1) {
    draw_state::Scissor clip;
    draw_state::GetScissor(regs, clip);
    if (clip.offset[1] < 180 && clip.offset[1] + clip.extent[1] > 80) {
      const auto wt = regs.Get<xenos::reg::PA_SC_WINDOW_SCISSOR_TL>().value;
      const auto wb = regs.Get<xenos::reg::PA_SC_WINDOW_SCISSOR_BR>().value;
      const auto st = regs.Get<xenos::reg::PA_SC_SCREEN_SCISSOR_TL>().value;
      const auto sb = regs.Get<xenos::reg::PA_SC_SCREEN_SCISSOR_BR>().value;
      const auto wo = regs.Get<xenos::reg::PA_SC_WINDOW_OFFSET>().value;
      const auto vs = vertex_shader->GetUcodeDataHash();
      const u64 ps = pixel_shader ? pixel_shader->GetUcodeDataHash() : 0;
      const auto cl = regs.Get<xenos::reg::PA_CL_CLIP_CNTL>();
      const auto vertex_kill = vertex_shader->GetWritesPointSizeEdgeFlagKillVertex();
      const auto key = std::array<u64, 20>{
        vs, ps, index_count, static_cast<u32>(prim_type), wt, wb, st, sb, wo,
        clip.offset[0], clip.offset[1], clip.extent[0], clip.extent[1],
        viewport_info.xy_offset[0], viewport_info.xy_offset[1],
        viewport_info.xy_extent[0], viewport_info.xy_extent[1],
        regs.Get<xenos::reg::RB_SURFACE_INFO>().surface_pitch, cl.value, vertex_kill};
      static thread_local std::set<std::array<u64, 20>> seen;
      if (seen.size() < 512 && seen.insert(key).second) {
        REXGPU_INFO("METRO_TEXT_CLIP seq={} vs={:016X} ps={:016X} indices={} prim={} window_tl={:08X} window_br={:08X} screen_tl={:08X} screen_br={:08X} window_offset={:08X} x={} y={} w={} h={} viewport_x={} viewport_y={} viewport_w={} viewport_h={} pitch={} clip_control={:08X} user_clip_mask={} cull_only={} clip_disabled={} vertex_kill_or={} shader_point_edge_kill={}",
          seen.size(), vs, ps, index_count, static_cast<u32>(prim_type), wt, wb, st, sb, wo,
          clip.offset[0], clip.offset[1], clip.extent[0], clip.extent[1],
          viewport_info.xy_offset[0], viewport_info.xy_offset[1],
          viewport_info.xy_extent[0], viewport_info.xy_extent[1],
          regs.Get<xenos::reg::RB_SURFACE_INFO>().surface_pitch,cl.value,
          static_cast<unsigned>(cl.ucp_ena),static_cast<unsigned>(cl.ucp_cull_only_ena),
          static_cast<unsigned>(cl.clip_disable),static_cast<unsigned>(cl.vtx_kill_or),vertex_kill);
      }
    }
  }""")
    # Separate ordered per-frame draw evidence from the deduplicated clip
    # census. Log the two observed text pixel shaders and their clip planes.
    v=replace(v,"  // Barriers submit after all commands that may dispatch or copy, then the render pass resumes.",r"""  if (metro_clip_trace && draw_resolution_scale_x == 1 && draw_resolution_scale_y == 1 &&
      vertex_shader->GetUcodeDataHash() == 0xD2A767E3841B7716ull &&
      pixel_shader && (pixel_shader->GetUcodeDataHash() == 0x1429DDC4231217E0ull ||
                       pixel_shader->GetUcodeDataHash() == 0x1EA41E58BC01C5FBull)) {
    static thread_local u64 trace_frame=0;
    static thread_local u32 trace_draw=0;
    if (trace_frame != frame_current_) {
      trace_frame=frame_current_;
      trace_draw=0;
    }
    const u32 ordinal=++trace_draw;
    // Capture early frames, then periodic frames throughout navigation.
    // The limit is per frame; no dedup across differing labels or states.
    if (ordinal <= 64 && (trace_frame <= 120 || trace_frame % 30 == 0)) {
      draw_state::Scissor clip;
      draw_state::GetScissor(regs,clip);
      const auto clip_control = regs.Get<xenos::reg::PA_CL_CLIP_CNTL>();
      REXGPU_INFO("METRO_TEXT_DRAW frame={} ordinal={} ps={:016X} guest_vertices={} host_vertices={} guest_prim={} index_kind={} x={} y={} w={} h={} viewport_x={} viewport_y={} viewport_w={} viewport_h={} clip_control={:08X}",
        trace_frame,ordinal,pixel_shader->GetUcodeDataHash(),primitive_processing_result.guest_draw_vertex_count,
        primitive_processing_result.host_draw_vertex_count,static_cast<u32>(prim_type),
        static_cast<u32>(primitive_processing_result.index_buffer_type),
        clip.offset[0],clip.offset[1],clip.extent[0],clip.extent[1],
        viewport_info.xy_offset[0],viewport_info.xy_offset[1],
        viewport_info.xy_extent[0],viewport_info.xy_extent[1],clip_control.value);
      if (!clip_control.clip_disable) {
        u32 packed = 0;
        for (u32 plane = 0; plane < 6; ++plane) {
          if (!(clip_control.ucp_ena & (1u << plane))) continue;
          const auto first = std::to_underlying(xenos::Register::PA_CL_UCP_0_X) + plane * 4;
          const auto& host_plane = system_constants_.user_clip_planes[packed++];
          REXGPU_INFO("METRO_TEXT_PLANE frame={} ordinal={} plane={} guest={},{},{},{} host={},{},{},{}",
            trace_frame,ordinal,plane,regs.Get<f32>(first),regs.Get<f32>(first+1),
            regs.Get<f32>(first+2),regs.Get<f32>(first+3),
            host_plane[0],host_plane[1],host_plane[2],host_plane[3]);
        }
      }
    }
  }

  // Barriers submit after all commands that may dispatch or copy, then the render pass resumes.""")
    # Match the original vertex translator's cull-distance interface for
    # every primitive. Reject if ANY plane is negative for ALL vertices.
    helper=sdk/"src/gpu/xenos/geometry_cull.h"
    if helper.exists():raise ValueError("geometry cull helper already staged")
    helper.write_text("""#pragma once

namespace rex::gpu {
constexpr unsigned GeometryInputCullDistanceCount(bool user_cull,
                                                  unsigned user_count,
                                                  bool vertex_kill_and) {
  return (user_cull?user_count:0u)+unsigned(vertex_kill_and);
}

// Preconditions: first_plane<plane_count and vertex_count>0.
// Both the SPIR-V builder and the native boolean regression use this fold.
template<class Sample,class All,class Any>
auto GeometryAnyCullPlane(unsigned first_plane,unsigned plane_count,
                          unsigned vertex_count,Sample sample,All all,Any any) {
  auto reduce_plane=[&](unsigned plane) {
    auto result=sample(plane,0u);
    for(unsigned v=1;v<vertex_count;++v)result=all(result,sample(plane,v));
    return result;
  };
  auto result=reduce_plane(first_plane);
  for(unsigned p=first_plane+1;p<plane_count;++p)result=any(result,reduce_plane(p));
  return result;
}
}
""")
    pipeline=sdk/"src/gpu/xenos/vulkan/pipeline_cache.cpp"
    ps=pipeline.read_text()
    ps=replace(ps,'#include "gpu/xenos/draw_state.h"',
        '#include "gpu/xenos/draw_state.h"\n#include "gpu/xenos/geometry_cull.h"')
    ps=replace(ps,"  u32 cull_distance_count = point_user_cull_distance_count + key.has_vertex_kill_and;",
        """  const u32 cull_distance_count=GeometryInputCullDistanceCount(
      key.user_clip_plane_cull,key.user_clip_plane_count,key.has_vertex_kill_and);""")
    ps=replace(ps,"""    spv::Id cull_condition = spv::NoResult;
    u32 cull_distance_start = point_recalculate_cull_distances ? point_user_cull_distance_count : 0;
    if (cull_distance_start < cull_distance_count) {
      for (u32 i = cull_distance_start; i < cull_distance_count; ++i) {
        for (u32 j = 0; j < input_primitive_vertex_count; ++j) {
          id_vector_temp.clear();
          id_vector_temp.push_back(builder.makeIntConstant(static_cast<i32>(j)));
          id_vector_temp.push_back(const_member_in_gl_per_vertex_cull_distance);
          id_vector_temp.push_back(builder.makeIntConstant(static_cast<i32>(i)));
          spv::Id cull_distance_is_negative = builder.createBinOp(
              spv::OpFOrdLessThan, type_bool,
              builder.createLoad(builder.createAccessChain(spv::StorageClassInput, in_gl_per_vertex,
                                                           id_vector_temp),
                                 spv::NoPrecision),
              const_float_0);
          if (cull_condition != spv::NoResult) {
            cull_condition = builder.createBinOp(spv::OpLogicalAnd, type_bool, cull_condition,
                                                 cull_distance_is_negative);
          } else {
            cull_condition = cull_distance_is_negative;
          }
        }
      }""","""    u32 cull_distance_start = point_recalculate_cull_distances ? point_user_cull_distance_count : 0;
    if (cull_distance_start < cull_distance_count) {
      const spv::Id cull_condition=GeometryAnyCullPlane(
          cull_distance_start,cull_distance_count,input_primitive_vertex_count,
          [&](u32 plane,u32 vertex) {
            id_vector_temp.clear();
            id_vector_temp.push_back(builder.makeIntConstant(static_cast<i32>(vertex)));
            id_vector_temp.push_back(const_member_in_gl_per_vertex_cull_distance);
            id_vector_temp.push_back(builder.makeIntConstant(static_cast<i32>(plane)));
            return builder.createBinOp(
                spv::OpFOrdLessThan,type_bool,
                builder.createLoad(builder.createAccessChain(spv::StorageClassInput,in_gl_per_vertex,
                                                             id_vector_temp),spv::NoPrecision),
                const_float_0);
          },
          [&](spv::Id lhs,spv::Id rhs) {
            return builder.createBinOp(spv::OpLogicalAnd,type_bool,lhs,rhs);
          },
          [&](spv::Id lhs,spv::Id rhs) {
            return builder.createBinOp(spv::OpLogicalOr,type_bool,lhs,rhs);
          });""")
    # Fetch-register equality is not a residency guarantee: CPU writes
    # can invalidate shared pages without changing the fetch descriptor.
    # Consult the authoritative page map under the existing watch lock.
    shared_h=sdk/"src/gpu/xenos/shared_memory.h"
    shared=shared_h.read_text()
    shared=replace(shared,"  bool RequestRange(u32 start, u32 length);",
        """  bool RequestRange(u32 start, u32 length);
  // A fetch descriptor may still match while its underlying pages are stale.
  bool IsRangeValid(u32 start,u32 length) const;""")
    shared_cpp=sdk/"src/gpu/xenos/shared_memory.cpp"
    sm=shared_cpp.read_text()
    sm=replace(sm,"bool SharedMemory::RequestRange(u32 start, u32 length) {",
        """bool SharedMemory::IsRangeValid(u32 start,u32 length) const {
  if (!length) return true;
  if (start>=kBufferSize || length>kBufferSize-start) return false;
  const u32 first=start>>page_size_log2_;
  const u32 last=(start+length-1)>>page_size_log2_;
  auto lock=AcquireLock();
  if ((last>>6)>=system_page_flags_valid_.size()) return false;
  for (u32 block=first>>6;block<=last>>6;++block) {
    u64 mask=UINT64_MAX;
    if (block==(first>>6)) mask&=UINT64_MAX<<(first&63);
    if (block==(last>>6)) mask&=UINT64_MAX>>(63-(last&63));
    if ((system_page_flags_valid_[block]&mask)!=mask) return false;
  }
  return true;
}

bool SharedMemory::RequestRange(u32 start, u32 length) {""")
    # The upload scan is page-granular. Merge at that granularity, too:
    # otherwise separate byte intervals in the same page can enqueue the
    # same page repeatedly, or produce overlapping upload ranges.
    sm=replace(sm,"    merged_ranges.emplace_back(start, length);",
        """    const u32 page_mask=(u32{1}<<page_size_log2_)-1;
    const u32 page_start=start&~page_mask;
    const u32 page_end=(start+length+page_mask)&~page_mask;
    merged_ranges.emplace_back(page_start,page_end-page_start);""")
    v=replace(v,"""      if (vertex_buffers_in_sync_[vfetch_index >> 6] & vfetch_bit) {
        continue;
      }
      xenos::VertexFetch vfetch_constant = regs.GetVertexFetch(vfetch_index);""",
        """      const xenos::VertexFetch vfetch_constant=regs.GetVertexFetch(vfetch_index);
      if ((vertex_buffers_in_sync_[vfetch_index >> 6]&vfetch_bit) &&
          shared_memory_->IsRangeValid(vfetch_constant.address<<2,vfetch_constant.size<<2)) {
        continue;
      }
      // A stale page must be requested even with an unchanged descriptor.
      vertex_buffers_in_sync_[vfetch_index >> 6]&=~vfetch_bit;""")
    # Batch the actual vertex residency requests for a single draw. The
    # shared page tracker merges them before recording any Vulkan copies.
    v=replace(v,"  const Shader::ConstantRegisterMap& constant_map_vertex = vertex_shader->GetConstantRegisterMap();",
        """  std::array<std::pair<u32,u32>,kVertexFetchCount> vertex_ranges{};
  std::array<u64,2> vertex_requested{};
  size_t vertex_range_count=0;
  const Shader::ConstantRegisterMap& constant_map_vertex = vertex_shader->GetConstantRegisterMap();""")
    v=replace(v,"""      u32 vfetch_index = i * 32 + j;
      u64 vfetch_bit""",
        """      u32 vfetch_index = i * 32 + j;
      if (vfetch_index>=kVertexFetchCount) return draw_fail("vertex_fetch_index");
      u64 vfetch_bit""")
    v=replace(v,"""      if (!shared_memory_->RequestRange(vfetch_constant.address << 2, vfetch_constant.size << 2)) {
        REXGPU_FAIL(false,
                    "Failed to request vertex buffer at 0x{:08X} (size {}) in the shared "
                    "memory",
                    vfetch_constant.address << 2, vfetch_constant.size << 2);
      }
      vertex_buffers_in_sync_[vfetch_index >> 6] |= vfetch_bit;
    }
  }

  u32 memexport_extent_start""",
        """      vertex_ranges[vertex_range_count++]={vfetch_constant.address<<2,vfetch_constant.size<<2};
      vertex_requested[vfetch_index>>6]|=vfetch_bit;
    }
  }
  if (vertex_range_count) {
    if (!shared_memory_->RequestRanges(vertex_ranges.data(),vertex_range_count))
      return draw_fail("vertex_shared_memory");
    // Publish residency only after all requested ranges succeed.
    for (u32 i=0;i<vertex_requested.size();++i)
      vertex_buffers_in_sync_[i]|=vertex_requested[i];
  }

  u32 memexport_extent_start""")
    # Source lookup must succeed before validity publication. Keep write
    # watching enabled before copying so later CPU writes invalidate it.
    # Reject a non-progressing partial allocation before marking anything.
    vulkan_shared=sdk/"src/gpu/xenos/vulkan/shared_memory.cpp"
    vs=vulkan_shared.read_text()
    vs=replace(vs,"""      MarkRangeValid(upload_range_start << GetPageSizeLog2(), static_cast<u32>(upload_buffer_size),
                     false);
      const u8* upload_source =
          GetPhysicalForRead(GetMemory(), upload_range_start << GetPageSizeLog2(),
                             static_cast<u32>(upload_buffer_size));
      if (!upload_source) {
        successful = false;
        break;
      }
      std::memcpy(upload_buffer_mapping, upload_source, upload_buffer_size);""",
        """      const VkDeviceSize page_bytes=VkDeviceSize{1}<<GetPageSizeLog2();
      const VkDeviceSize remaining=VkDeviceSize{upload_range_length}<<GetPageSizeLog2();
      if (!upload_buffer_size || upload_buffer_size>remaining ||
          (upload_buffer_size&(page_bytes-1))) {
        REXGPU_ERROR("Shared memory: invalid partial upload extent {}",upload_buffer_size);
        successful=false;
        break;
      }
      const u8* upload_source =
          GetPhysicalForRead(GetMemory(),upload_range_start<<GetPageSizeLog2(),
                             static_cast<u32>(upload_buffer_size));
      if (!upload_source) {
        successful=false;
        break;
      }
      MarkRangeValid(upload_range_start<<GetPageSizeLog2(),static_cast<u32>(upload_buffer_size),
                     false);
      std::memcpy(upload_buffer_mapping,upload_source,upload_buffer_size);""")
    vulkan_shared.write_text(vs)
    shared_h.write_text(shared)
    shared_cpp.write_text(sm)
    # Validate the physical span independently of a provider's pointer
    # implementation. The Xenos physical bus mirrors every 512 MiB.
    source=replace(source,"""    if (size_log2>28) {
      primary_buffer_size_=0;
      primary_faulted_=true;
      REXGPU_ERROR("METRO_GPU invalid ring size_log2={}",size_log2);
      return;
    }
    primary_buffer_size_=static_cast<u32>(1) << (size_log2+3);""",
        """    if (size_log2>26 || (ptr&3u) ||
        (u64{1}<<(size_log2+3))>u64{kPhysicalAddressMask}+1-(ptr&kPhysicalAddressMask)) {
      primary_buffer_size_=0;
      primary_faulted_=true;
      REXGPU_ERROR("METRO_GPU invalid ring extent base={:08X} size_log2={}",ptr,size_log2);
      return;
    }
    primary_buffer_size_=static_cast<u32>(1) << (size_log2+3);""")
    source=replace(source,"""    read_ptr_writeback_ptr_=ptr;
    read_ptr_update_freq_=static_cast<u32>(1) << block_size_log2 >> 2;
    if (ptr) StoreReleaseHost(physical_memory_,ptr,read_ptr_index_);""",
        """    read_ptr_writeback_ptr_=0;
    read_ptr_update_freq_=0;
    if (ptr) {
      if ((ptr&3u) || block_size_log2>31 ||
          !GetPhysicalForWrite(physical_memory_,ptr,sizeof(u32))) {
        REXGPU_ERROR("METRO_GPU invalid writeback address={:08X} size_log2={}",ptr,block_size_log2);
        return;
      }
      read_ptr_writeback_ptr_=ptr;
      read_ptr_update_freq_=static_cast<u32>(1)<<block_size_log2>>2;
      StoreReleaseHost(physical_memory_,ptr,read_ptr_index_);
    }""")
    source=replace(source,"""  if (count>0xFFFFF) return false;
  REX_PROFILE_SCOPE("gpu");""",
        """  if (count>0xFFFFF || (ptr&3u) ||
      u64{count}*sizeof(u32)>u64{kPhysicalAddressMask}+1-(ptr&kPhysicalAddressMask))
    return false;
  // This is a host recursion guard, not an asserted retail depth limit.
  // Compare canonical addresses so mirrored aliases cannot hide cycles.
  const u64 key=(u64{ptr&kPhysicalAddressMask}<<32)|count;
  if (indirect_depth_>=indirect_stack_.size() ||
      std::find(indirect_stack_.begin(),indirect_stack_.begin()+indirect_depth_,key)
          !=indirect_stack_.begin()+indirect_depth_) {
    REXGPU_ERROR("METRO_GPU recursive or excessively nested indirect buffer");
    return false;
  }
  indirect_stack_[indirect_depth_++]=key;
  rex::ScopeGuard pop_indirect([this]{ --indirect_depth_; });
  REX_PROFILE_SCOPE("gpu");""")
    header=replace(header,"#include <atomic>","#include <array>\n#include <atomic>")
    header=replace(header,"  bool primary_faulted_ = false;",
        """  bool primary_faulted_ = false;
  // Worker-owned active indirect calls. Reusing a completed child is legal.
  std::array<u64,64> indirect_stack_{};
  size_t indirect_depth_=0;""")
    source=replace(source,"  if (!count || count>0xFFFFF) return;\n  u8* packet_buffer",
        """  if (!count || count>0xFFFFF || (ptr&3u) ||
      u64{count}*sizeof(u32)>u64{kPhysicalAddressMask}+1-(ptr&kPhysicalAddressMask)) return;
  u8* packet_buffer""")
    pipeline.write_text(ps)
    p.write_text(source);h.write_text(header);t.write_text(test+"\n"+tests.read_text())
    vk.write_text(v)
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
