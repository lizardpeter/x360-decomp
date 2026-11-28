"""Stage bounded open-file STFS support against the pinned SDK.

Not a guest kernel ABI implementation: callers must supply a real open IFile.
The read-only snapshot does not authenticate or modify user profile state.
"""
import argparse
import json
from pathlib import Path

REPLACEMENTS = json.loads("{\"src/filesystem/container.h\":[[\"namespace rex::filesystem {\\n\",\"namespace rex::filesystem {\\n\\nclass IFile;\\n\"],[\"  [[nodiscard]] static Result<Container> Open(const std::filesystem::path& path);\",\"  [[nodiscard]] static Result<Container> Open(const std::filesystem::path& path);\\n\\n  // Read-only bounded STFS snapshot of an already opened guest file.\\n  [[nodiscard]] static Result<Container> OpenSTFS(IFile& source);\"],[\"  Container();\",\"  Container();\\n  [[nodiscard]] std::span<const u8> FileBytes(size_t index) const;\"],[\"  std::vector<std::unique_ptr<memory::MappedMemory>> files_;\",\"  std::vector<std::unique_ptr<memory::MappedMemory>> files_;\\n  std::vector<u8> snapshot_;\"]],\"src/filesystem/container.cpp\":[[\"#include <rex/filesystem/file_system_error.h>\",\"#include <rex/filesystem/file_system_error.h>\\n#include <rex/filesystem/file.h>\"],[\"const ContainerNode* Container::Find(std::string_view path) const {\",\"Result<Container> Container::OpenSTFS(IFile& source) {\\n  constexpr u64 kMaximumSnapshotBytes = 64ull * 1024 * 1024;\\n  constexpr size_t kReadChunk = 64 * 1024;\\n  const auto info = source.GetInfo();\\n  if (HasFlags(info.attributes, FileAttributes::kDirectory)) {\\n    return Err<Container>(BuildError(FileSystemError::kIsDirectory, \\\"STFS source is a directory\\\"));\\n  }\\n  if (!HasFlags(source.GetAccess(), Access::kReadData)) {\\n    return Err<Container>(BuildError(FileSystemError::kAccessDenied, \\\"STFS source is not readable\\\"));\\n  }\\n  if (info.size < sizeof(XContentPackageHeader)) {\\n    return Err<Container>(BuildError(FileSystemError::kCorrupt, \\\"STFS source header is truncated\\\"));\\n  }\\n  if (info.size > kMaximumSnapshotBytes) {\\n    return Err<Container>(BuildError(FileSystemError::kUnsupported, \\\"STFS source exceeds snapshot limit\\\"));\\n  }\\n  Container container;\\n  container.snapshot_.resize(static_cast<size_t>(info.size));\\n  for (size_t offset = 0; offset < container.snapshot_.size();) {\\n    auto chunk = std::span(container.snapshot_).subspan(\\n        offset, std::min(kReadChunk, container.snapshot_.size() - offset));\\n    auto read = source.Read(chunk, offset);\\n    if (!read) {\\n      return Err<Container>(read.error());\\n    }\\n    if (*read != chunk.size()) {\\n      return Err<Container>(BuildError(FileSystemError::kCorrupt, \\\"STFS source returned a short read\\\"));\\n    }\\n    offset += *read;\\n  }\\n  source.Refresh();\\n  if (source.GetInfo().size != info.size) {\\n    return Err<Container>(BuildError(FileSystemError::kCorrupt, \\\"STFS source changed size while reading\\\"));\\n  }\\n  REX_TRY(XContentPackageHeader header, ReadSTFSHeader(container.snapshot_));\\n  if (memory::load<BE<XContentVolumeType>>(&header.metadata.volume_type) != XContentVolumeType::kSTFS) {\\n    return Err<Container>(BuildError(FileSystemError::kUnsupported, \\\"open-file mount supports STFS only\\\"));\\n  }\\n  container.header_ = std::make_unique<XContentPackageHeader>(header);\\n  container.total_size_ = container.snapshot_.size();\\n  container.nodes_.emplace_back().info.attributes = FileAttributes::kDirectory;\\n  REX_TRY_VOID(detail::ParseSTFS(*container.header_, container.snapshot_, container.nodes_, true));\\n  return container;\\n}\\n\\nstd::span<const u8> Container::FileBytes(size_t index) const {\\n  if (!snapshot_.empty()) {\\n    return index == 0 ? std::span<const u8>(snapshot_) : std::span<const u8>{};\\n  }\\n  return index < files_.size() ? BytesOf(*files_[index]) : std::span<const u8>{};\\n}\\n\\nconst ContainerNode* Container::Find(std::string_view path) const {\"],[\"const std::span<const u8> file = BytesOf(*files_[extent.file]);\",\"const std::span<const u8> file = FileBytes(extent.file);\",2]],\"src/filesystem/container_provider.h\":[[\"  [[nodiscard]] static Result<std::unique_ptr<Provider>> Create(const MountEntry& entry);\",\"  [[nodiscard]] static Result<std::unique_ptr<Provider>> Create(const MountEntry& entry);\\n  [[nodiscard]] static Result<std::unique_ptr<Provider>> CreateSTFS(const MountEntry& entry, IFile& source);\"],[\" private:\\n  void Build\",\" private:\\n  [[nodiscard]] static Result<std::unique_ptr<Provider>> CreateParsed(const MountEntry& entry, Container container);\\n  void Build\"]],\"src/filesystem/container_provider.cpp\":[[\"  REX_TRY(Container container, Container::Open(entry.source));\\n  if (!TypeMatches\",\"  REX_TRY(Container container, Container::Open(entry.source));\\n  return CreateParsed(entry, std::move(container));\\n}\\n\\nResult<std::unique_ptr<Provider>> ContainerProvider::CreateSTFS(const MountEntry& entry, IFile& source) {\\n  REX_TRY(Container container, Container::OpenSTFS(source));\\n  return CreateParsed(entry, std::move(container));\\n}\\n\\nResult<std::unique_ptr<Provider>> ContainerProvider::CreateParsed(const MountEntry& entry, Container container) {\\n  if (!TypeMatches\"]],\"include/rex/filesystem/file_system.h\":[[\"  [[nodiscard]] virtual Result<void> Mount(const MountEntry& entry) = 0;\",\"  [[nodiscard]] virtual Result<void> Mount(const MountEntry& entry) = 0;\\n\\n  /** Mount a read-only STFS snapshot from an existing guest file, never a host path. */\\n  [[nodiscard]] virtual Result<void> MountStfsFile(std::string_view path, IFile& source) = 0;\"]],\"src/filesystem/file_system.h\":[[\"  [[nodiscard]] Result<void> Mount(const MountEntry& entry) override;\",\"  [[nodiscard]] Result<void> Mount(const MountEntry& entry) override;\\n  [[nodiscard]] Result<void> MountStfsFile(std::string_view path, IFile& source) override;\"]],\"src/filesystem/file_system.cpp\":[[\"#include \\\"filesystem/node_file.h\\\"\",\"#include \\\"filesystem/node_file.h\\\"\\n#include \\\"filesystem/container_provider.h\\\"\"],[\"Result<void> FileSystem::Unmount(std::string_view path) {\",\"Result<void> FileSystem::MountStfsFile(std::string_view path, IFile& source) {\\n  // The caller chooses one canonical device name. Refuse aliases, nested\\n  // mount points, malformed paths and any shadowing of the active namespace.\\n  constexpr std::string_view prefix = \\\"\\\\\\\\Device\\\\\\\\\\\";\\n  if (!string::utf8_starts_with_case(path, prefix) || path.size() <= prefix.size() ||\\n      path.size() > 128 ||\\n      path.substr(prefix.size()).find_first_not_of(\\n          \\\"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-\\\") != std::string_view::npos) {\\n    return Err(BuildError(FileSystemError::kInvalidPath, \\\"invalid STFS device name\\\"));\\n  }\\n  const std::string name(path);\\n  std::lock_guard lock(mutex_);\\n  auto intersects = [&](std::string_view other) {\\n    return StartsWithComponents(name, other) || StartsWithComponents(other, name);\\n  };\\n  if (std::ranges::any_of(providers_, [&](const auto& p) { return intersects(p->GetMountPath()); }) ||\\n      std::ranges::any_of(links_, [&](const auto& link) { return intersects(link.first); })) {\\n    return Err(BuildError(FileSystemError::kMountExists, \\\"STFS device name already occupied\\\"));\\n  }\\n  REX_TRY(std::unique_ptr<Provider> provider, ContainerProvider::CreateSTFS(\\n      {name, ProviderType::kSTFS, {}, MountFlags::kNone, {}}, source));\\n  providers_.push_back(std::move(provider));\\n  REXFS_DEBUG(\\\"mounted STFS open-file snapshot at '{}'\\\", name);\\n  return Ok();\\n}\\n\\nResult<void> FileSystem::Unmount(std::string_view path) {\"]],\"src/filesystem/container_parse.h\":[[\"std::vector<ContainerNode>& nodes);\\n\\n/**\\n * Parses an SVOD\",\"std::vector<ContainerNode>& nodes, bool strict_snapshot = false);\\n\\n/**\\n * Parses an SVOD\"]],\"src/filesystem/stfs.cpp\":[[\"#include <unordered_map>\",\"#include <unordered_map>\\n#include <unordered_set>\\n#include <rex/string/text.h>\"],[\"std::vector<ContainerNode>& nodes) {\\n  STFSReader reader(header, file);\",\"std::vector<ContainerNode>& nodes, bool strict_snapshot) {\\n  STFSReader reader(header, file);\"],[\"  u32 tables_read = 0;\\n  for (u32 n\",\"  // Imported snapshots must not publish incomplete or cyclic trees. Bound\\n  // work by the physical snapshot size, not untrusted directory lengths.\\n  const u64 header_bytes=static_cast<u64>(header.header.header_size);\\n  const u64 max_blocks=file.size()/kSTFSBlockSize;\\n  std::unordered_set<u32> used_blocks;\\n  std::vector<unsigned> depths{0};\\n  // Use the same ASCII case-insensitive key as the mounted namespace.\\n  using NameKey=string::StringKeyIgnoreCase;\\n  std::unordered_map<u32,std::unordered_set<NameKey,NameKey::Hash>> sibling_names;\\n  if (strict_snapshot && (!descriptor.IsValid() ||\\n      header_bytes<sizeof(XContentPackageHeader) || header_bytes>file.size() ||\\n      table_blocks==0 || table_blocks>max_blocks))\\n    return Err(Corrupt(\\\"invalid STFS snapshot header or directory extent\\\"));\\n  auto claim_block=[&](u32 block,u64 length) {\\n    return block<kSTFSMaxBlocks && used_blocks.size()<max_blocks &&\\n           IsInBounds(file,reader.BlockToOffset(block),length) &&\\n           used_blocks.insert(block).second;\\n  };\\n  u32 tables_read = 0;\\n  for (u32 n\"],[\"    const u64 table_offset = reader.BlockToOffset(table_block);\",\"    if (strict_snapshot && !claim_block(table_block,kSTFSBlockSize))\\n      return Err(Corrupt(\\\"invalid or repeated STFS directory block\\\"));\\n    const u64 table_offset = reader.BlockToOffset(table_block);\"],[\"      node.parent = parent;\",\"      if (strict_snapshot) {\\n        // Reject unsafe names and non-directory parents before building the\\n        // provider tree. Bound recursion for imported untrusted packages.\\n        const auto& name=node.info.name;\\n        if (name.empty() || name==\\\".\\\" || name==\\\"..\\\" ||\\n            name.find_first_of(\\\"\\\\\\\\\\\\\\\\/:\\\")!=std::string::npos ||\\n            name.find('\\\\0')!=std::string::npos ||\\n            (entry.flags.name_length & 0x3f)>sizeof(entry.name) ||\\n            !HasFlags(nodes[parent].info.attributes,FileAttributes::kDirectory) ||\\n            depths[parent]>=128)\\n          return Err(Corrupt(\\\"invalid STFS snapshot entry\\\"));\\n        if (!sibling_names[parent].insert(NameKey::Create(name)).second)\\n          return Err(Corrupt(\\\"duplicate STFS snapshot sibling name\\\"));\\n        depths.push_back(depths[parent]+1);\\n      }\\n      node.parent = parent;\"],[\"          AppendExtent(node, reader.BlockToOffset(block), length);\",\"          if (strict_snapshot && !claim_block(block,length))\\n            return Err(Corrupt(\\\"invalid or repeated STFS file block\\\"));\\n          AppendExtent(node, reader.BlockToOffset(block), length);\"],[\"        if (remaining) {\\n          REXFS_WARN\",\"        if (remaining) {\\n          if (strict_snapshot)return Err(Corrupt(\\\"incomplete STFS file chain\\\"));\\n          REXFS_WARN\"],[\"  if (tables_read != table_blocks) {\\n    REXFS_WARN\",\"  if (tables_read != table_blocks) {\\n    if (strict_snapshot)return Err(Corrupt(\\\"incomplete STFS directory chain\\\"));\\n    REXFS_WARN\"]]}")


# Strict snapshot directory references are physical table-slot indices, not
# compacted node indices. Keep the mapping even when entries have holes.
REPLACEMENTS["src/filesystem/stfs.cpp"] += [
    ["  u32 tables_read = 0;\n  for (u32 n", """  std::unordered_map<u32,u32> snapshot_slots;
  u32 tables_read = 0;
  for (u32 n"""],
    ["""      if (entry.name[0] == 0) {
        break;
      }""", """      if (entry.name[0] == 0) {
        if (strict_snapshot) continue;
        break;
      }"""],
    ["""        parent = static_cast<u32>(directory_index) + 1;
        if (parent >= nodes.size()) {""", """        if (strict_snapshot) {
          const auto found=snapshot_slots.find(directory_index);
          if (found==snapshot_slots.end())
            return Err(Corrupt("STFS snapshot parent slot is absent or not yet declared"));
          parent=found->second;
        } else {
          parent=static_cast<u32>(directory_index)+1;
        }
        if (parent >= nodes.size()) {"""],
    ["""      const auto index = static_cast<u32>(nodes.size());
      nodes.push_back(std::move(node));""", """      const auto index = static_cast<u32>(nodes.size());
      if (strict_snapshot) {
        const u32 slot=n*kEntriesPerDirectoryBlock+m;
        // 0xFFFF is reserved for root in the 16-bit parent field.
        if (slot>=kRootDirectoryIndex || !snapshot_slots.emplace(slot,index).second)
          return Err(Corrupt("STFS snapshot directory slot exceeds addressable range"));
      }
      nodes.push_back(std::move(node));"""],
]


# Strict snapshots are validated in two passes. Physical directory slots
# are independent of traversal order, particularly after slot reuse.
REPLACEMENTS["src/filesystem/stfs.cpp"] += [
    ["  std::vector<unsigned> depths{0};", "  std::vector<u16> snapshot_parents{kRootDirectoryIndex};"],
    ["""  if (strict_snapshot && (!descriptor.IsValid() ||
      header_bytes<sizeof(XContentPackageHeader) || header_bytes>file.size() ||
      table_blocks==0 || table_blocks>max_blocks))""",
     """  const u32 total_blocks=descriptor.total_block_count;
  const u32 free_blocks=descriptor.free_block_count;
  if (strict_snapshot && (!descriptor.IsValid() ||
      header_bytes<sizeof(XContentPackageHeader) || header_bytes>file.size() ||
      !total_blocks || total_blocks>kSTFSMaxBlocks || total_blocks>max_blocks ||
      free_blocks>total_blocks || !table_blocks || table_blocks>total_blocks))"""],
    ["""    return block<kSTFSMaxBlocks && used_blocks.size()<max_blocks &&""",
     """    return block<total_blocks && used_blocks.size()<max_blocks &&"""],
    ["""      if (entry.name[0] == 0) {
        if (strict_snapshot) continue;
        break;
      }""",
     """      if (strict_snapshot) {
        // The length field, not stale name bytes, marks a vacant slot.
        if (!entry.flags.name_length) continue;
      } else if (!entry.name[0]) {
        break;
      }"""],
    ["""      if (directory_index != kRootDirectoryIndex) {
        if (strict_snapshot) {
          const auto found=snapshot_slots.find(directory_index);
          if (found==snapshot_slots.end())
            return Err(Corrupt("STFS snapshot parent slot is absent or not yet declared"));
          parent=found->second;
        } else {
          parent=static_cast<u32>(directory_index)+1;
        }
        if (parent >= nodes.size()) {""",
     """      if (!strict_snapshot && directory_index!=kRootDirectoryIndex) {
        parent=static_cast<u32>(directory_index)+1;
        if (parent >= nodes.size()) {"""],
    ["""            (entry.flags.name_length & 0x3f)>sizeof(entry.name) ||
            !HasFlags(nodes[parent].info.attributes,FileAttributes::kDirectory) ||
            depths[parent]>=128)""",
     """            (entry.flags.name_length & 0x3f)>sizeof(entry.name))"""],
    ["""        if (!sibling_names[parent].insert(NameKey::Create(name)).second)
          return Err(Corrupt("duplicate STFS snapshot sibling name"));
        depths.push_back(depths[parent]+1);""",
     """        snapshot_parents.push_back(directory_index);"""],
    ["""        u32 block = entry.GetStartBlockNumber();
        u64 remaining = entry.length;""",
     """        u32 block = entry.GetStartBlockNumber();
        u64 remaining = entry.length;
        if (strict_snapshot) {
          const u64 required=(remaining+kSTFSBlockSize-1)/kSTFSBlockSize;
          if (required>entry.GetValidDataBlocks() ||
              entry.GetValidDataBlocks()>entry.GetAllocatedDataBlocks() ||
              entry.GetAllocatedDataBlocks()>total_blocks)
            return Err(Corrupt("invalid STFS snapshot file block counts"));
        }"""],
    ["""      nodes[parent].children.push_back(index);""",
     """      if (!strict_snapshot) nodes[parent].children.push_back(index);"""],
    ["""  return Ok();
}

}  // namespace rex::filesystem::detail""",
     """  if (strict_snapshot) {
    // Resolve physical slots only after all directory records are parsed.
    // Forward parent references are valid; missing slots, files as parents,
    // self-references and cycles must fail before publishing a provider.
    if (snapshot_parents.size()!=nodes.size())
      return Err(Corrupt("STFS snapshot parent census differs"));
    for (u32 i=1;i<nodes.size();++i) {
      const auto slot=snapshot_parents[i];
      u32 parent=0;
      if (slot!=kRootDirectoryIndex) {
        const auto found=snapshot_slots.find(slot);
        if (found==snapshot_slots.end())
          return Err(Corrupt("STFS snapshot parent slot is absent"));
        parent=found->second;
      }
      if (parent==i || !HasFlags(nodes[parent].info.attributes,FileAttributes::kDirectory))
        return Err(Corrupt("invalid STFS snapshot parent"));
      nodes[i].parent=parent;
      if (!sibling_names[parent].insert(NameKey::Create(nodes[i].info.name)).second)
        return Err(Corrupt("duplicate STFS snapshot sibling name"));
    }
    constexpr unsigned kUnknown=129,kVisiting=130,kMaxDepth=128;
    std::vector<unsigned> depths(nodes.size(),kUnknown);
    depths[0]=0;
    std::vector<u32> chain;
    for (u32 i=1;i<nodes.size();++i) {
      chain.clear();
      u32 cursor=i;
      while (depths[cursor]==kUnknown) {
        if (chain.size()>=kMaxDepth) return Err(Corrupt("STFS snapshot nesting too deep"));
        chain.push_back(cursor);
        depths[cursor]=kVisiting;
        cursor=nodes[cursor].parent;
      }
      if (depths[cursor]==kVisiting || depths[cursor]+chain.size()>kMaxDepth)
        return Err(Corrupt("STFS snapshot parent cycle or excessive nesting"));
      unsigned depth=depths[cursor];
      for (auto it=chain.rbegin();it!=chain.rend();++it) depths[*it]=++depth;
    }
    for (u32 i=1;i<nodes.size();++i) nodes[nodes[i].parent].children.push_back(i);
  }
  return Ok();
}

}  // namespace rex::filesystem::detail"""],
]
REPLACEMENTS["src/filesystem/container.cpp"] += [
    ["  const auto info = source.GetInfo();", "  source.Refresh();\n  const auto info = source.GetInfo();"],
    ["""  if (source.GetInfo().size != info.size) {
    return Err<Container>(BuildError(FileSystemError::kCorrupt, "STFS source changed size while reading"));
  }""",
     """  const auto after=source.GetInfo();
  if (after.size!=info.size || after.write_time!=info.write_time) {
    return Err<Container>(BuildError(FileSystemError::kCorrupt, "STFS source changed while reading"));
  }"""],
]
REPLACEMENTS["src/filesystem/container.h"] += [
    ["  [[nodiscard]] ContainerType GetType() const override { return type_; }",
     "  [[nodiscard]] bool IsOpenFileSnapshot() const { return !snapshot_.empty(); }\n  [[nodiscard]] ContainerType GetType() const override { return type_; }"],
]
# A read-only snapshot must not advertise allocatable space even when its
# source was a writable-format STFS package.
REPLACEMENTS["src/filesystem/container_provider.cpp"] += [
    ["    if (!descriptor.flags.bits.read_only_format) {",
     "    if (!container_.IsOpenFileSnapshot() && !descriptor.flags.bits.read_only_format) {"],
]
REPLACEMENTS["src/filesystem/file_system.cpp"] += [
    ["""  const std::string name(path);
  std::lock_guard lock(mutex_);
  auto intersects = [&](std::string_view other) {
    return StartsWithComponents(name, other) || StartsWithComponents(other, name);
  };
  if (std::ranges::any_of(providers_, [&](const auto& p) { return intersects(p->GetMountPath()); }) ||
      std::ranges::any_of(links_, [&](const auto& link) { return intersects(link.first); })) {
    return Err(BuildError(FileSystemError::kMountExists, "STFS device name already occupied"));
  }
  REX_TRY(std::unique_ptr<Provider> provider, ContainerProvider::CreateSTFS(
      {name, ProviderType::kSTFS, {}, MountFlags::kNone, {}}, source));
  providers_.push_back(std::move(provider));""",
     """  const std::string name(path);
  auto occupied = [&] {
    auto intersects = [&](std::string_view other) {
      return StartsWithComponents(name,other) || StartsWithComponents(other,name);
    };
    return std::ranges::any_of(providers_,[&](const auto& p){return intersects(p->GetMountPath());}) ||
        std::ranges::any_of(links_,[&](const auto& link){return intersects(link.first);});
  };
  {
    std::lock_guard lock(mutex_);
    if (occupied()) return Err(BuildError(FileSystemError::kMountExists,"STFS device name already occupied"));
  }
  // Copy and parse the bounded snapshot without blocking unrelated mounts
  // or I/O for the duration of the host reads.
  REX_TRY(std::unique_ptr<Provider> provider, ContainerProvider::CreateSTFS(
      {name, ProviderType::kSTFS, {}, MountFlags::kNone, {}}, source));
  std::lock_guard lock(mutex_);
  if (occupied()) return Err(BuildError(FileSystemError::kMountExists,"STFS device name already occupied"));
  providers_.push_back(std::move(provider));"""],
]

def apply(root: Path, tests: Path) -> None:
    updates = {}
    for name, replacements in REPLACEMENTS.items():
        p = root / name
        source = p.read_text(encoding="utf-8")
        for old, new, *counts in replacements:
            count = counts[0] if counts else 1
            if source.count(old) != count:
                raise ValueError(f"{name}: expected {count} exact anchors")
            source = source.replace(old, new)
        updates[p] = source
    p = root / "tests/unit/filesystem/file_system_test.cpp"
    source = p.read_text(encoding="utf-8")
    marker = "[metro_stfs_open_file]"
    if marker in source:
        raise ValueError("tests already staged")
    updates[p] = source + "\n" + tests.read_text(encoding="utf-8")
    for p, source in updates.items():
        p.write_text(source, encoding="utf-8")
    print(f"Staged {len(updates)} STFS open-file source/test updates")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("sdk", type=Path)
    p.add_argument("--tests", type=Path, required=True)
    a = p.parse_args()
    apply(a.sdk, a.tests)
