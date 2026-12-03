
// Authored Metro runtime regression cases using the pinned SDK's actual
// guest-thread, export-call, mapped memory and filesystem fixture.
REX_TEST_CASE("metro_io_runtime: device controls reject unsupported and invalid buffers",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    WriteScratch(root, "device.bin", 32);
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 handle_ptr = c.Alloc(4);
    const u32 iosb = c.Alloc(8);
    REQUIRE(c.Kernel("NtCreateFile",
        {handle_ptr, kReadWriteAccess, c.AllocAttributes("scratch:\\device.bin"),
         iosb, 0, 0, 3, 1, 0x20}) == 0);
    const u32 handle = c.Load32(handle_ptr);
    const u32 output = rex::test::PutFilled(c, 32);
    const u32 input = rex::test::PutFilled(c, 32);
    const u32 event = NewEvent(c);
    auto reset = [&] {
      c.Store32(iosb, 0x12345678);
      c.Store32(iosb+4, 0xabcdef01);
      c.Store32(output, 0xdeadbeef);
      c.Store32(output+4, 0xcafebabe);
    };
    auto unchanged = [&] {
      CHECK(c.Load32(iosb) == 0x12345678);
      CHECK(c.Load32(iosb+4) == 0xabcdef01);
      CHECK(c.Load32(output) == 0xdeadbeef);
      CHECK(c.Load32(output+4) == 0xcafebabe);
      CHECK(c.Kernel("NtWaitForSingleObjectEx", {event, 1, 0, c.AllocQuad(0)}) ==
            rex::kernel::X_STATUS_TIMEOUT);
    };
    reset();
    for (u32 code : {0x4D028u, 0x24010u, 0x2D000Cu, 0xFFFFFFFFu}) {
      CHECK(c.Kernel("NtDeviceIoControlFile",
            {handle, event, 0, 0, iosb, code, input, 32, output, 32}) ==
            rex::kernel::X_STATUS_NOT_SUPPORTED);
      unchanged();
    }
    CHECK(c.Kernel("NtDeviceIoControlFile",
          {handle, event, 0, 0, iosb, 0x70000, 0, 0, output, 4}) ==
          rex::kernel::X_STATUS_BUFFER_TOO_SMALL);
    unchanged();
    CHECK(c.Kernel("NtDeviceIoControlFile",
          {handle, event, 0, 0, iosb, 0x70000, 0, 0, 0, 8}) ==
          rex::kernel::X_STATUS_ACCESS_VIOLATION);
    unchanged();
    CHECK(c.Kernel("NtDeviceIoControlFile",
          {handle, event, 0, 0, iosb, 0x70000, 0, 0, iosb, 8}) ==
          rex::kernel::X_STATUS_INVALID_PARAMETER);
    unchanged();
    CHECK(c.Kernel("NtDeviceIoControlFile",
          {handle, 0x1234, 0, 0, iosb, 0x70000, 0, 0, output, 8}) ==
          rex::kernel::X_STATUS_INVALID_HANDLE);
    unchanged();
    CHECK(c.Kernel("NtDeviceIoControlFile",
          {handle, event, 0, 0, iosb, 0x70000, 0, 0, output, 8}) == 0);
    CHECK(c.Load32(output) == 0x7f8);
    CHECK(c.Load32(output+4) == 512);
    CHECK(c.Load32(iosb) == 0);
    CHECK(c.Load32(iosb+4) == 8);
    CHECK(c.Kernel("NtWaitForSingleObjectEx", {event, 1, 0, c.AllocQuad(0)}) == 0);
    CHECK(c.Kernel("NtDeviceIoControlFile",
          {handle, 0, 0, 0, iosb, 0x74004, 0, 0, output, 16}) == 0);
    CHECK(c.Load32(output) == 0);
    CHECK(c.Load32(output+4) == 0);
    CHECK(c.Load32(output+8) == 0);
    CHECK(c.Load32(output+12) == 0xff000);
    CHECK(c.Load32(iosb+4) == 16);
    CHECK(c.Kernel("NtClose", {event}) == 0);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
}

REX_TEST_CASE("metro_io_runtime: explicit read and write positions own the shared cursor",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::filesystem::create_directories(root / "scratch");
    std::ofstream out(root / "scratch" / "cursor.bin", std::ios::binary);
    const char bytes[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    out.write(bytes,sizeof(bytes));
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 h = c.Alloc(4), iosb = c.Alloc(8), data = c.Alloc(16);
    REQUIRE(c.Kernel("NtCreateFile",
        {h, kReadWriteAccess, c.AllocAttributes("scratch:\\cursor.bin"),
         iosb, 0, 0, 3, 1, 0x20}) == 0);
    const u32 handle=c.Load32(h);
    auto read = [&](u32 offset) {
      return c.Kernel("NtReadFile", {handle,0,0,0,iosb,data,4,offset});
    };
    REQUIRE(read(c.AllocQuad(8)) == 0);
    CHECK(c.Load32(data) == 0x08090a0b);
    REQUIRE(read(c.AllocQuad(0)) == 0);
    CHECK(c.Load32(data) == 0x00010203);
    REQUIRE(read(0) == 0);
    CHECK(c.Load32(data) == 0x04050607);
    c.Store32(data,0xdeadbeef);
    REQUIRE(c.Kernel("NtWriteFile", {handle,0,0,0,iosb,data,4,c.AllocQuad(0)}) == 0);
    REQUIRE(read(0) == 0);
    CHECK(c.Load32(data) == 0x04050607);
    REQUIRE(read(c.AllocQuad(0)) == 0);
    CHECK(c.Load32(data) == 0xdeadbeef);
    // A failed pointer check must not consume the file cursor.
    CHECK(c.Kernel("NtReadFile", {handle,0,0,0,iosb,data,4,0xFFFFFFFC}) ==
          rex::kernel::X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtReadFile", {handle,0,0,0,0xFFFFFFFC,data,4,0}) ==
          rex::kernel::X_STATUS_ACCESS_VIOLATION);
    REQUIRE(read(0) == 0);
    CHECK(c.Load32(data) == 0x04050607);
    CHECK(c.Kernel("NtClose", {handle}) == 0);
  });
}


REX_TEST_CASE("metro_io_runtime: checked create arguments and honest dismount status",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    WriteScratch(root, "storage.bin", 32);
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 h=c.Alloc(4), iosb=c.Alloc(8);
    const u32 attrs=c.AllocAttributes("scratch:\\storage.bin");
    const u32 name=c.Load32(attrs+4);
    auto open=[&](u32 out,u32 attributes,u32 status) {
      return c.Kernel("NtCreateFile",
          {out,kReadWriteAccess,attributes,status,0,0,3,1,0x20});
    };
    auto unchanged=[&] {
      CHECK(c.Load32(h)==0xdeadbeef);
      CHECK(c.Load32(iosb)==0x12345678);
      CHECK(c.Load32(iosb+4)==0xabcdef01);
    };
    c.Store32(h,0xdeadbeef); c.Store32(iosb,0x12345678);
    c.Store32(iosb+4,0xabcdef01);
    CHECK(open(0,attrs,iosb)==rex::kernel::X_STATUS_INVALID_PARAMETER);
    unchanged();
    CHECK(open(0xfffffffc,attrs,iosb)==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    unchanged();
    CHECK(open(h,0xfffffffc,iosb)==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    unchanged();
    CHECK(open(h,attrs,0xfffffffc)==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    unchanged();
    CHECK(open(iosb,attrs,iosb)==rex::kernel::X_STATUS_INVALID_PARAMETER);
    unchanged();
    c.Store32(attrs+4,0xfffffffc);
    CHECK(open(h,attrs,iosb)==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    unchanged();
    c.Store32(attrs+4,name);
    const u32 name_header=c.Load32(name);
    const u32 name_data=c.Load32(name+4);
    c.Store32(name,0x00020001);
    CHECK(open(h,attrs,iosb)==rex::kernel::X_STATUS_INVALID_PARAMETER);
    unchanged();
    c.Store32(name,name_header);
    c.Store32(name+4,0xfffffffc);
    CHECK(open(h,attrs,iosb)==rex::kernel::X_STATUS_ACCESS_VIOLATION);
    unchanged();
    c.Store32(name+4,name_data);
    REQUIRE(open(h,attrs,iosb)==0);
    const u32 handle=c.Load32(h);
    CHECK(c.Kernel("IoDismountVolumeByFileHandle",{0x1234})==
          rex::kernel::X_STATUS_INVALID_HANDLE);
    const u32 event=NewEvent(c);
    CHECK(c.Kernel("IoDismountVolumeByFileHandle",{event})==
          rex::kernel::X_STATUS_OBJECT_TYPE_MISMATCH);
    CHECK(c.Kernel("IoDismountVolumeByFileHandle",{handle})==
          rex::kernel::X_STATUS_NOT_SUPPORTED);
    CHECK(c.Kernel("IoDismountVolumeByName",{0})==
          rex::kernel::X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("IoDismountVolumeByName",{0xfffffffc})==
          rex::kernel::X_STATUS_ACCESS_VIOLATION);
    // Dismount failure must not invalidate a live file.
    const u32 data=c.Alloc(4);
    CHECK(c.Kernel("NtReadFile",{handle,0,0,0,iosb,data,4,0})==0);
    CHECK(c.Kernel("NtClose",{event})==0);
    CHECK(c.Kernel("NtClose",{handle})==0);
  });
}

REX_TEST_CASE("metro_io_runtime: empty storage stream preserves the destination",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 notification = c.Alloc(32);
    for (u32 offset = 0; offset < 32; offset += 4)
      c.Store32(notification + offset, 0x12340000u + offset);
    for (int attempt = 0; attempt < 2; ++attempt) {
      const u32 status = c.Kernel("DrvGetContentStorageNotification", {notification});
      CHECK(status == 0x8000001Au);
      CHECK((status & 0x80000000u) != 0);
      for (u32 offset = 0; offset < 32; offset += 4)
        CHECK(c.Load32(notification + offset) == 0x12340000u + offset);
    }
    CHECK(c.Kernel("DrvGetContentStorageNotification", {0}) == 0x8000001Au);
  });
}

REX_TEST_CASE("metro_io_runtime: isolated writable cache via physical path and game alias",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::filesystem::create_directories(root/"cache-provider");
    std::ofstream(root/"immutable.bin",std::ios::binary) << "firmware";
  });
  namespace fs=rex::filesystem;
  auto& mounts=fixture.GetRuntime().GetFileSystem();
  REQUIRE(mounts.Mount({"\\Device\\MetroHddCache",fs::ProviderType::kHostDirectory,
                        fixture.GetRoot()/"cache-provider",fs::MountFlags::kWritable,{}}));
  REQUIRE(mounts.Link("\\Device\\Harddisk0\\Partition1\\Cache","\\Device\\MetroHddCache"));
  REQUIRE(mounts.Stat("\\Device\\Harddisk0\\Partition1\\Cache"));
  REQUIRE(mounts.Stat("game:\\Cache"));
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 h=c.Alloc(4), iosb=c.Alloc(8), data=c.Alloc(4);
    c.Store32(data,0x11223344);
    REQUIRE(c.Kernel("NtCreateFile",
        {h,kReadWriteAccess,c.AllocAttributes("\\Device\\Harddisk0\\Partition1\\Cache\\entry.bin"),
         iosb,0,0,3,3,0x20})==0);
    REQUIRE(c.Kernel("NtWriteFile",{c.Load32(h),0,0,0,iosb,data,4,0})==0);
    REQUIRE(c.Kernel("NtClose",{c.Load32(h)})==0);
    REQUIRE(c.Kernel("NtCreateFile",
        {h,0x80100000,c.AllocAttributes("game:\\Cache\\entry.bin"),iosb,0,0,3,1,0x20})==0);
    REQUIRE(c.Kernel("NtReadFile",{c.Load32(h),0,0,0,iosb,data,4,0})==0);
    CHECK(c.Load32(data)==0x11223344);
    REQUIRE(c.Kernel("NtClose",{c.Load32(h)})==0);
  });
  CHECK(std::filesystem::file_size(fixture.GetRoot()/"cache-provider"/"entry.bin")==4);
  CHECK_FALSE(std::filesystem::exists(fixture.GetRoot()/"Cache"/"entry.bin"));
  CHECK(std::filesystem::file_size(fixture.GetRoot()/"immutable.bin")==8);
}

REX_TEST_CASE("metro_io_runtime: resource file metadata is populated and bounded",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    WriteScratch(root,"metadata.bin",64);
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 h=c.Alloc(4),iosb=c.Alloc(8),out=c.Alloc(64);
    REQUIRE(c.Kernel("NtCreateFile",{h,kReadWriteAccess,c.AllocAttributes("scratch:\\metadata.bin"),
         iosb,0,0,3,1,0x20})==0);
    const u32 handle=c.Load32(h);
    for(u32 off=0;off<64;off+=4)c.Store32(out+off,0xDEADBEEF);
    REQUIRE(c.Kernel("NtQueryInformationFile",{handle,iosb,out,64,4})==0);
    CHECK(c.Load32(iosb+4)==40);
    CHECK(c.Load32(out+40)==0xDEADBEEF);
    REQUIRE(c.Kernel("NtQueryInformationFile",{handle,iosb,out,64,19})==0);
    CHECK(c.Load32(iosb+4)==8);
    CHECK(c.Load32(out+4)>=64);
    CHECK(c.Load32(out+40)==0xDEADBEEF);
    CHECK(c.Kernel("NtQueryInformationFile",{handle,iosb,0xfffffffc,40,4})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtQueryInformationFile",{handle,0xfffffffc,out,40,4})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtQueryInformationFile",{handle,out+4,out,40,4})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("NtQueryInformationFile",{handle,iosb,out,7,19})==X_STATUS_INFO_LENGTH_MISMATCH);
    CHECK(c.Kernel("NtClose",{handle})==0);
  });
}
REX_TEST_CASE("metro_io_runtime: scatter explicit zero and short read preserve exact cursor",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::filesystem::create_directories(root/"scratch");
    std::ofstream out(root/"scratch"/"scatter.bin",std::ios::binary);
    for(unsigned i=0;i<4096;++i)out.put(char(0x11));
    for(unsigned i=0;i<16;++i)out.put(char(0x22));
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 h=c.Alloc(4),iosb=c.Alloc(8),a=c.Alloc(4096),b=c.Alloc(4096),list=c.Alloc(8);
    REQUIRE(c.Kernel("NtCreateFile",{h,kReadWriteAccess,c.AllocAttributes("scratch:\\scatter.bin"),
         iosb,0,0,3,1,0x20})==0);
    const u32 handle=c.Load32(h);
    REQUIRE(c.Kernel("NtReadFile",{handle,0,0,0,iosb,a,4,c.AllocQuad(8)})==0);
    c.Store32(list,a);c.Store32(list+4,b);c.Store32(b+16,0xCAFEBABE);
    REQUIRE(c.Kernel("NtReadFileScatter",{handle,0,0,0,iosb,list,8192,c.AllocQuad(0)})==0);
    CHECK(c.Load32(iosb+4)==4112);
    CHECK(c.Load32(a)==0x11111111);
    CHECK(c.Load32(a+4092)==0x11111111);
    CHECK(c.Load32(b)==0x22222222);
    CHECK(c.Load32(b+12)==0x22222222);
    CHECK(c.Load32(b+16)==0xCAFEBABE);
    const u32 pos=c.Alloc(8);
    REQUIRE(c.Kernel("NtQueryInformationFile",{handle,iosb,pos,8,14})==0);
    CHECK(c.Load32(pos+4)==4112);
    CHECK(c.Kernel("NtReadFileScatter",{handle,0,0,0,iosb,0xfffffffc,8192,c.AllocQuad(0)})==X_STATUS_ACCESS_VIOLATION);
    REQUIRE(c.Kernel("NtQueryInformationFile",{handle,iosb,pos,8,14})==0);
    CHECK(c.Load32(pos+4)==4112);
    CHECK(c.Kernel("NtClose",{handle})==0);
  });
}

#include <rex/kernel/object/file_object.h>
#include <rex/kernel/object/object_table.h>
REX_TEST_CASE("metro_io_runtime: original six-argument file open keeps r7 share separate from r8 flags",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    WriteScratch(root,"font.xtt",64);
    std::filesystem::create_directories(root/"scratch"/"folder");
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    auto& table=c.GetRuntime().GetObjectTable();
    const u32 h=c.Alloc(4),iosb=c.Alloc(8),data=c.Alloc(4);
    // Exact r4/r7/r8 values from original 922186D0.
    for(u32 share:{0u,1u,3u}) {
      REQUIRE(c.Kernel("NtOpenFile",{h,0x80100000,c.AllocAttributes("scratch:\\font.xtt"),
                                    iosb,share,0x60})==0);
      const u32 handle=c.Load32(h);
      auto file=table.Get<FileObject>(handle);
      REQUIRE(file);
      CHECK(file->is_synchronous);
      REQUIRE(c.Kernel("NtReadFile",{handle,0,0,0,iosb,data,4,0})==0);
      CHECK(c.Load32(iosb+4)==4);
      REQUIRE(c.Kernel("NtClose",{handle})==0);
    }
    // The last argument alone controls synchronous versus asynchronous.
    REQUIRE(c.Kernel("NtOpenFile",{h,0x80100000,c.AllocAttributes("scratch:\\font.xtt"),iosb,1,0x40})==0);
    {
      auto file=table.Get<FileObject>(c.Load32(h));
      REQUIRE(file);
      CHECK_FALSE(file->is_synchronous);
    }
    REQUIRE(c.Kernel("NtClose",{c.Load32(h)})==0);
    CHECK(c.Kernel("NtOpenFile",{h,0x80100000,c.AllocAttributes("scratch:\\folder"),iosb,1,0x60})!=0);
  });
}

REX_TEST_CASE("metro_io_runtime: directory overflow retries and reports exact bytes",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    std::filesystem::create_directories(root/"scratch"/"profiles");
    std::ofstream(root/"scratch"/"profiles"/"profile-fixture.bin") << "synthetic";
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 h=c.Alloc(4),iosb=c.Alloc(8),out=c.Alloc(128);
    REQUIRE(c.Kernel("NtOpenFile",{h,0x80100000,c.AllocAttributes("scratch:\\profiles"),iosb,1,1})==0);
    const u32 handle=c.Load32(h);
    const auto query=[&](u32 output,u32 length,u32 name,u32 restart) {
      return c.Kernel("NtQueryDirectoryFile",{handle,0,0,0,iosb,output,length,name,restart});
    };
    c.Store32(out,0xCAFEBABE);c.Store32(iosb,0x12345678);
    CHECK(query(0xfffffffc,128,0,0)==X_STATUS_ACCESS_VIOLATION);
    CHECK(query(out,128,0xfffffffc,0)==X_STATUS_ACCESS_VIOLATION);
    CHECK(query(iosb,72,0,0)==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(iosb)==0x12345678);
    CHECK(query(out,72,0,0)==X_STATUS_BUFFER_OVERFLOW);
    CHECK(c.Load32(out)==0xCAFEBABE);
    REQUIRE(query(out,128,0,0)==0);
    CHECK(c.Load32(out+60)==19);
    CHECK(c.Load32(iosb+4)==83);
    CHECK(query(out,128,0,0)==X_STATUS_NO_MORE_FILES);
    REQUIRE(query(out,128,0,1)==0);
    CHECK(c.Load32(iosb+4)==83);
    CHECK(c.Kernel("NtClose",{handle})==0);
  });
}
REX_TEST_CASE("metro_io_runtime: full attributes and volume query check guest spans",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root,"volume.bin",32); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 attrs=c.AllocAttributes("scratch:\\volume.bin"),h=c.Alloc(4),iosb=c.Alloc(8),out=c.Alloc(128);
    CHECK(c.Kernel("NtQueryFullAttributesFile",{0,out})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("NtQueryFullAttributesFile",{attrs,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtQueryFullAttributesFile",{0xfffffffc,out})==X_STATUS_ACCESS_VIOLATION);
    REQUIRE(c.Kernel("NtQueryFullAttributesFile",{attrs,out})==0);
    REQUIRE(c.Kernel("NtOpenFile",{h,0x80100000,attrs,iosb,1,0x60})==0);
    const u32 handle=c.Load32(h);
    for(u32 offset=0;offset<128;offset+=4)c.Store32(out+offset,0xCAFEBABE);
    REQUIRE(c.Kernel("NtQueryVolumeInformationFile",{handle,iosb,out,128,XFileFsSizeInformation})==0);
    CHECK(c.Load32(iosb+4)==24);
    CHECK(c.Load32(out+24)==0xCAFEBABE);
    CHECK(c.Kernel("NtQueryVolumeInformationFile",{handle,iosb,0xfffffffc,24,XFileFsSizeInformation})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtQueryVolumeInformationFile",{handle,out+4,out,24,XFileFsSizeInformation})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("NtClose",{handle})==0);
  });
}


REX_TEST_CASE("metro_io_runtime: original STFS 88-byte ABI never fabricates successful device creation",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 request=c.Alloc(88);
    for (u32 off=0;off<88;off+=4) c.Store32(request+off,0xA5A50000u+off);
    CHECK(c.Kernel("StfsCreateDevice",{0,88})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("StfsCreateDevice",{request,87})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("StfsCreateDevice",{request,89})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("StfsCreateDevice",{0xFFFFFFFCu,88})==X_STATUS_ACCESS_VIOLATION);
    for (u32 selector : {0u, 4u, 5u, 255u}) {
      const u32 original_word=(selector<<24)|0x00a50050u;
      c.Store32(request+80,original_word);
      CHECK(c.Kernel("StfsCreateDevice",{request,88})==
            (selector<5 ? X_STATUS_INVALID_PARAMETER : X_STATUS_NOT_SUPPORTED));
      CHECK(c.Load32(request+80)==original_word);
      for (u32 off=0;off<88;off+=4)
        if (off!=80) CHECK(c.Load32(request+off)==0xA5A50000u+off);
    }
    c.Store32(request+80,0xA5A50050u);
    for (u32 command=0;command<=5;++command) {
      CHECK(c.Kernel("StfsControlDevice",{0,command})==X_STATUS_INVALID_PARAMETER);
      CHECK(c.Kernel("StfsControlDevice",{request,command})==X_STATUS_NOT_SUPPORTED);
    }
    CHECK(c.Kernel("StfsControlDevice",{request,6})==X_STATUS_INVALID_PARAMETER);
    for (u32 off=0;off<88;off+=4) CHECK(c.Load32(request+off)==0xA5A50000u+off);
  });
}


REX_TEST_CASE("metro_io_runtime: XeCryptRandom uses system entropy and preserves exact guest extent",
              "[kernel][crypt][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 buffer=c.Alloc(72);
    c.Store32(buffer,0x13579BDF);
    c.Store32(buffer+68,0x2468ACE0);
    std::array<u32,16> first{},second{};
    for (u32 offset=4;offset<68;offset+=4) c.Store32(buffer+offset,0xFDFDFDFD);
    c.Kernel("XeCryptRandom",{buffer+4,64});
    for (u32 i=0;i<16;++i) first[i]=c.Load32(buffer+4+i*4);
    c.Kernel("XeCryptRandom",{buffer+4,64});
    for (u32 i=0;i<16;++i) second[i]=c.Load32(buffer+4+i*4);
    const bool independent=first!=second;
    bool varied=false;
    for (auto word:first) if (word!=first.front()) varied=true;
    // Only assert boolean properties; do not print entropy bytes.
    CHECK(independent);
    CHECK(varied);
    CHECK(c.Load32(buffer)==0x13579BDF);
    CHECK(c.Load32(buffer+68)==0x2468ACE0);
    c.Kernel("XeCryptRandom",{buffer+4,0});
    c.Kernel("XeCryptRandom",{0,0});
    bool unchanged=true;
    for (u32 i=0;i<16;++i) if (c.Load32(buffer+4+i*4)!=second[i]) unchanged=false;
    CHECK(unchanged);
    // Also exercise a request larger than one OS-call chunk.
    constexpr u32 size=256*1024+16;
    const u32 large=c.Alloc(size+8);
    c.Store32(large,0x12345678);c.Store32(large+size+4,0x87654321);
    c.Kernel("XeCryptRandom",{large+4,size});
    CHECK(c.Load32(large)==0x12345678);
    CHECK(c.Load32(large+size+4)==0x87654321);
  });
}


REX_TEST_CASE("metro_io_runtime: profile persistence metadata rejects malformed requests",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) { WriteScratch(root,"persist.bin",32); });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 h=c.Alloc(4), iosb=c.Alloc(8), info=c.Alloc(40);
    REQUIRE(c.Kernel("NtOpenFile",{h,kReadWriteAccess,c.AllocAttributes("scratch:\\persist.bin"),iosb,1,0x20})==0);
    const u32 handle=c.Load32(h);
    auto set=[&](u32 address,u32 len,u32 cls,u32 status) {
      return c.Kernel("NtSetInformationFile",{handle,status,address,len,cls});
    };
    c.Store32(iosb,0x12345678);c.Store32(iosb+4,0xCAFEBABE);
    CHECK(set(0xfffffffc,8,XFileEndOfFileInformation,iosb)==X_STATUS_ACCESS_VIOLATION);
    CHECK(set(info,8,XFileEndOfFileInformation,0xfffffffc)==X_STATUS_ACCESS_VIOLATION);
    CHECK(set(info,8,XFilePositionInformation,info)==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(iosb)==0x12345678);
    CHECK(c.Load32(iosb+4)==0xCAFEBABE);
    c.Store32(info,0xffffffff);c.Store32(info+4,0xffffffff);
    for(u32 cls:{XFilePositionInformation,XFileEndOfFileInformation,XFileAllocationInformation})
      CHECK(set(info,8,cls,iosb)==X_STATUS_INVALID_PARAMETER);
    c.Store32(info,0);c.Store32(info+4,16);
    REQUIRE(set(info,8,XFileEndOfFileInformation,iosb)==0);
    REQUIRE(c.Kernel("NtQueryInformationFile",{handle,iosb,info,8,XFileAllocationInformation})==0);
    // Counted rename string points outside guest memory; no host dereference.
    c.Store32(info,0);c.Store32(info+4,0);c.Store32(info+8,0x00040004);c.Store32(info+12,0xfffffffc);
    CHECK(set(info,16,XFileRenameInformation,iosb)==X_STATUS_ACCESS_VIOLATION);
    c.Store32(info,0);
    CHECK(set(info,4,XFileIoPriorityInformation,iosb)==X_STATUS_NOT_SUPPORTED);
    REQUIRE(c.Kernel("NtClose",{handle})==0);
  });
}


REX_TEST_CASE("metro_io_runtime: offline device endpoint opens without authenticating or exposing disk data",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  namespace fs=rex::filesystem;
  auto& mounts=fixture.GetRuntime().GetFileSystem();
  REQUIRE(mounts.Mount({"\\Device\\DeviceAuth",fs::ProviderType::kOfflineEndpoint,{},fs::MountFlags::kNone,{}}));
  CHECK_FALSE(mounts.Mount({"\\Device\\InvalidEndpoint",fs::ProviderType::kOfflineEndpoint,{},fs::MountFlags::kWritable,{}}));
  CHECK_FALSE(mounts.Open("\\Device\\DeviceAuth\\child",{}));
  CHECK_FALSE(mounts.Open("\\Device\\DeviceAuth",{.disposition=fs::Disposition::kOverwrite}));
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 h=c.Alloc(4),iosb=c.Alloc(8),out=c.Alloc(64);
    REQUIRE(c.Kernel("NtOpenFile",{h,3,c.AllocAttributes("\\Device\\DeviceAuth"),iosb,0,0})==0);
    const u32 handle=c.Load32(h);
    auto file=c.GetRuntime().GetObjectTable().Get<FileObject>(handle);
    REQUIRE(file);
    CHECK(rex::HasFlags(file->file->GetInfo().attributes,rex::filesystem::FileAttributes::kDevice));
    std::array<u8,8> bytes{};
    CHECK_FALSE(file->file->Read(bytes,0));
    CHECK_FALSE(file->file->Write(bytes,0));
    CHECK_FALSE(file->file->SetLength(0));
    CHECK_FALSE(file->file->Flush());
    const u32 event=NewEvent(c);
    c.Store32(out,0xCAFEBABE);c.Store32(iosb,0x12345678);c.Store32(iosb+4,0x87654321);
    for(u32 code:{0u,0x70000u,0x74004u,0xffffffffu}) {
      CHECK(c.Kernel("NtDeviceIoControlFile",{handle,event,0,0,iosb,code,0,0,out,64})==X_STATUS_NOT_SUPPORTED);
      CHECK(c.Load32(out)==0xCAFEBABE);
      CHECK(c.Load32(iosb)==0x12345678);
      CHECK(c.Load32(iosb+4)==0x87654321);
    }
    CHECK(c.Kernel("NtWaitForSingleObjectEx",{event,1,0,c.AllocQuad(0)})==X_STATUS_TIMEOUT);
    CHECK(c.Kernel("NtQueryVolumeInformationFile",{handle,iosb,out,64,XFileFsSizeInformation})==X_STATUS_NOT_SUPPORTED);
    CHECK(c.Load32(out)==0xCAFEBABE);
    const u32 request_iosb=c.Alloc(8);
    c.Store32(request_iosb,0x12345678);
    c.Store32(request_iosb+4,0x87654321);
    auto wait_for_device=[&](u32 file_handle,u32 output,u32 size) {
      return c.Kernel("NtDeviceIoControlFile",{file_handle,0,0x816E7410,0x4000,
          request_iosb,0x00474000,0,0,output,size});
    };
    CHECK(wait_for_device(handle,out,3)==X_STATUS_BUFFER_TOO_SMALL);
    CHECK(wait_for_device(handle,0,4)==X_STATUS_ACCESS_VIOLATION);
    CHECK(wait_for_device(handle,request_iosb+4,4)==X_STATUS_INVALID_PARAMETER);
    REQUIRE(wait_for_device(handle,out,4)==X_STATUS_PENDING);
    CHECK(wait_for_device(handle,out,4)==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(out)==0xCAFEBABE);
    CHECK(c.Load32(request_iosb)==0x12345678);
    CHECK(c.Load32(request_iosb+4)==0x87654321);
    CHECK(c.Kernel("NtClose",{event})==0);
    file={};
    CHECK(c.Kernel("NtClose",{handle})==0);
    CHECK(wait_for_device(handle,out,4)==X_STATUS_INVALID_HANDLE);
    REQUIRE(c.Kernel("NtOpenFile",{h,3,c.AllocAttributes("\\Device\\DeviceAuth"),iosb,0,0})==0);
    const u32 reopened=c.Load32(h);
    CHECK(wait_for_device(reopened,out,4)==X_STATUS_PENDING);
    CHECK(c.Kernel("NtClose",{reopened})==0);
  });
}


REX_TEST_CASE("metro_io_runtime: original counted ANSI path append preserves all bytes and capacity",
              "[kernel][rtl][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 dst=c.Alloc(8),src=c.Alloc(8),buffer=c.Alloc(24),input=c.Alloc(8);
    auto desc=[&](u32 address,u32 length,u32 capacity,u32 pointer) {
      c.Store32(address,(length<<16)|capacity);c.Store32(address+4,pointer);
    };
    auto append=[&] {return c.Kernel("RtlAppendStringToString",{dst,src});};
    c.Store32(buffer,0x41424344);
    c.Store32(buffer+4,0xDEADBEEF);
    c.Store32(buffer+8,0xCAFEF00D);
    c.Store32(input,0x45004647); // embedded NUL is part of a counted string.
    desc(dst,4,8,buffer);desc(src,4,4,input);
    REQUIRE(append()==X_STATUS_SUCCESS);
    CHECK(c.Load32(dst)==0x00080008);
    CHECK(c.Load32(dst+4)==buffer);
    CHECK(c.Load32(buffer)==0x41424344);
    CHECK(c.Load32(buffer+4)==0x45004647);
    CHECK(c.Load32(buffer+8)==0xCAFEF00D);
    // Exact fit is valid; another byte must not truncate or change anything.
    desc(src,1,1,input);
    CHECK(append()==X_STATUS_BUFFER_TOO_SMALL);
    CHECK(c.Load32(dst)==0x00080008);
    CHECK(c.Load32(buffer+4)==0x45004647);
    CHECK(c.Load32(buffer+8)==0xCAFEF00D);
    // Self-buffer append and overlapping ranges use the actual counted bytes.
    desc(dst,4,12,buffer);desc(src,4,4,buffer+2);
    REQUIRE(append()==X_STATUS_SUCCESS);
    CHECK(c.Load32(buffer+4)==0x43444500);
    CHECK(c.Load32(buffer+8)==0xCAFEF00D);
    // Empty source is a no-op, even with no buffer.
    desc(src,0,0,0);
    REQUIRE(append()==X_STATUS_SUCCESS);
    CHECK(c.Load32(dst)==0x0008000C);
    desc(src,3,2,input);
    CHECK(append()==X_STATUS_INVALID_PARAMETER);
    desc(src,2,2,0xFFFFFFFF);
    CHECK(append()==X_STATUS_ACCESS_VIOLATION);
    desc(dst,0,4,0xFFFFFFFF);desc(src,2,2,input);
    CHECK(append()==X_STATUS_ACCESS_VIOLATION);
    desc(dst,0,8,dst+2);
    CHECK(append()==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(dst)==0x00000008);
    CHECK(c.Load32(dst+4)==dst+2);
    CHECK(c.Kernel("RtlAppendStringToString",{0,src})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("RtlAppendStringToString",{dst,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
  });
}

REX_TEST_CASE("metro_io_runtime: utility device allocation matches original caller extent",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 result = c.Alloc(8);
    c.Store32(result, 0x12345678);
    c.Store32(result+4, 0xabcdef01);
    CHECK(c.Kernel("IoCreateDevice", {0,24,0,36,0,0xfffffffc}) ==
          rex::kernel::X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("IoCreateDevice", {0,0xffffffff,0,36,0,result}) ==
          rex::kernel::X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(result) == 0x12345678);
    REQUIRE(c.Kernel("IoCreateDevice", {0,24,0,36,0,result}) == 0);
    const u32 device=c.Load32(result);
    REQUIRE(device != 0);
    const u32 extension=c.Load32(device+24);
    REQUIRE(extension != 0);
    CHECK(c.Load32(device+36) == 0);
    CHECK(c.Load32(extension+20) == 0);
    c.Store32(device+32,512);
    c.Store32(device+36,3);
    c.Store32(extension+20,0xfeedface);
    CHECK(c.Load32(device+36) == 3);
    CHECK(c.Load32(extension+20) == 0xfeedface);
    CHECK(c.Load32(result+4) == 0xabcdef01);
    // A forged guest extension pointer must not redirect deletion.
    c.Store32(device+24,result);
    (void)c.Kernel("IoDeleteDevice",{device});
    (void)c.Kernel("IoDeleteDevice",{device});
    (void)c.Kernel("IoDeleteDevice",{result});
    CHECK(c.Load32(result+4) == 0xabcdef01);
    REQUIRE(c.Kernel("IoCreateDevice", {0,0x2000,0,36,0,result}) == 0);
    const u32 next=c.Load32(result);
    REQUIRE(next != 0);
    const u32 larger=c.Load32(next+24);
    REQUIRE(larger != 0);
    CHECK(c.Load32(next+36) == 0);
    CHECK(c.Load32(larger+0x1ffc) == 0);
    (void)c.Kernel("IoDeleteDevice",{next});
  });
}

REX_TEST_CASE("metro_io_runtime: mount alias queries validate counted destinations",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 out=c.Alloc(4),attrs=c.AllocAttributes("scratch:");
    c.Store32(out,0x12345678);
    CHECK(c.Kernel("NtOpenSymbolicLinkObject",{0xfffffffc,attrs})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtOpenSymbolicLinkObject",{out,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Load32(out)==0x12345678);
    REQUIRE(c.Kernel("NtOpenSymbolicLinkObject",{out,attrs})==0);
    const u32 handle=c.Load32(out);
    const u32 desc=c.Alloc(8),buffer=c.Alloc(64);
    auto query=[&] {return c.Kernel("NtQuerySymbolicLinkObject",{handle,desc});};
    c.Store32(desc,0x00040040);
    c.Store32(desc+4,0xfffffffc);
    CHECK(query()==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Load32(desc)==0x00040040);
    c.Store32(desc+4,desc);
    CHECK(query()==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(desc)==0x00040040);
    CHECK(c.Load32(desc+4)==desc);
    CHECK(c.Kernel("NtQuerySymbolicLinkObject",{handle,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    c.Store32(desc+4,buffer);
    c.Store32(buffer+4,0xabcdef01);
    c.Store32(desc,4); // four-byte capacity, preserve legacy counted truncation.
    REQUIRE(query()==0);
    CHECK(c.Load32(desc)==0x00040004);
    CHECK(c.Load32(buffer)==0x5c446576); // "\\Dev"
    CHECK(c.Load32(buffer+4)==0xabcdef01);
    c.Store32(desc,64);
    REQUIRE(query()==0);
    CHECK(c.Load32(desc)==0x000f0040); // "\\Device\\Scratch" is 15 bytes.
    REQUIRE(c.Kernel("NtClose",{handle})==0);

    auto translate=[&](u32 name,u32 target) {
      return c.Kernel("ObTranslateSymbolicLink",{name,target});
    };
    c.Store32(desc,64);
    REQUIRE(translate(attrs,desc)==X_STATUS_SUCCESS);
    CHECK(c.Load32(desc)==0x000f0040);
    CHECK(c.Load32(buffer)==0x5c446576);

    // Original XAM translates the whole package path, then creates that file.
    c.Store32(desc,64);
    const u32 package=c.AllocAttributes("scratch:\\profile.bin");
    REQUIRE(translate(package,desc)==X_STATUS_SUCCESS);
    CHECK(c.Load32(desc)==0x001b0040);
    const u32 translated=c.AllocAttributes("unused:");
    c.Store32(translated+4,desc);
    const u32 status=c.Alloc(8);
    REQUIRE(c.Kernel("NtCreateFile",{out,kReadWriteAccess,translated,
                                     status,0,0x80,1,2,0x60})==X_STATUS_SUCCESS);
    REQUIRE(c.Kernel("NtClose",{c.Load32(out)})==X_STATUS_SUCCESS);
    REQUIRE(c.Kernel("NtOpenFile",{out,kReadWriteAccess,package,status,1,0x60})==
            X_STATUS_SUCCESS);
    REQUIRE(c.Kernel("NtClose",{c.Load32(out)})==X_STATUS_SUCCESS);

    c.Store32(desc,0x000f0040);
    const u32 missing=c.AllocAttributes("missing:");
    CHECK(translate(missing,desc)==X_STATUS_OBJECT_NAME_NOT_FOUND);
    CHECK(c.Load32(desc)==0x000f0040);
    CHECK(translate(0xfffffffc,desc)==X_STATUS_ACCESS_VIOLATION);
    CHECK(translate(attrs,0xfffffffc)==X_STATUS_ACCESS_VIOLATION);
    c.Store32(desc+4,desc);
    CHECK(translate(attrs,desc)==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Load32(desc+4)==desc);
  });
}

REX_TEST_CASE("metro_io_runtime: flush validates completion destination before touching the file",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture([](const std::filesystem::path& root) {
    WriteScratch(root,"flush.bin",16);
  });
  MountScratch(fixture);
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 out=c.Alloc(4),iosb=c.Alloc(8);
    REQUIRE(c.Kernel("NtCreateFile",{out,kReadWriteAccess,c.AllocAttributes("scratch:\\flush.bin"),
                                    iosb,0,0,3,1,0x20})==0);
    const u32 handle=c.Load32(out);
    CHECK(c.Kernel("NtFlushBuffersFile",{handle,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    c.Store32(iosb,0x12345678);
    c.Store32(iosb+4,0x87654321);
    REQUIRE(c.Kernel("NtFlushBuffersFile",{handle,iosb})==0);
    CHECK(c.Load32(iosb)==0);
    CHECK(c.Load32(iosb+4)==0);
    REQUIRE(c.Kernel("NtFlushBuffersFile",{handle,0})==0);
    REQUIRE(c.Kernel("NtClose",{handle})==0);
  });
}

#include <chrono>
REX_TEST_CASE("metro_io_runtime: completion output faults preserve pending records and full timeout",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    const u32 out=c.Alloc(8), key=c.Alloc(8), context=c.Alloc(8), status=c.Alloc(12);
    c.Store32(out,0x12345678); c.Store32(out+4,0x89abcdef);
    CHECK(c.Kernel("NtCreateIoCompletion",{0,0x1F0003,0,1})==X_STATUS_INVALID_PARAMETER);
    CHECK(c.Kernel("NtCreateIoCompletion",{0xfffffffc,0x1F0003,0,1})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Load32(out)==0x12345678);
    REQUIRE(c.Kernel("NtCreateIoCompletion",{out,0x1F0003,0,1})==0);
    CHECK(c.Load32(out+4)==0x89abcdef);
    const u32 port=c.Load32(out);
    c.Store32(key,0x11111111); c.Store32(key+4,0x22222222);
    c.Store32(context,0x33333333); c.Store32(context+4,0x44444444);
    c.Store32(status,0x55555555); c.Store32(status+4,0x66666666);
    c.Store32(status+8,0x77777777);
    const u32 poll=c.AllocQuad(0);
    REQUIRE(c.Kernel("NtSetIoCompletion",{port,11,22,0,33})==0);
    CHECK(c.Kernel("NtRemoveIoCompletion",{port,0xfffffffc,context,status,poll})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtRemoveIoCompletion",{port,key,0xfffffffc,status,poll})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtRemoveIoCompletion",{port,key,context,0xfffffffc,poll})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Kernel("NtRemoveIoCompletion",{port,key,context,status,0xfffffffc})==X_STATUS_ACCESS_VIOLATION);
    CHECK(c.Load32(key)==0x11111111);
    CHECK(c.Load32(context)==0x33333333);
    CHECK(c.Load32(status)==0x55555555);
    REQUIRE(c.Kernel("NtRemoveIoCompletion",{port,key,context,status,poll})==0);
    CHECK(c.Load32(key)==11);
    CHECK(c.Load32(context)==22);
    CHECK(c.Load32(status)==0);
    CHECK(c.Load32(status+4)==33);
    CHECK(c.Load32(key+4)==0x22222222);
    CHECK(c.Load32(context+4)==0x44444444);
    CHECK(c.Load32(status+8)==0x77777777);
    const u32 relative=c.AllocQuad(static_cast<u64>(-400000ll)); // 40 ms
    const auto before=std::chrono::steady_clock::now();
    CHECK(c.Kernel("NtRemoveIoCompletion",{port,key,context,status,relative})==X_STATUS_TIMEOUT);
    CHECK(std::chrono::steady_clock::now()-before>=std::chrono::milliseconds(20));
    CHECK(c.Load32(key)==11);
    CHECK(c.Load32(status+4)==33);
    REQUIRE(c.Kernel("NtClose",{port})==0);
  });
}

REX_TEST_CASE("metro_io_runtime: completion queue capacity preserves FIFO and recovers",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    using namespace rex::kernel;
    constexpr u32 capacity=1024;
    const u32 out=c.Alloc(4), key=c.Alloc(4), context=c.Alloc(4), status=c.Alloc(8);
    const u32 poll=c.AllocQuad(0);
    REQUIRE(c.Kernel("NtCreateIoCompletion",{out,0x1F0003,0,1})==0);
    const u32 port=c.Load32(out);
    for (u32 i=0;i<capacity;++i)
      REQUIRE(c.Kernel("NtSetIoCompletion",{port,i,i+1,0,i+2})==0);
    CHECK(c.Kernel("NtSetIoCompletion",{port,0xdeadbeef,0,0,0})==X_STATUS_INSUFFICIENT_RESOURCES);
    for (u32 i=0;i<capacity;++i) {
      REQUIRE(c.Kernel("NtRemoveIoCompletion",{port,key,context,status,poll})==0);
      CHECK(c.Load32(key)==i);
      CHECK(c.Load32(context)==i+1);
      CHECK(c.Load32(status+4)==i+2);
    }
    CHECK(c.Kernel("NtRemoveIoCompletion",{port,key,context,status,poll})==X_STATUS_TIMEOUT);
    REQUIRE(c.Kernel("NtSetIoCompletion",{port,0xabcdef01,0,0,9})==0);
    REQUIRE(c.Kernel("NtRemoveIoCompletion",{port,key,context,status,poll})==0);
    CHECK(c.Load32(key)==0xabcdef01);
    CHECK(c.Load32(status+4)==9);
    CHECK(c.Kernel("NtRemoveIoCompletion",{port,key,context,status,poll})==X_STATUS_TIMEOUT);
    REQUIRE(c.Kernel("NtClose",{port})==0);
  });
}


REX_TEST_CASE("metro_io_runtime: retail RTL compares matching prefix bytes and ignores partial word",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    constexpr u32 pattern=0x12345678;
    const u32 buffer=c.Alloc(64);
    REQUIRE(buffer%4==0);
    for (u32 mismatch=0;mismatch<=16;++mismatch) {
      for (u32 i=0;i<16;++i)
        c.Store32(buffer+4*i,i==mismatch?pattern^1:pattern);
      for (u32 length=0;length<=67;++length) {
        const u32 prefix=4*(mismatch<length/4?mismatch:length/4);
        CHECK(c.Kernel("RtlCompareMemoryUlong",{buffer,length,pattern})==prefix);
      }
    }
  });
}


REX_TEST_CASE("metro_io_runtime: retail RTL byte comparison stops at first mismatch",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 left=c.Alloc(64), right=c.Alloc(64);
    for (u32 mismatch=0;mismatch<=16;++mismatch) {
      for (u32 i=0;i<16;++i) {
        c.Store32(left+4*i,0x12345678);
        u32 value=0x12345678;
        if (mismatch/4==i)
          value^=0x80u<<(24-8*(mismatch%4));
        c.Store32(right+4*i,value);
      }
      for (u32 length=0;length<=32;++length) {
        const u32 expected=mismatch<length?mismatch:length;
        CHECK(c.Kernel("RtlCompareMemory",{left,right,length})==expected);
      }
    }
  });
}

REX_TEST_CASE("metro_io_runtime: retail counted RTL comparison and Unicode copy",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 left=c.Alloc(32), right=c.Alloc(32);
    c.Store32(left,0x41424344); c.Store32(left+4,0x45464748); c.Store32(left+8,0);
    c.Store32(right,0x61626364); c.Store32(right+4,0x65666768); c.Store32(right+8,0);
    for (u32 fold=0;fold<=1;++fold)
      for (u32 n1=0;n1<=8;++n1)
        for (u32 n2=0;n2<=8;++n2) {
          const u32 expected=(!fold&&n1&&n2)?static_cast<u32>(-32):n1-n2;
          CHECK(static_cast<u32>(c.Kernel("RtlCompareStringN",{left,n1,right,n2,fold}))==expected);
        }
    const u32 src=c.Alloc(64),dst=c.Alloc(64),desc=c.Alloc(16);
    for (u32 i=0;i<8;++i) c.Store32(src+4*i,((65+2*i)<<16)|(66+2*i));
    for (u32 length=0;length<=16;length+=2)
      for (u32 capacity=0;capacity<=20;capacity+=2) {
        for (u32 i=0;i<16;++i)c.Store32(dst+4*i,0x5a5a5a5a);
        c.Store32(desc,capacity*2);c.Store32(desc+4,dst);
        c.Store32(desc+8,(length*2<<16)|((length+1)*2));c.Store32(desc+12,src);
        c.Kernel("RtlCopyUnicodeString",{desc,desc+8});
        const u32 count=std::min(length,capacity);
        CHECK(c.Load32(desc)==((count*2<<16)|capacity*2));
        CHECK(c.Load32(desc+4)==dst);
        for(u32 i=0;i<16;++i) {
          const auto unit=[&](u32 j)->u32 {return j<count?65+j:(j==count&&capacity>count)?0:0x5a5a;};
          CHECK(c.Load32(dst+4*i)==((unit(2*i)<<16)|unit(2*i+1)));
        }
      }
    c.Store32(desc,(4u<<16)|8u);c.Store32(dst,0x5a5a5a5a);
    c.Kernel("RtlCopyUnicodeString",{desc,0});
    CHECK(c.Load32(desc)==8);CHECK(c.Load32(dst)==0x5a5a5a5a);
  });
}

REX_TEST_CASE("metro_io_runtime: retail CRC incremental seeds",
              "[kernel][files][metro_io_runtime]") {
  KernelFixture fixture;
  fixture.RunOnGuestThread([](Caller& c) {
    const u32 input=c.Alloc(16);
    c.Store32(input,0x31323334);c.Store32(input+4,0x35363738);c.Store32(input+8,0x39000000);
    CHECK(c.Kernel("RtlComputeCrc32",{0,input,9})==0xcbf43926u);
    const u32 seed=0x12345678;
    CHECK(c.Kernel("RtlComputeCrc32",{seed,input,0})==seed);
    const u32 prefix=c.Kernel("RtlComputeCrc32",{seed,input,4});
    CHECK(c.Kernel("RtlComputeCrc32",{prefix,input+4,5})==c.Kernel("RtlComputeCrc32",{seed,input,9}));
  });
}
