// Copyright 2026 Hongbo Zhang
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

///|
test "PE Go 1.26.5 parity: COFF amd64 obj, COFF 386 obj with DWARF, and PE32 exec imports" {
  // 1. amd64 COFF object file
  let f64 = @pe.parse(fixture_pe_amd64_obj())
  @test.assert_eq(f64.header.machine, @pe.IMAGE_FILE_MACHINE_AMD64)
  inspect(f64.sections.length(), content="6")
  inspect(f64.symbols.length(), content="10")
  let text = match f64.section(".text") {
    Some(s) => s
    None => abort("missing .text")
  }
  inspect(text.relocs.length(), content="3")
  // Reading .bss (offset == 0) must raise PeError
  let bss_err = match f64.section(".bss") {
    Some(s) =>
      try {
        ignore(s.data())
        ""
      } catch {
        err => err.to_string()
      }
    None => "missing"
  }
  inspect(
    bss_err,
    content="pe: unexpected read from section with uninitialized data",
  )

  // 2. 386 COFF object file with DWARF + DOS Windows paths
  let f32 = @pe.parse(fixture_pe_386_obj())
  @test.assert_eq(f32.header.machine, @pe.IMAGE_FILE_MACHINE_I386)
  inspect(f32.sections.length(), content="12")
  inspect(f32.symbols.length(), content="16")
  let d = f32.dwarf()
  let r = d.reader()
  let cu = match r.next() {
    Some(e) => e
    None => abort("missing CU")
  }
  @test.assert_eq(cu.val(@dwarf.ATTR_NAME), Some(Str("hello.c")))
  @test.assert_eq(d.ranges(cu), [(0UL, 33UL)])
  let lr = match d.line_reader(cu) {
    Some(lr) => lr
    None => abort("missing LineReader")
  }
  let row0 = match lr.next() {
    Some(e) => e
    None => abort("missing row0")
  }
  inspect(row0.address, content="0")
  inspect(row0.line, content="5")
  @test.assert_eq(
    row0.file,
    Some({
      name: "g:\\opensource\\go\\src\\pkg\\debug\\pe\\testdata\\hello.c",
      mtime: 0UL,
      length: 0UL,
    }),
  )

  // 3. PE32 executable with OptionalHeader32 & 29 ImportedSymbols
  let exe = @pe.parse(fixture_pe_386_exec())
  @test.assert_eq(exe.header.machine, @pe.IMAGE_FILE_MACHINE_I386)
  inspect(exe.sections.length(), content="8")
  let oh = match exe.optional_header {
    Some(o) => o
    None => abort("missing optional header")
  }
  inspect(oh.is_pe64, content="false")
  inspect(oh.magic, content="267")
  let imps = exe.imported_symbols()
  inspect(imps.length(), content="29")
  inspect(imps[0], content="DeleteCriticalSection:KERNEL32.dll")
  inspect(imps[28], content="vfprintf:msvcrt.dll")
  @test.assert_eq(exe.imported_libraries(), ["KERNEL32.dll", "msvcrt.dll"])
}

///|
test "PE adversarial: invalid signature and short file" {
  let e1 = try {
    ignore(@pe.parse(b"MZ"))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(e1, content="pe: file too short")

  // P1-4: truncated PE section data raises error on data()
  let exe_raw = fixture_pe_386_exec()
  let truncated = exe_raw[0:exe_raw.length() - 20]
  let f_trunc = @pe.parse(truncated)
  // Pick any section whose offset + size > truncated.length()
  let mut saw_trunc = false
  for s in f_trunc.sections {
    if s.offset > 0U &&
      s.offset.to_uint64() + s.size.to_uint64() > truncated.length().to_uint64() {
      let msg = try {
        ignore(s.data())
        ""
      } catch {
        err => err.to_string()
      }
      if msg == "pe: section data truncated" {
        saw_trunc = true
      }
    }
  }
  assert_true(saw_trunc)

  // P0-B regression: overlapping shifted ordinal thunk descriptors in PE32 must terminate
  // cleanly without quadratic iteration and without OOM
  let exe_ov = FixedArray::make(exe_raw.length(), b'\x00')
  for i = 0; i < exe_raw.length(); i = i + 1 {
    exe_ov[i] = exe_raw[i]
  }
  let exe_parsed = @pe.parse(exe_raw)
  let idata = match exe_parsed.section(".idata") {
    Some(s) => s
    None => abort("missing .idata")
  }
  let id_off = idata.offset.reinterpret_as_int()
  let id_rva = idata.virtual_address
  // Place 4 shifted descriptors at start of .idata pointing to overlapping ordinal thunks at id_rva + 128
  for d = 0; d < 4; d = d + 1 {
    let p = id_off + d * 20
    let trva = id_rva + 128U + (d * 4).reinterpret_as_uint()
    for k = 0; k < 4; k = k + 1 {
      exe_ov[p + k] = ((trva >> (k * 8)) & 0xFFU).to_byte() // OriginalFirstThunk
      exe_ov[p + 12 + k] = (((id_rva + 112U) >> (k * 8)) & 0xFFU).to_byte() // Name
    }
  }
  // Zero terminator descriptor at d = 4
  for k = 0; k < 20; k = k + 1 {
    exe_ov[id_off + 80 + k] = b'\x00'
  }
  // DLL name "x.dll\0" at id_off + 112
  let dll_name : Bytes = b"x.dll\x00"
  for k = 0; k < dll_name.length(); k = k + 1 {
    exe_ov[id_off + 112 + k] = dll_name[k]
  }
  // 16 ordinal thunks (bit 31 set: 0x80000001) at id_off + 128, terminated by 0
  for t = 0; t < 16; t = t + 1 {
    let tp = id_off + 128 + t * 4
    exe_ov[tp] = (t + 1).to_byte()
    exe_ov[tp + 1] = b'\x00'
    exe_ov[tp + 2] = b'\x00'
    exe_ov[tp + 3] = b'\x80'
  }
  for k = 0; k < 4; k = k + 1 {
    exe_ov[id_off + 128 + 16 * 4 + k] = b'\x00'
  }
  let f_ov = @pe.parse(Bytes::from_array(exe_ov))
  // All thunks are ordinals and overlapping ones break on revisit -> 0 named symbols, fast & clean!
  @test.assert_eq(f_ov.imported_symbols(), [])
  @test.assert_eq(f_ov.imported_libraries(), [
    "x.dll", "x.dll", "x.dll", "x.dll",
  ])
}

///|
fn put_u16_le(buf : FixedArray[Byte], off : Int32, v : UInt32) -> Unit {
  buf[off] = (v & 0xFFU).to_byte()
  buf[off + 1] = ((v >> 8) & 0xFFU).to_byte()
}

///|
fn put_u32_le(buf : FixedArray[Byte], off : Int32, v : UInt32) -> Unit {
  buf[off] = (v & 0xFFU).to_byte()
  buf[off + 1] = ((v >> 8) & 0xFFU).to_byte()
  buf[off + 2] = ((v >> 16) & 0xFFU).to_byte()
  buf[off + 3] = ((v >> 24) & 0xFFU).to_byte()
}

///|
fn put_bytes(buf : FixedArray[Byte], off : Int32, s : Bytes) -> Unit {
  for i = 0; i < s.length(); i = i + 1 {
    buf[off + i] = s[i]
  }
}

///|
fn build_synth_pe32(
  num_extra_sections : Int32,
  idata : Bytes,
  rdata : Bytes?,
) -> Bytes {
  let num_secs = 1 + (if rdata is Some(_) { 1 } else { 0 }) + num_extra_sections
  let sec_table_off = 312
  let idata_off = sec_table_off + num_secs * 40
  let rdata_off = idata_off + idata.length()
  let total_len = match rdata {
    Some(r) => rdata_off + r.length()
    None => rdata_off
  }
  let buf = FixedArray::make(total_len, b'\x00')
  // DOS header
  buf[0] = b'M'
  buf[1] = b'Z'
  put_u32_le(buf, 60, 64U)
  // PE signature + COFF header
  put_bytes(buf, 64, b"PE\x00\x00")
  put_u16_le(buf, 68, 0x014CU) // I386
  put_u16_le(buf, 70, num_secs.reinterpret_as_uint())
  put_u16_le(buf, 84, 224U) // SizeOfOptionalHeader (96 + 16*8)
  // PE32 optional header at 88
  put_u16_le(buf, 88, 0x010BU)
  put_u32_le(buf, 88 + 92, 16U) // NumberOfRvaAndSizes
  // IMAGE_DIRECTORY_ENTRY_IMPORT (index 1) at 88 + 96 + 8
  put_u32_le(buf, 88 + 96 + 8, 0x1000U)
  put_u32_le(buf, 88 + 96 + 12, idata.length().reinterpret_as_uint())
  // Section 0: .idata at RVA 0x1000
  put_bytes(buf, sec_table_off, b".idata\x00\x00")
  put_u32_le(buf, sec_table_off + 8, idata.length().reinterpret_as_uint())
  put_u32_le(buf, sec_table_off + 12, 0x1000U)
  put_u32_le(buf, sec_table_off + 16, idata.length().reinterpret_as_uint())
  put_u32_le(buf, sec_table_off + 20, idata_off.reinterpret_as_uint())
  put_bytes(buf, idata_off, idata)
  // Optional Section 1: .rdata at RVA 0x10000
  match rdata {
    Some(r) => {
      let sh = sec_table_off + 40
      put_bytes(buf, sh, b".rdata\x00\x00")
      put_u32_le(buf, sh + 8, r.length().reinterpret_as_uint())
      put_u32_le(buf, sh + 12, 0x10000U)
      put_u32_le(buf, sh + 16, r.length().reinterpret_as_uint())
      put_u32_le(buf, sh + 20, rdata_off.reinterpret_as_uint())
      put_bytes(buf, rdata_off, r)
    }
    None => ()
  }
  Bytes::from_array(buf)
}

///|
test "pe import p0-b regressions" {
  // 1. Cross-section RVA lookup: .idata descriptor & thunk point to strings in .rdata
  let idata1 = FixedArray::make(64, b'\x00')
  put_u32_le(idata1, 0, 0x1028U) // OriginalFirstThunk at idata + 40
  put_u32_le(idata1, 12, 0x10000U) // DLL Name in .rdata + 0
  put_u32_le(idata1, 40, 0x10010U) // Hint/Name in .rdata + 16 (hint=2B, name at +18)
  let rdata1 = FixedArray::make(64, b'\x00')
  put_bytes(rdata1, 0, b"cross.dll\x00")
  put_bytes(rdata1, 18, b"CrossFn\x00")
  let f_cross = @pe.parse(
    build_synth_pe32(
      0,
      Bytes::from_array(idata1),
      Some(Bytes::from_array(rdata1)),
    ),
  )
  @test.assert_eq(f_cross.imported_libraries(), ["cross.dll"])
  @test.assert_eq(f_cross.imported_symbols(), ["CrossFn:cross.dll"])

  // 2. NUL-free import string scan: single small NUL-free section returns empty name cleanly,
  //    and repeated NUL-free scans across distinct RVAs trip MAX_STRING_BYTES scan budget.
  let rdata_nonul_small = FixedArray::make(64, b'A')
  put_bytes(rdata_nonul_small, 0, b"n.dll\x00")
  let f_nonul_small = @pe.parse(
    build_synth_pe32(
      0,
      Bytes::from_array(idata1),
      Some(Bytes::from_array(rdata_nonul_small)),
    ),
  )
  @test.assert_eq(f_nonul_small.imported_symbols(), [":n.dll"])

  // Repeated NUL-free scans: 4100 thunks pointing into an 8192-byte NUL-free .rdata
  let idata_scan = FixedArray::make(40 + 4101 * 4, b'\x00')
  put_u32_le(idata_scan, 0, 0x1028U)
  put_u32_le(idata_scan, 12, 0x10000U)
  for t = 0; t < 4100; t = t + 1 {
    put_u32_le(idata_scan, 40 + t * 4, 0x10010U + t.reinterpret_as_uint())
  }
  let rdata_nonul = FixedArray::make(8192, b'B')
  put_bytes(rdata_nonul, 0, b"n.dll\x00")
  let f_nonul = @pe.parse(
    build_synth_pe32(
      0,
      Bytes::from_array(idata_scan),
      Some(Bytes::from_array(rdata_nonul)),
    ),
  )
  let scan_err = try {
    ignore(f_nonul.imported_symbols())
    ""
  } catch {
    err => err.to_string()
  }
  inspect(scan_err, content="pe: import string table exceeds scan budget")

  // 3. Many-section unmapped-RVA lookup cap: 4097 sections + 4100 distinct unmapped hint/name RVAs
  let idata_many = FixedArray::make(64 + 4101 * 4, b'\x00')
  put_u32_le(idata_many, 0, 0x1040U) // OriginalFirstThunk at idata + 64
  put_u32_le(idata_many, 12, 0x1028U) // DLL name inside .idata at +40
  put_bytes(idata_many, 40, b"m.dll\x00")
  for t = 0; t < 4100; t = t + 1 {
    put_u32_le(
      idata_many,
      64 + t * 4,
      0x5000_0000U + (t * 4).reinterpret_as_uint(),
    )
  }
  let f_many = @pe.parse(
    build_synth_pe32(4096, Bytes::from_array(idata_many), None),
  )
  let many_err = try {
    ignore(f_many.imported_symbols())
    ""
  } catch {
    err => err.to_string()
  }
  inspect(many_err, content="pe: import section lookup exceeds safety budget")
}
