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
/// Errors raised while parsing PE/COFF object files or executables.
#derive(Eq, @debug.Debug)
pub(all) suberror PeError {
  Format(String)
}

///|
pub impl Show for PeError with fn output(self, logger) {
  match self {
    Format(msg) => logger.write_string("pe: \{msg}")
  }
}

// Machine architecture constants (IMAGE_FILE_MACHINE_*).

///|
/// Unknown machine type.
pub const IMAGE_FILE_MACHINE_UNKNOWN : UInt16 = 0x0000

///|
/// Intel 386 (`x86`).
pub const IMAGE_FILE_MACHINE_I386 : UInt16 = 0x014C

///|
/// ARM Thumb-2 little-endian.
pub const IMAGE_FILE_MACHINE_ARMNT : UInt16 = 0x01C4

///|
/// RISC-V 32-bit.
pub const IMAGE_FILE_MACHINE_RISCV32 : UInt16 = 0x5032

///|
/// RISC-V 64-bit.
pub const IMAGE_FILE_MACHINE_RISCV64 : UInt16 = 0x5064

///|
/// RISC-V 128-bit.
pub const IMAGE_FILE_MACHINE_RISCV128 : UInt16 = 0x5128

///|
/// x86-64 (`AMD64`).
pub const IMAGE_FILE_MACHINE_AMD64 : UInt16 = 0x8664

///|
/// ARM64 (`AArch64`).
pub const IMAGE_FILE_MACHINE_ARM64 : UInt16 = 0xAA64

// Data directory indices.

///|
/// Export table directory index.
pub const IMAGE_DIRECTORY_ENTRY_EXPORT : Int32 = 0

///|
/// Import table directory index.
pub const IMAGE_DIRECTORY_ENTRY_IMPORT : Int32 = 1

///|
/// Base relocation table directory index.
pub const IMAGE_DIRECTORY_ENTRY_BASERELOC : Int32 = 5

///|
/// Debug directory index.
pub const IMAGE_DIRECTORY_ENTRY_DEBUG : Int32 = 6

// Section characteristic flags.

///|
/// Section contains executable code.
pub const IMAGE_SCN_CNT_CODE : UInt32 = 0x0000_0020U

///|
/// Section contains initialized data.
pub const IMAGE_SCN_CNT_INITIALIZED_DATA : UInt32 = 0x0000_0040U

///|
/// Section contains uninitialized data.
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA : UInt32 = 0x0000_0080U

///|
/// Section is executable.
pub const IMAGE_SCN_MEM_EXECUTE : UInt32 = 0x2000_0000U

///|
/// Section is readable.
pub const IMAGE_SCN_MEM_READ : UInt32 = 0x4000_0000U

///|
/// Section is writable.
pub const IMAGE_SCN_MEM_WRITE : UInt32 = 0x8000_0000U

///|
const COFF_SYMBOL_SIZE : UInt64 = 18UL

///|
const MAX_DECOMPRESS_BYTES : UInt64 = 128UL * 1024UL * 1024UL

///|
const MAX_STRING_BYTES : Int64 = 16L * 1024L * 1024L

///|
const MAX_IMPORT_DIRS : Int32 = 4096

///|
const MAX_IMPORT_SYMBOLS : Int32 = 65_536

///|
/// COFF file header (`IMAGE_FILE_HEADER`).
#derive(Eq, @debug.Debug)
pub(all) struct FileHeader {
  machine : UInt16
  number_of_sections : UInt16
  time_date_stamp : UInt32
  pointer_to_symbol_table : UInt32
  number_of_symbols : UInt32
  size_of_optional_header : UInt16
  characteristics : UInt16
}

///|
/// Entry in the PE optional header data directory table.
#derive(Eq, @debug.Debug)
pub(all) struct DataDirectory {
  virtual_address : UInt32
  size : UInt32
}

///|
/// PE32 (`0x10B`) or PE32+ (`0x20B`) optional header.
#derive(Eq, @debug.Debug)
pub(all) struct OptionalHeader {
  magic : UInt16
  is_pe64 : Bool
  major_linker_version : Byte
  minor_linker_version : Byte
  size_of_code : UInt32
  size_of_initialized_data : UInt32
  size_of_uninitialized_data : UInt32
  address_of_entry_point : UInt32
  base_of_code : UInt32
  base_of_data : UInt32
  image_base : UInt64
  section_alignment : UInt32
  file_alignment : UInt32
  size_of_image : UInt32
  size_of_headers : UInt32
  checksum : UInt32
  subsystem : UInt16
  dll_characteristics : UInt16
  size_of_stack_reserve : UInt64
  size_of_stack_commit : UInt64
  size_of_heap_reserve : UInt64
  size_of_heap_commit : UInt64
  loader_flags : UInt32
  number_of_rva_and_sizes : UInt32
  data_directories : Array[DataDirectory]
}

///|
/// A PE/COFF relocation entry.
#derive(Eq, @debug.Debug)
pub(all) struct Reloc {
  virtual_address : UInt32
  symbol_table_index : UInt32
  reloc_type : UInt16
}

///|
/// A parsed COFF symbol (with auxiliary records removed and full name resolved).
#derive(Eq, @debug.Debug)
pub(all) struct Symbol {
  name : String
  value : UInt32
  section_number : Int16
  sym_type : UInt16
  storage_class : Byte
}

///|
/// A PE/COFF section header and associated relocations.
/// Backing file bytes are shared lazily and materialized on demand via `Section::data`.
pub struct Section {
  name : String
  virtual_size : UInt32
  virtual_address : UInt32
  size : UInt32
  offset : UInt32
  pointer_to_relocations : UInt32
  pointer_to_line_numbers : UInt32
  number_of_relocations : UInt16
  number_of_line_numbers : UInt16
  characteristics : UInt32
  relocs : Array[Reloc]
  priv backing : Bytes
}

///|
fn Section::data_view(self : Section) -> BytesView raise PeError {
  if self.offset == 0U {
    raise Format("unexpected read from section with uninitialized data")
  }
  let off = self.offset.to_uint64()
  let sz = self.size.to_uint64()
  if !check_range(self.backing.length(), off, sz) {
    raise Format("section data truncated")
  }
  if sz == 0UL {
    return b""
  }
  self.backing[off.to_int():off.to_int() + sz.to_int()]
}

///|
/// Return the section's raw byte contents, raising `PeError` if the section
/// has no backing data (`offset == 0`) or is truncated past EOF.
pub fn Section::data(self : Section) -> Bytes raise PeError {
  self.data_view().to_owned()
}

///|
/// A parsed PE/COFF executable or object file.
pub struct File {
  header : FileHeader
  optional_header : OptionalHeader?
  sections : Array[Section]
  symbols : Array[Symbol]
}

///|
fn read_u16_le(b : BytesView, off : Int32) -> UInt16 {
  (b[off].to_uint() | (b[off + 1].to_uint() << 8)).to_uint16()
}

///|
fn read_u32_le(b : BytesView, off : Int32) -> UInt32 {
  b[off].to_uint() |
  (b[off + 1].to_uint() << 8) |
  (b[off + 2].to_uint() << 16) |
  (b[off + 3].to_uint() << 24)
}

///|
fn read_u64_le(b : BytesView, off : Int32) -> UInt64 {
  read_u32_le(b, off).to_uint64() | (read_u32_le(b, off + 4).to_uint64() << 32)
}

///|
fn read_u64_be(b : BytesView, off : Int32) -> UInt64 {
  (b[off].to_uint64() << 56) |
  (b[off + 1].to_uint64() << 48) |
  (b[off + 2].to_uint64() << 40) |
  (b[off + 3].to_uint64() << 32) |
  (b[off + 4].to_uint64() << 24) |
  (b[off + 5].to_uint64() << 16) |
  (b[off + 6].to_uint64() << 8) |
  b[off + 7].to_uint64()
}

///|
fn check_range(len : Int32, off : UInt64, size : UInt64) -> Bool {
  let limit = len.to_uint64()
  off <= limit && size <= limit - off
}

///|
fn cstring(b : BytesView) -> String {
  let mut end = 0
  while end < b.length() && b[end] != b'\x00' {
    end += 1
  }
  @utf8.decode_lossy(b[0:end])
}

///|
fn parse_decimal_uint(s : String) -> UInt32? {
  if s.is_empty() {
    return None
  }
  let mut acc : UInt64 = 0UL
  for i = 0; i < s.length(); i = i + 1 {
    let c = s[i]
    if c < '0' || c > '9' {
      return None
    }
    acc = acc * 10UL + (c - '0').to_uint64()
    if acc > 0xFFFF_FFFFUL {
      return None
    }
  }
  Some(acc.to_uint())
}

///|
priv struct StringTableCache {
  st : BytesView
  cache : @hashmap.HashMap[UInt32, String]
  mut total_bytes : Int64
}

///|
fn StringTableCache::get(
  self : StringTableCache,
  start : UInt32,
) -> String raise PeError {
  match self.cache.get(start) {
    Some(s) => return s
    None => ()
  }
  if start < 4U {
    raise Format("string table offset \{start} is before start")
  }
  let off = (start - 4U).to_uint64()
  if off > self.st.length().to_uint64() {
    raise Format("string table offset \{start} is out of range")
  }
  let s = cstring(self.st[off.to_int():])
  self.total_bytes += s.length().to_int64()
  if self.total_bytes > MAX_STRING_BYTES {
    raise Format("COFF string table exceeds decoded string budget")
  }
  self.cache.set(start, s)
  s
}

///|
fn zlib_decompress_exact(
  input : BytesView,
  expected_len : UInt64,
  budget_rem : Ref[UInt64],
) -> Bytes raise PeError {
  if expected_len > budget_rem.val || expected_len > MAX_DECOMPRESS_BYTES {
    raise Format(
      "compressed DWARF section exceeds maximum decompression budget",
    )
  }
  if expected_len > input.length().to_uint64() * 1032UL + 64UL {
    raise Format("compressed DWARF section size exceeds maximum deflate ratio")
  }
  let want = expected_len.to_int()
  let dec = @zlib.Decoder()
  let init_cap = if want < 65536 { want } else { 65536 }
  let mut out = FixedArray::make(init_cap, b'\x00')
  let extra = FixedArray::make(1, b'\x00')
  let mut in_pos = 0
  let mut out_pos = 0
  while !dec.is_finished() {
    let rem = input[in_pos:]
    if out_pos < want {
      if out_pos == out.length() {
        let next_cap = if out.length() > want / 2 {
          want
        } else {
          out.length() * 2
        }
        let grown = FixedArray::make(next_cap, b'\x00')
        FixedArray::unsafe_blit(grown, 0, out, 0, out_pos)
        out = grown
      }
      let res = dec.step(rem, out.mut_view(start=out_pos)) catch {
        err => raise Format("zlib: \{err.to_string()}")
      }
      in_pos += res.consumed
      out_pos += res.produced
      let prod = res.produced.to_uint64()
      if prod > budget_rem.val {
        raise Format(
          "compressed DWARF section exceeds maximum decompression budget",
        )
      }
      budget_rem.val -= prod
      if res.consumed == 0 && res.produced == 0 && !dec.is_finished() {
        raise Format("zlib: truncated stream")
      }
    } else {
      let res = dec.step(rem, extra.mut_view()) catch {
        err => raise Format("zlib: \{err.to_string()}")
      }
      in_pos += res.consumed
      if res.produced > 0 {
        raise Format("zlib: decompressed data exceeds declared size")
      }
      if res.consumed == 0 && !dec.is_finished() {
        raise Format("zlib: truncated stream")
      }
    }
  }
  ignore(
    dec.check_end() catch {
      err => raise Format("zlib: \{err.to_string()}")
    },
  )
  if out_pos != want {
    raise Format("compressed DWARF section size mismatch")
  }
  Bytes::from_array(out)
}

///|
fn parse_optional_header(
  input : BytesView,
  off : Int32,
  sz : Int32,
) -> OptionalHeader? raise PeError {
  if sz == 0 {
    return None
  }
  if sz < 2 || !check_range(input.length(), off.to_uint64(), sz.to_uint64()) {
    raise Format("optional header truncated")
  }
  let magic = read_u16_le(input, off)
  if magic == 0x010B {
    let min_sz = 96
    if sz < min_sz {
      raise Format("PE32 optional header too short")
    }
    let num_rva = read_u32_le(input, off + 92)
    let rem = (sz - min_sz).to_uint64()
    if rem != num_rva.to_uint64() * 8UL {
      raise Format("PE32 data directories size mismatch")
    }
    let dirs : Array[DataDirectory] = Array(
      capacity=num_rva.reinterpret_as_int(),
    )
    let dd_off = off + min_sz
    for i = 0; i < num_rva.reinterpret_as_int(); i = i + 1 {
      dirs.push({
        virtual_address: read_u32_le(input, dd_off + i * 8),
        size: read_u32_le(input, dd_off + i * 8 + 4),
      })
    }
    Some({
      magic,
      is_pe64: false,
      major_linker_version: input[off + 2],
      minor_linker_version: input[off + 3],
      size_of_code: read_u32_le(input, off + 4),
      size_of_initialized_data: read_u32_le(input, off + 8),
      size_of_uninitialized_data: read_u32_le(input, off + 12),
      address_of_entry_point: read_u32_le(input, off + 16),
      base_of_code: read_u32_le(input, off + 20),
      base_of_data: read_u32_le(input, off + 24),
      image_base: read_u32_le(input, off + 28).to_uint64(),
      section_alignment: read_u32_le(input, off + 32),
      file_alignment: read_u32_le(input, off + 36),
      size_of_image: read_u32_le(input, off + 56),
      size_of_headers: read_u32_le(input, off + 60),
      checksum: read_u32_le(input, off + 64),
      subsystem: read_u16_le(input, off + 68),
      dll_characteristics: read_u16_le(input, off + 70),
      size_of_stack_reserve: read_u32_le(input, off + 72).to_uint64(),
      size_of_stack_commit: read_u32_le(input, off + 76).to_uint64(),
      size_of_heap_reserve: read_u32_le(input, off + 80).to_uint64(),
      size_of_heap_commit: read_u32_le(input, off + 84).to_uint64(),
      loader_flags: read_u32_le(input, off + 88),
      number_of_rva_and_sizes: num_rva,
      data_directories: dirs,
    })
  } else if magic == 0x020B {
    let min_sz = 112
    if sz < min_sz {
      raise Format("PE32+ optional header too short")
    }
    let num_rva = read_u32_le(input, off + 108)
    let rem = (sz - min_sz).to_uint64()
    if rem != num_rva.to_uint64() * 8UL {
      raise Format("PE32+ data directories size mismatch")
    }
    let dirs : Array[DataDirectory] = Array(
      capacity=num_rva.reinterpret_as_int(),
    )
    let dd_off = off + min_sz
    for i = 0; i < num_rva.reinterpret_as_int(); i = i + 1 {
      dirs.push({
        virtual_address: read_u32_le(input, dd_off + i * 8),
        size: read_u32_le(input, dd_off + i * 8 + 4),
      })
    }
    Some({
      magic,
      is_pe64: true,
      major_linker_version: input[off + 2],
      minor_linker_version: input[off + 3],
      size_of_code: read_u32_le(input, off + 4),
      size_of_initialized_data: read_u32_le(input, off + 8),
      size_of_uninitialized_data: read_u32_le(input, off + 12),
      address_of_entry_point: read_u32_le(input, off + 16),
      base_of_code: read_u32_le(input, off + 20),
      base_of_data: 0U,
      image_base: read_u64_le(input, off + 24),
      section_alignment: read_u32_le(input, off + 32),
      file_alignment: read_u32_le(input, off + 36),
      size_of_image: read_u32_le(input, off + 56),
      size_of_headers: read_u32_le(input, off + 60),
      checksum: read_u32_le(input, off + 64),
      subsystem: read_u16_le(input, off + 68),
      dll_characteristics: read_u16_le(input, off + 70),
      size_of_stack_reserve: read_u64_le(input, off + 72),
      size_of_stack_commit: read_u64_le(input, off + 80),
      size_of_heap_reserve: read_u64_le(input, off + 88),
      size_of_heap_commit: read_u64_le(input, off + 96),
      loader_flags: read_u32_le(input, off + 104),
      number_of_rva_and_sizes: num_rva,
      data_directories: dirs,
    })
  } else {
    raise Format("unexpected optional header magic \{magic}")
  }
}

///|
/// Parse a PE/COFF executable, DLL, or COFF object file from `input`.
pub fn parse(input : BytesView) -> File raise PeError {
  let len = input.length()
  if len < 20 {
    raise Format("file too short")
  }
  let base : UInt64 = if input[0] == b'M' && input[1] == b'Z' {
    if len < 64 {
      raise Format("DOS header too short")
    }
    let sign_off = read_u32_le(input, 0x3C).to_uint64()
    if !check_range(len, sign_off, 4UL) {
      raise Format("PE signature offset out of range")
    }
    let so = sign_off.to_int()
    if !(input[so] == b'P' &&
      input[so + 1] == b'E' &&
      input[so + 2] == b'\x00' &&
      input[so + 3] == b'\x00') {
      raise Format("invalid PE signature")
    }
    sign_off + 4UL
  } else {
    0UL
  }
  if !check_range(len, base, 20UL) {
    raise Format("COFF file header truncated")
  }
  let b0 = base.to_int()
  let header : FileHeader = {
    machine: read_u16_le(input, b0),
    number_of_sections: read_u16_le(input, b0 + 2),
    time_date_stamp: read_u32_le(input, b0 + 4),
    pointer_to_symbol_table: read_u32_le(input, b0 + 8),
    number_of_symbols: read_u32_le(input, b0 + 12),
    size_of_optional_header: read_u16_le(input, b0 + 16),
    characteristics: read_u16_le(input, b0 + 18),
  }
  match header.machine {
    IMAGE_FILE_MACHINE_AMD64
    | IMAGE_FILE_MACHINE_ARM64
    | IMAGE_FILE_MACHINE_ARMNT
    | IMAGE_FILE_MACHINE_I386
    | IMAGE_FILE_MACHINE_RISCV32
    | IMAGE_FILE_MACHINE_RISCV64
    | IMAGE_FILE_MACHINE_RISCV128
    | IMAGE_FILE_MACHINE_UNKNOWN => ()
    _ => raise Format("unrecognized PE machine \{header.machine}")
  }
  // Validate COFF symbol table before COFF string table.
  let sym_off = header.pointer_to_symbol_table.to_uint64()
  let num_syms = header.number_of_symbols.to_uint64()
  let sym_bytes = COFF_SYMBOL_SIZE * num_syms
  if sym_off > 0UL && num_syms > 0UL && !check_range(len, sym_off, sym_bytes) {
    raise Format("COFF symbol table truncated")
  }
  let string_table : BytesView = if sym_off > 0UL {
    let st_off = sym_off + sym_bytes
    if !check_range(len, st_off, 4UL) {
      raise Format("COFF string table length out of range")
    }
    let st_len = read_u32_le(input, st_off.to_int()).to_uint64()
    if st_len <= 4UL {
      b""
    } else {
      let body_len = st_len - 4UL
      if !check_range(len, st_off + 4UL, body_len) {
        raise Format("COFF string table truncated")
      }
      input[st_off.to_int() + 4:st_off.to_int() + 4 + body_len.to_int()]
    }
  } else {
    b""
  }
  let st_cache : StringTableCache = {
    st: string_table,
    cache: HashMap([]),
    total_bytes: 0L,
  }
  let symbols : Array[Symbol] = []
  if sym_off > 0UL && num_syms > 0UL {
    let mut k = 0UL
    let mut naux = 0
    while k < num_syms {
      let p = (sym_off + k * COFF_SYMBOL_SIZE).to_int()
      if naux > 0 {
        naux -= 1
      } else {
        let name = if input[p] == b'\x00' &&
          input[p + 1] == b'\x00' &&
          input[p + 2] == b'\x00' &&
          input[p + 3] == b'\x00' {
          let name_off = read_u32_le(input, p + 4)
          if name_off == 0U {
            ""
          } else {
            st_cache.get(name_off)
          }
        } else {
          cstring(input[p:p + 8])
        }
        let value = read_u32_le(input, p + 8)
        let sec_num = Int16::from_int(read_u16_le(input, p + 12).to_int())
        let sym_type = read_u16_le(input, p + 14)
        let storage_class = input[p + 16]
        naux = input[p + 17].to_int()
        symbols.push({
          name,
          value,
          section_number: sec_num,
          sym_type,
          storage_class,
        })
      }
      k += 1UL
    }
    if naux != 0 {
      raise Format("COFF symbol table has unread auxiliary symbols")
    }
  }
  // Parse optional header.
  let opt_off = base + 20UL
  let opt_sz = header.size_of_optional_header.to_int()
  let optional_header = parse_optional_header(input, opt_off.to_int(), opt_sz)
  // Parse section headers, sharing one backing Bytes buffer lazily.
  let sec_off = opt_off + opt_sz.to_uint64()
  let n_sec = header.number_of_sections.to_int()
  if !check_range(len, sec_off, n_sec.to_uint64() * 40UL) {
    raise Format("section headers truncated")
  }
  let backing = input.to_owned()
  let sections : Array[Section] = Array(capacity=n_sec)
  let mut total_reloc_bytes : UInt64 = 0UL
  let max_reloc_bytes = len.to_uint64()
  for i = 0; i < n_sec; i = i + 1 {
    let sh = sec_off.to_int() + i * 40
    let name_bytes = input[sh:sh + 8]
    let name = if name_bytes[0] == b'/' {
      let dec = cstring(name_bytes[1:8])
      match parse_decimal_uint(dec) {
        Some(idx) => st_cache.get(idx)
        None => raise Format("invalid COFF section name offset")
      }
    } else {
      cstring(name_bytes)
    }
    let virtual_size = read_u32_le(input, sh + 8)
    let virtual_address = read_u32_le(input, sh + 12)
    let size = read_u32_le(input, sh + 16)
    let offset = read_u32_le(input, sh + 20)
    let ptr_relocs = read_u32_le(input, sh + 24)
    let ptr_lines = read_u32_le(input, sh + 28)
    let num_relocs = read_u16_le(input, sh + 32)
    let num_lines = read_u16_le(input, sh + 34)
    let characteristics = read_u32_le(input, sh + 36)
    let relocs : Array[Reloc] = if num_relocs > 0 {
      let r_off = ptr_relocs.to_uint64()
      let r_bytes = num_relocs.to_uint64() * 10UL
      if !check_range(len, r_off, r_bytes) {
        raise Format("section relocations truncated")
      }
      if r_bytes > max_reloc_bytes - total_reloc_bytes {
        raise Format("total section relocations exceed file size")
      }
      total_reloc_bytes += r_bytes
      let arr : Array[Reloc] = Array(capacity=num_relocs.to_int())
      for r = 0; r < num_relocs.to_int(); r = r + 1 {
        let rp = r_off.to_int() + r * 10
        arr.push({
          virtual_address: read_u32_le(input, rp),
          symbol_table_index: read_u32_le(input, rp + 4),
          reloc_type: read_u16_le(input, rp + 8),
        })
      }
      arr
    } else {
      []
    }
    sections.push({
      name,
      virtual_size,
      virtual_address,
      size,
      offset,
      pointer_to_relocations: ptr_relocs,
      pointer_to_line_numbers: ptr_lines,
      number_of_relocations: num_relocs,
      number_of_line_numbers: num_lines,
      characteristics,
      relocs,
      backing,
    })
  }
  { header, optional_header, sections, symbols, }
}

///|
/// Return the first section with `name`, or `None` if not found.
pub fn File::section(self : File, name : String) -> Section? {
  for s in self.sections {
    if s.name == name {
      return Some(s)
    }
  }
  None
}

///|
fn section_contains_rva(s : Section, rva : UInt32) -> Bool {
  if s.offset == 0U {
    return false
  }
  let span = if s.virtual_size > 0U { s.virtual_size } else { s.size }
  s.virtual_address <= rva && rva - s.virtual_address < span
}

///|
fn File::find_rva_section(self : File, rva : UInt32) -> Section? {
  for s in self.sections {
    if section_contains_rva(s, rva) {
      return Some(s)
    }
  }
  None
}

///|
fn File::find_rva_section_cached(
  self : File,
  rva : UInt32,
  ds : Section,
  full : BytesView,
  last_sec : Ref[(Section, BytesView)],
  scan_budget : Ref[Int64],
) -> (Section, BytesView)? raise PeError {
  let (ls, ldata) = last_sec.val
  if section_contains_rva(ls, rva) {
    return Some((ls, ldata))
  }
  if section_contains_rva(ds, rva) {
    return Some((ds, full))
  }
  scan_budget.val += self.sections.length().to_int64()
  if scan_budget.val > MAX_STRING_BYTES {
    raise Format("import section lookup exceeds safety budget")
  }
  match self.find_rva_section(rva) {
    None => None
    Some(s) => {
      let view = s.data_view()
      last_sec.val = (s, view)
      Some((s, view))
    }
  }
}

///|
fn File::read_rva_string_cached(
  self : File,
  rva : UInt32,
  ds : Section,
  full : BytesView,
  last_sec : Ref[(Section, BytesView)],
  str_cache : @hashmap.HashMap[UInt32, String],
  scan_budget : Ref[Int64],
) -> String raise PeError {
  match str_cache.get(rva) {
    Some(s) => return s
    None => ()
  }
  let (sec, data) = match
    self.find_rva_section_cached(rva, ds, full, last_sec, scan_budget) {
    None => {
      str_cache.set(rva, "")
      return ""
    }
    Some(v) => v
  }
  let off = (rva - sec.virtual_address).to_uint64()
  let result = if off >= data.length().to_uint64() {
    ""
  } else {
    let s_idx = off.to_int()
    let rem = MAX_STRING_BYTES - scan_budget.val
    let limit = if rem < (data.length() - s_idx).to_int64() {
      s_idx + rem.to_int()
    } else {
      data.length()
    }
    let mut end = s_idx
    while end < limit && data[end] != b'\x00' {
      end += 1
    }
    let scanned = (end - s_idx).to_int64()
    scan_budget.val += scanned
    if end < data.length() && data[end] != b'\x00' {
      raise Format("import string table exceeds scan budget")
    }
    if end < data.length() {
      @utf8.decode_lossy(data[s_idx:end])
    } else {
      ""
    }
  }
  str_cache.set(rva, result)
  result
}

///|
fn File::parse_import_dirs(
  self : File,
) -> (OptionalHeader, Section, BytesView, Array[(UInt32, UInt32)])? raise PeError {
  let oh = match self.optional_header {
    Some(o) => o
    None => return None
  }
  if oh.data_directories.length() <= IMAGE_DIRECTORY_ENTRY_IMPORT {
    return None
  }
  let idd = oh.data_directories[IMAGE_DIRECTORY_ENTRY_IMPORT]
  if idd.virtual_address == 0U {
    return None
  }
  let ds = match self.find_rva_section(idd.virtual_address) {
    Some(s) => s
    None => return None
  }
  let full = ds.data_view()
  let seek = (idd.virtual_address - ds.virtual_address).to_uint64()
  if seek >= full.length().to_uint64() {
    raise Format("import directory virtual address out of section bounds")
  }
  let mut pos = seek.to_int()
  let dirs : Array[(UInt32, UInt32)] = []
  while full.length() - pos >= 20 {
    let orig_first_thunk = read_u32_le(full, pos)
    let name_rva = read_u32_le(full, pos + 12)
    let first_thunk = read_u32_le(full, pos + 16)
    pos += 20
    if orig_first_thunk == 0U && name_rva == 0U && first_thunk == 0U {
      break
    }
    let thunk_rva = if orig_first_thunk != 0U {
      orig_first_thunk
    } else {
      first_thunk
    }
    if thunk_rva == 0U {
      break
    }
    if dirs.length() >= MAX_IMPORT_DIRS {
      raise Format("import directory exceeds maximum descriptor limit")
    }
    dirs.push((thunk_rva, name_rva))
  }
  Some((oh, ds, full, dirs))
}

///|
/// Return the names of DLLs imported by this PE file.
pub fn File::imported_libraries(self : File) -> Array[String] raise PeError {
  let (_, ds, full, dirs) = match self.parse_import_dirs() {
    Some(v) => v
    None => return []
  }
  let last_sec : Ref[(Section, BytesView)] = { val: (ds, full), }
  let str_cache : @hashmap.HashMap[UInt32, String] = HashMap([])
  let scan_budget : Ref[Int64] = { val: 0L, }
  let libs : Array[String] = []
  let mut total_bytes = 0L
  for pair in dirs {
    let dll = self.read_rva_string_cached(
      pair.1,
      ds,
      full,
      last_sec,
      str_cache,
      scan_budget,
    )
    if !dll.is_empty() {
      total_bytes += dll.length().to_int64()
      if total_bytes > MAX_STRING_BYTES {
        raise Format("imported libraries exceed string budget")
      }
      libs.push(dll)
    }
  }
  libs
}

///|
/// Return the names of dynamically imported symbols formatted as `"symbol:dll"`.
pub fn File::imported_symbols(self : File) -> Array[String] raise PeError {
  let (oh, ds, full, dirs) = match self.parse_import_dirs() {
    Some(v) => v
    None => return []
  }
  let last_sec : Ref[(Section, BytesView)] = { val: (ds, full), }
  let visited_thunks : @hashmap.HashMap[UInt32, Bool] = HashMap([])
  let str_cache : @hashmap.HashMap[UInt32, String] = HashMap([])
  let scan_budget : Ref[Int64] = { val: 0L, }
  let all : Array[String] = []
  let mut total_thunks = 0
  let mut total_bytes = 0L
  for pair in dirs {
    let thunk_rva = pair.0
    let name_rva = pair.1
    if visited_thunks.get(thunk_rva) is Some(_) {
      continue
    }
    let dll = self.read_rva_string_cached(
      name_rva, ds, full, last_sec, str_cache, scan_budget,
    )
    let (ts, tdata) = match
      self.find_rva_section_cached(thunk_rva, ds, full, last_sec, scan_budget) {
      Some(v) => v
      None => raise Format("import thunk RVA outside all sections")
    }
    let t_seek = (thunk_rva - ts.virtual_address).to_uint64()
    if t_seek >= tdata.length().to_uint64() {
      raise Format("import directory thunk table out of range")
    }
    let mut tp = t_seek.to_int()
    let mut cur_rva = thunk_rva
    while tp < tdata.length() {
      if visited_thunks.get(cur_rva) is Some(_) {
        break
      }
      visited_thunks.set(cur_rva, true)
      total_thunks += 1
      if total_thunks > MAX_IMPORT_SYMBOLS {
        raise Format("import thunk table exceeds safety budget")
      }
      if oh.is_pe64 {
        if tdata.length() - tp < 8 {
          raise Format("thunk parsing needs at least 8 bytes")
        }
        let va = read_u64_le(tdata, tp)
        tp += 8
        cur_rva += 8U
        if va == 0UL {
          break
        }
        if (va & 0x8000_0000_0000_0000UL) == 0UL {
          if va > 0x7FFF_FFFFUL - 2UL {
            raise Format("PE32+ import hint/name RVA overflow")
          }
          let rva = va.to_uint() + 2U
          let fn_name = self.read_rva_string_cached(
            rva, ds, full, last_sec, str_cache, scan_budget,
          )
          let entry = "\{fn_name}:\{dll}"
          total_bytes += entry.length().to_int64()
          if all.length() >= MAX_IMPORT_SYMBOLS ||
            total_bytes > MAX_STRING_BYTES {
            raise Format("imported symbols exceed safety budget")
          }
          all.push(entry)
        }
      } else {
        if tdata.length() - tp < 4 {
          raise Format("thunk parsing needs at least 4 bytes")
        }
        let va = read_u32_le(tdata, tp)
        tp += 4
        cur_rva += 4U
        if va == 0U {
          break
        }
        if (va & 0x8000_0000U) == 0U {
          if va > 0x7FFF_FFFFU - 2U {
            raise Format("PE32 import hint/name RVA overflow")
          }
          let rva = va + 2U
          let fn_name = self.read_rva_string_cached(
            rva, ds, full, last_sec, str_cache, scan_budget,
          )
          let entry = "\{fn_name}:\{dll}"
          total_bytes += entry.length().to_int64()
          if all.length() >= MAX_IMPORT_SYMBOLS ||
            total_bytes > MAX_STRING_BYTES {
            raise Format("imported symbols exceed safety budget")
          }
          all.push(entry)
        }
      }
    }
  }
  all
}

///|
fn dwarf_suffix(name : String) -> String {
  if name.has_prefix(".debug_") {
    name[7:].to_owned()
  } else if name.has_prefix(".zdebug_") {
    name[8:].to_owned()
  } else {
    ""
  }
}

///|
fn pe_dwarf_section_data(
  s : Section,
  budget_rem : Ref[UInt64],
) -> Bytes raise PeError {
  let mut b : BytesView = s.data_view()
  if s.virtual_size > 0U &&
    s.virtual_size < s.size &&
    s.virtual_size.to_uint64() <= b.length().to_uint64() {
    b = b[0:s.virtual_size.reinterpret_as_int()]
  }
  if b.length() >= 12 &&
    b[0] == b'Z' &&
    b[1] == b'L' &&
    b[2] == b'I' &&
    b[3] == b'B' {
    let dlen = read_u64_be(b, 4)
    return zlib_decompress_exact(b[12:], dlen, budget_rem)
  }
  b.to_owned()
}

///|
/// Parse and return the DWARF debugging information embedded in this PE file.
pub fn File::dwarf(self : File) -> @dwarf.Data raise PeError {
  // Select winning section per suffix BEFORE decompressing (prevents duplicate-section bombs).
  let winners : @hashmap.HashMap[String, Section] = HashMap([])
  for s in self.sections {
    let suf = dwarf_suffix(s.name)
    match suf {
      "abbrev"
      | "info"
      | "line"
      | "ranges"
      | "str"
      | "addr"
      | "line_str"
      | "str_offsets"
      | "rnglists" => winners.set(suf, s)
      _ => ()
    }
  }
  let budget_rem : Ref[UInt64] = { val: MAX_DECOMPRESS_BYTES, }
  let load = fn(suf : String) -> Bytes raise PeError {
    match winners.get(suf) {
      Some(s) => pe_dwarf_section_data(s, budget_rem)
      None => b""
    }
  }
  let abbrev = load("abbrev")
  let info = load("info")
  let line = load("line")
  let ranges = load("ranges")
  let str = load("str")
  let d = @dwarf.Data::new(abbrev~, info~, line~, ranges~, str~) catch {
    err => raise Format(err.to_string())
  }
  for
    suf in (["addr", "line_str", "str_offsets", "rnglists"] : FixedArray[String]) {
    match winners.get(suf) {
      Some(s) => {
        let b = pe_dwarf_section_data(s, budget_rem)
        d.add_section(".debug_\{suf}", b)
      }
      None => ()
    }
  }
  d
}
