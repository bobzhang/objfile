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
/// Errors raised while parsing ELF32/ELF64 binaries.
#derive(Eq, @debug.Debug)
pub(all) suberror ElfError {
  Format(String)
  NoSymbols
}

///|
pub impl Show for ElfError with fn output(self, logger) {
  match self {
    Format(msg) => logger.write_string("elf: \{msg}")
    NoSymbols => logger.write_string("elf: no symbol section")
  }
}

///|
/// ELF word size class (`EI_CLASS`).
#derive(Eq, @debug.Debug)
pub(all) enum Class {
  Elf32
  Elf64
}

///|
/// ELF byte order (`EI_DATA`).
#derive(Eq, @debug.Debug)
pub(all) enum DataOrder {
  LittleEndian
  BigEndian
}

// ELF file types (ET_*).

///|
/// Unknown ELF type (`ET_NONE`).
pub const ET_NONE : UInt16 = 0

///|
/// Relocatable object file (`ET_REL`).
pub const ET_REL : UInt16 = 1

///|
/// Executable file (`ET_EXEC`).
pub const ET_EXEC : UInt16 = 2

///|
/// Shared object / PIE executable (`ET_DYN`).
pub const ET_DYN : UInt16 = 3

///|
/// Core dump (`ET_CORE`).
pub const ET_CORE : UInt16 = 4

// ELF machine architectures (EM_*).

///|
/// Intel 386 (`EM_386`).
pub const EM_386 : UInt16 = 3

///|
/// MIPS (`EM_MIPS`).
pub const EM_MIPS : UInt16 = 8

///|
/// PowerPC (`EM_PPC`).
pub const EM_PPC : UInt16 = 20

///|
/// PowerPC 64-bit (`EM_PPC64`).
pub const EM_PPC64 : UInt16 = 21

///|
/// IBM S/390 (`EM_S390`).
pub const EM_S390 : UInt16 = 22

///|
/// ARM 32-bit (`EM_ARM`).
pub const EM_ARM : UInt16 = 40

///|
/// SPARC v9 (`EM_SPARCV9`).
pub const EM_SPARCV9 : UInt16 = 43

///|
/// AMD x86-64 (`EM_X86_64`).
pub const EM_X86_64 : UInt16 = 62

///|
/// ARM 64-bit (`EM_AARCH64`).
pub const EM_AARCH64 : UInt16 = 183

///|
/// RISC-V (`EM_RISCV`).
pub const EM_RISCV : UInt16 = 243

///|
/// LoongArch (`EM_LOONGARCH`).
pub const EM_LOONGARCH : UInt16 = 258

// ELF section types (SHT_*).

///|
/// Inactive section (`SHT_NULL`).
pub const SHT_NULL : UInt32 = 0U

///|
/// Program-defined data (`SHT_PROGBITS`).
pub const SHT_PROGBITS : UInt32 = 1U

///|
/// Symbol table (`SHT_SYMTAB`).
pub const SHT_SYMTAB : UInt32 = 2U

///|
/// String table (`SHT_STRTAB`).
pub const SHT_STRTAB : UInt32 = 3U

///|
/// Relocation entries with addends (`SHT_RELA`).
pub const SHT_RELA : UInt32 = 4U

///|
/// Dynamic linking information (`SHT_DYNAMIC`).
pub const SHT_DYNAMIC : UInt32 = 6U

///|
/// Notes (`SHT_NOTE`).
pub const SHT_NOTE : UInt32 = 7U

///|
/// Uninitialized data (`SHT_NOBITS`).
pub const SHT_NOBITS : UInt32 = 8U

///|
/// Relocation entries without addends (`SHT_REL`).
pub const SHT_REL : UInt32 = 9U

///|
/// Dynamic linker symbol table (`SHT_DYNSYM`).
pub const SHT_DYNSYM : UInt32 = 11U

// ELF section flags (SHF_*).

///|
/// Writable section (`SHF_WRITE`).
pub const SHF_WRITE : UInt64 = 0x1UL

///|
/// Occupies memory during execution (`SHF_ALLOC`).
pub const SHF_ALLOC : UInt64 = 0x2UL

///|
/// Executable instructions (`SHF_EXECINSTR`).
pub const SHF_EXECINSTR : UInt64 = 0x4UL

///|
/// Compressed section (`SHF_COMPRESSED`).
pub const SHF_COMPRESSED : UInt64 = 0x800UL

// ELF special section indices (SHN_*).

///|
/// Undefined section (`SHN_UNDEF`).
pub const SHN_UNDEF : UInt16 = 0

///|
/// Start of reserved section indices (`SHN_LORESERVE`).
pub const SHN_LORESERVE : UInt16 = 0xFF00

///|
/// Extended section index escape (`SHN_XINDEX`).
pub const SHN_XINDEX : UInt16 = 0xFFFF

// ELF program header types (PT_*).

///|
/// Loadable segment (`PT_LOAD`).
pub const PT_LOAD : UInt32 = 1U

///|
/// Dynamic linking information (`PT_DYNAMIC`).
pub const PT_DYNAMIC : UInt32 = 2U

///|
/// Program interpreter path (`PT_INTERP`).
pub const PT_INTERP : UInt32 = 3U

///|
/// Auxiliary notes (`PT_NOTE`).
pub const PT_NOTE : UInt32 = 4U

///|
/// Program header table (`PT_PHDR`).
pub const PT_PHDR : UInt32 = 6U

///|
/// Thread-local storage template (`PT_TLS`).
pub const PT_TLS : UInt32 = 7U

// ELF dynamic tags (DT_*).

///|
/// Needed shared library (`DT_NEEDED`).
pub const DT_NEEDED : UInt64 = 1UL

///|
/// Shared object name (`DT_SONAME`).
pub const DT_SONAME : UInt64 = 14UL

///|
/// Library search path (`DT_RPATH`).
pub const DT_RPATH : UInt64 = 15UL

///|
/// Library runtime search path (`DT_RUNPATH`).
pub const DT_RUNPATH : UInt64 = 29UL

// ELF symbol bindings (STB_*).

///|
/// Local symbol binding (`STB_LOCAL`).
pub const STB_LOCAL : Byte = b'\x00'

///|
/// Global symbol binding (`STB_GLOBAL`).
pub const STB_GLOBAL : Byte = b'\x01'

///|
/// Weak symbol binding (`STB_WEAK`).
pub const STB_WEAK : Byte = b'\x02'

///|
const COMPRESS_ZLIB : UInt32 = 1U

///|
const COMPRESS_ZSTD : UInt32 = 2U

///|
const MAX_DECOMPRESS_BYTES : UInt64 = 256UL * 1024UL * 1024UL

///|
const MAX_STRING_BYTES : Int64 = 16L * 1024L * 1024L

///|
/// Extract the binding nibble (`ST_BIND`) from an ELF `Symbol.info` byte.
pub fn st_bind(info : Byte) -> Byte {
  (info.to_int() >> 4).to_byte()
}

///|
/// Extract the type nibble (`ST_TYPE`) from an ELF `Symbol.info` byte.
pub fn st_type(info : Byte) -> Byte {
  (info.to_int() & 0x0F).to_byte()
}

///|
/// ELF file header (`Elf32_Ehdr` / `Elf64_Ehdr`).
#derive(Eq, @debug.Debug)
pub(all) struct FileHeader {
  elf_class : Class
  data_order : DataOrder
  version : Byte
  osabi : Byte
  abi_version : Byte
  elf_type : UInt16
  machine : UInt16
  entry : UInt64
}

///|
/// An ELF program header (`Elf32_Phdr` / `Elf64_Phdr`).
/// Backing file bytes are shared lazily and materialized on demand via `Prog::data`.
pub struct Prog {
  prog_type : UInt32
  flags : UInt32
  off : UInt64
  vaddr : UInt64
  paddr : UInt64
  filesz : UInt64
  memsz : UInt64
  align : UInt64
  priv backing : Bytes
}

///|
/// Return the program segment's raw file bytes, raising `ElfError` if truncated past EOF.
pub fn Prog::data(self : Prog) -> Bytes raise ElfError {
  if self.filesz == 0UL {
    return b""
  }
  if !check_range(self.backing.length(), self.off, self.filesz) {
    raise Format("program segment data truncated")
  }
  self.backing[self.off.to_int():self.off.to_int() + self.filesz.to_int()].to_owned()
}

///|
/// An ELF section header (`Elf32_Shdr` / `Elf64_Shdr`).
/// Backing file bytes are shared lazily and materialized on demand via `Section::data`.
pub struct Section {
  name : String
  sec_type : UInt32
  flags : UInt64
  addr : UInt64
  offset : UInt64
  size : UInt64
  file_size : UInt64
  link : UInt32
  info : UInt32
  addralign : UInt64
  entsize : UInt64
  priv compression_type : UInt32
  priv compression_offset : Int32
  priv backing : Bytes
}

///|
fn zlib_decompress_exact(
  input : BytesView,
  expected_len : UInt64,
  budget_rem : Ref[UInt64],
) -> Bytes raise ElfError {
  if expected_len > budget_rem.val || expected_len > MAX_DECOMPRESS_BYTES {
    raise Format("compressed ELF section exceeds maximum decompression budget")
  }
  if expected_len > input.length().to_uint64() * 1032UL + 64UL {
    raise Format("compressed ELF section size exceeds maximum deflate ratio")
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
          "compressed ELF section exceeds maximum decompression budget",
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
    raise Format("compressed ELF section size mismatch")
  }
  Bytes::from_array(out)
}

///|
fn Section::data_with_budget(
  self : Section,
  budget_rem : Ref[UInt64],
) -> Bytes raise ElfError {
  if self.sec_type == SHT_NOBITS {
    if self.size == 0UL {
      return b""
    }
    raise Format("unexpected read from SHT_NOBITS section")
  }
  if !check_range(self.backing.length(), self.offset, self.file_size) {
    raise Format("section data truncated")
  }
  let raw = self.backing[self.offset.to_int():self.offset.to_int() +
    self.file_size.to_int()]
  if (self.flags & SHF_COMPRESSED) != 0UL {
    if (self.flags & SHF_ALLOC) != 0UL {
      raise Format("SHF_COMPRESSED applies only to non-allocable sections")
    }
    if self.compression_type == COMPRESS_ZSTD {
      raise Format(
        "zstd compressed ELF section (ELFCOMPRESS_ZSTD) is not supported",
      )
    }
    if self.compression_type != COMPRESS_ZLIB {
      raise Format("unsupported ELF compression type \{self.compression_type}")
    }
    if self.compression_offset < 0 || self.compression_offset > raw.length() {
      raise Format("truncated compressed ELF section")
    }
    return zlib_decompress_exact(
      raw[self.compression_offset:],
      self.size,
      budget_rem,
    )
  }
  // Legacy GNU .zdebug_* zlib framing (gated on .zdebug prefix).
  if self.name.has_prefix(".zdebug") &&
    raw.length() >= 12 &&
    raw[0] == b'Z' &&
    raw[1] == b'L' &&
    raw[2] == b'I' &&
    raw[3] == b'B' {
    let dlen = read_u64(raw, 4, true)
    return zlib_decompress_exact(raw[12:], dlen, budget_rem)
  }
  raw.to_owned()
}

///|
/// Return the section's contents, transparently decompressing `SHF_COMPRESSED`
/// and GNU `.zdebug*` zlib sections, and rejecting `SHT_NOBITS` or truncated sections.
pub fn Section::data(self : Section) -> Bytes raise ElfError {
  let budget_rem : Ref[UInt64] = { val: MAX_DECOMPRESS_BYTES, }
  self.data_with_budget(budget_rem)
}

///|
/// An ELF symbol table entry (`Elf32_Sym` / `Elf64_Sym`).
#derive(Eq, @debug.Debug)
pub(all) struct Symbol {
  name : String
  info : Byte
  other : Byte
  section : UInt16
  value : UInt64
  size : UInt64
}

///|
/// A parsed ELF32 or ELF64 executable, shared library, or relocatable object file.
pub struct File {
  header : FileHeader
  sections : Array[Section]
  progs : Array[Prog]
}

///|
fn read_u16(b : BytesView, off : Int32, be : Bool) -> UInt16 {
  let v = if be {
    (b[off].to_uint() << 8) | b[off + 1].to_uint()
  } else {
    b[off].to_uint() | (b[off + 1].to_uint() << 8)
  }
  v.to_uint16()
}

///|
fn read_u32(b : BytesView, off : Int32, be : Bool) -> UInt32 {
  if be {
    (b[off].to_uint() << 24) |
    (b[off + 1].to_uint() << 16) |
    (b[off + 2].to_uint() << 8) |
    b[off + 3].to_uint()
  } else {
    b[off].to_uint() |
    (b[off + 1].to_uint() << 8) |
    (b[off + 2].to_uint() << 16) |
    (b[off + 3].to_uint() << 24)
  }
}

///|
fn read_u64(b : BytesView, off : Int32, be : Bool) -> UInt64 {
  if be {
    (read_u32(b, off, true).to_uint64() << 32) |
    read_u32(b, off + 4, true).to_uint64()
  } else {
    read_u32(b, off, false).to_uint64() |
    (read_u32(b, off + 4, false).to_uint64() << 32)
  }
}

///|
fn check_range(len : Int32, off : UInt64, size : UInt64) -> Bool {
  let limit = len.to_uint64()
  off <= limit && size <= limit - off
}

///|
priv struct StrtabCache {
  section : BytesView
  last_nul : Int32
  cache : @hashmap.HashMap[UInt64, String]
  mut total_bytes : Int64
}

///|
fn StrtabCache::new(section : BytesView) -> StrtabCache {
  let mut last_nul = section.length() - 1
  while last_nul >= 0 && section[last_nul] != b'\x00' {
    last_nul -= 1
  }
  { section, last_nul, cache: HashMap([]), total_bytes: 0L, }
}

///|
fn StrtabCache::get(
  self : StrtabCache,
  start : UInt64,
) -> String? raise ElfError {
  if self.last_nul < 0 || start > self.last_nul.to_uint64() {
    return None
  }
  match self.cache.get(start) {
    Some(s) => return Some(s)
    None => ()
  }
  let s_idx = start.to_int()
  let mut end = s_idx
  while end <= self.last_nul {
    if self.section[end] == b'\x00' {
      let s = @utf8.decode_lossy(self.section[s_idx:end])
      self.total_bytes += s.length().to_int64()
      let max_bytes = MAX_STRING_BYTES + self.section.length().to_int64() * 4L
      if self.total_bytes > max_bytes {
        raise Format("ELF string table exceeds decoded string budget")
      }
      self.cache.set(start, s)
      return Some(s)
    }
    end += 1
  }
  None
}

///|
/// Parse an ELF32 or ELF64 file from `input`.
pub fn parse(input : BytesView) -> File raise ElfError {
  let len = input.length()
  if len < 16 {
    raise Format("file too short")
  }
  if !(input[0] == b'\x7F' &&
    input[1] == b'E' &&
    input[2] == b'L' &&
    input[3] == b'F') {
    raise Format("bad magic number")
  }
  let elf_class : Class = match input[4] {
    b'\x01' => Elf32
    b'\x02' => Elf64
    _ => raise Format("unknown ELF class")
  }
  let (data_order, be) : (DataOrder, Bool) = match input[5] {
    b'\x01' => (LittleEndian, false)
    b'\x02' => (BigEndian, true)
    _ => raise Format("unknown ELF data encoding")
  }
  let version = input[6]
  if version != b'\x01' {
    raise Format("unknown ELF version")
  }
  let osabi = input[7]
  let abi_version = input[8]
  let (
    elf_type,
    machine,
    entry,
    phoff,
    phentsize,
    phnum,
    shoff,
    shentsize,
    shnum_raw,
    shstrndx_raw,
  ) = match elf_class {
    Elf32 => {
      if len < 52 {
        raise Format("ELF32 header truncated")
      }
      let ver32 = read_u32(input, 20, be)
      if ver32 != 1U {
        raise Format("mismatched ELF version")
      }
      (
        read_u16(input, 16, be),
        read_u16(input, 18, be),
        read_u32(input, 24, be).to_uint64(),
        read_u32(input, 28, be).to_uint64(),
        read_u16(input, 42, be).to_int(),
        read_u16(input, 44, be).to_int(),
        read_u32(input, 32, be).to_uint64(),
        read_u16(input, 46, be).to_int(),
        read_u16(input, 48, be).to_int(),
        read_u16(input, 50, be).to_int(),
      )
    }
    Elf64 => {
      if len < 64 {
        raise Format("ELF64 header truncated")
      }
      let ver32 = read_u32(input, 20, be)
      if ver32 != 1U {
        raise Format("mismatched ELF version")
      }
      (
        read_u16(input, 16, be),
        read_u16(input, 18, be),
        read_u64(input, 24, be),
        read_u64(input, 32, be),
        read_u16(input, 54, be).to_int(),
        read_u16(input, 56, be).to_int(),
        read_u64(input, 40, be),
        read_u16(input, 58, be).to_int(),
        read_u16(input, 60, be).to_int(),
        read_u16(input, 62, be).to_int(),
      )
    }
  }
  if shoff.reinterpret_as_int64() < 0L {
    raise Format("invalid shoff")
  }
  if phoff.reinterpret_as_int64() < 0L {
    raise Format("invalid phoff")
  }
  if shoff == 0UL && shnum_raw != 0 {
    raise Format("invalid ELF shnum for shoff=0")
  }
  let (want_phentsize, want_shentsize) = match elf_class {
    Elf32 => (32, 40)
    Elf64 => (56, 64)
  }
  if phnum > 0 && phentsize < want_phentsize {
    raise Format("invalid ELF phentsize")
  }
  // Validate program headers BEFORE allocating progs.
  if phnum > 0 {
    let ph_bytes = phnum.to_uint64() * phentsize.to_uint64()
    if !check_range(len, phoff, ph_bytes) {
      raise Format("program headers truncated")
    }
  }
  // Extended section numbering when shnum == 0 and shoff > 0.
  let mut shnum = shnum_raw
  let mut shstrndx = shstrndx_raw
  if shstrndx_raw >= SHN_LORESERVE.to_int() &&
    shstrndx_raw != SHN_XINDEX.to_int() {
    raise Format("invalid reserved ELF shstrndx")
  }
  if shoff > 0UL && shnum == 0 {
    if !check_range(len, shoff, want_shentsize.to_uint64()) {
      raise Format("initial section header truncated")
    }
    let p0 = shoff.to_int()
    let (typ0, size0, link0) = match elf_class {
      Elf32 =>
        (
          read_u32(input, p0 + 4, be),
          read_u32(input, p0 + 20, be).to_uint64(),
          read_u32(input, p0 + 24, be),
        )
      Elf64 =>
        (
          read_u32(input, p0 + 4, be),
          read_u64(input, p0 + 32, be),
          read_u32(input, p0 + 40, be),
        )
    }
    if typ0 != SHT_NULL {
      raise Format("invalid type of initial section")
    }
    if size0 < SHN_LORESERVE.to_uint64() || size0 > 0x7FFF_FFFFUL {
      raise Format("invalid ELF shnum in initial section")
    }
    shnum = size0.to_int()
    if shstrndx == SHN_XINDEX.to_int() {
      if link0.to_uint64() < SHN_LORESERVE.to_uint64() ||
        link0.to_uint64() > 0x7FFF_FFFFUL {
        raise Format("invalid ELF shstrndx in initial section")
      }
      shstrndx = link0.reinterpret_as_int()
    }
  }
  if shnum > 0 && shstrndx >= shnum {
    raise Format("invalid ELF shstrndx")
  }
  if shnum > 0 && shentsize < want_shentsize {
    raise Format("invalid ELF shentsize")
  }
  // Validate section header table bounds BEFORE allocating sections / name_indices.
  if shnum > 0 {
    let sh_bytes = shnum.to_uint64() * shentsize.to_uint64()
    if sh_bytes / shentsize.to_uint64() != shnum.to_uint64() ||
      !check_range(len, shoff, sh_bytes) {
      raise Format("section headers truncated")
    }
  }
  let backing = input.to_owned()
  let progs : Array[Prog] = Array(capacity=phnum)
  for i = 0; i < phnum; i = i + 1 {
    let p = phoff.to_int() + i * phentsize
    let (prog_type, flags, off, vaddr, paddr, filesz, memsz, align) = match
      elf_class {
      Elf32 =>
        (
          read_u32(input, p, be),
          read_u32(input, p + 24, be),
          read_u32(input, p + 4, be).to_uint64(),
          read_u32(input, p + 8, be).to_uint64(),
          read_u32(input, p + 12, be).to_uint64(),
          read_u32(input, p + 16, be).to_uint64(),
          read_u32(input, p + 20, be).to_uint64(),
          read_u32(input, p + 28, be).to_uint64(),
        )
      Elf64 =>
        (
          read_u32(input, p, be),
          read_u32(input, p + 4, be),
          read_u64(input, p + 8, be),
          read_u64(input, p + 16, be),
          read_u64(input, p + 24, be),
          read_u64(input, p + 32, be),
          read_u64(input, p + 40, be),
          read_u64(input, p + 48, be),
        )
    }
    if off.reinterpret_as_int64() < 0L || filesz.reinterpret_as_int64() < 0L {
      raise Format("invalid program header offset or filesz")
    }
    progs.push({
      prog_type,
      flags,
      off,
      vaddr,
      paddr,
      filesz,
      memsz,
      align,
      backing,
    })
  }
  let sections : Array[Section] = Array(capacity=shnum)
  let name_indices : Array[UInt32] = Array(capacity=shnum)
  if shnum > 0 {
    for i = 0; i < shnum; i = i + 1 {
      let p = shoff.to_int() + i * shentsize
      let (
        name_idx,
        sec_type,
        flags,
        addr,
        offset,
        file_size,
        link,
        info,
        addralign_raw,
        entsize,
      ) = match elf_class {
        Elf32 =>
          (
            read_u32(input, p, be),
            read_u32(input, p + 4, be),
            read_u32(input, p + 8, be).to_uint64(),
            read_u32(input, p + 12, be).to_uint64(),
            read_u32(input, p + 16, be).to_uint64(),
            read_u32(input, p + 20, be).to_uint64(),
            read_u32(input, p + 24, be),
            read_u32(input, p + 28, be),
            read_u32(input, p + 32, be).to_uint64(),
            read_u32(input, p + 36, be).to_uint64(),
          )
        Elf64 =>
          (
            read_u32(input, p, be),
            read_u32(input, p + 4, be),
            read_u64(input, p + 8, be),
            read_u64(input, p + 16, be),
            read_u64(input, p + 24, be),
            read_u64(input, p + 32, be),
            read_u32(input, p + 40, be),
            read_u32(input, p + 44, be),
            read_u64(input, p + 48, be),
            read_u64(input, p + 56, be),
          )
      }
      if offset.reinterpret_as_int64() < 0L ||
        file_size.reinterpret_as_int64() < 0L {
        raise Format("invalid section offset or size")
      }
      let mut size = file_size
      let mut addralign = addralign_raw
      let mut compression_type = 0U
      let mut compression_offset = 0
      if (flags & SHF_COMPRESSED) != 0UL && sec_type != SHT_NOBITS {
        let ch_len : UInt64 = match elf_class {
          Elf32 => 12UL
          Elf64 => 24UL
        }
        if file_size < ch_len || !check_range(len, offset, ch_len) {
          raise Format("truncated ELF compression header")
        }
        let cp = offset.to_int()
        match elf_class {
          Elf32 => {
            compression_type = read_u32(input, cp, be)
            size = read_u32(input, cp + 4, be).to_uint64()
            addralign = read_u32(input, cp + 8, be).to_uint64()
            compression_offset = 12
          }
          Elf64 => {
            compression_type = read_u32(input, cp, be)
            size = read_u64(input, cp + 8, be)
            addralign = read_u64(input, cp + 16, be)
            compression_offset = 24
          }
        }
      }
      name_indices.push(name_idx)
      sections.push({
        name: "",
        sec_type,
        flags,
        addr,
        offset,
        size,
        file_size,
        link,
        info,
        addralign,
        entsize,
        compression_type,
        compression_offset,
        backing,
      })
    }
    if shstrndx != 0 {
      let shstr = sections[shstrndx]
      if shstr.sec_type != SHT_STRTAB {
        raise Format("invalid ELF section name string table type")
      }
      let shstrtab = shstr.data()
      let str_cache = StrtabCache::new(shstrtab)
      for i = 0; i < sections.length(); i = i + 1 {
        let name = match str_cache.get(name_indices[i].to_uint64()) {
          Some(s) => s
          None => raise Format("bad section name index")
        }
        sections[i] = { ..sections[i], name, }
      }
    }
  }
  {
    header: {
      elf_class,
      data_order,
      version,
      osabi,
      abi_version,
      elf_type,
      machine,
      entry,
    },
    sections,
    progs,
  }
}

///|
/// Return the first section with `name`, or `None`.
pub fn File::section(self : File, name : String) -> Section? {
  for s in self.sections {
    if s.name == name {
      return Some(s)
    }
  }
  None
}

///|
/// Return the first section with `sec_type`, or `None`.
pub fn File::section_by_type(self : File, sec_type : UInt32) -> Section? {
  for s in self.sections {
    if s.sec_type == sec_type {
      return Some(s)
    }
  }
  None
}

///|
fn File::string_table_with_budget(
  self : File,
  link : UInt32,
  budget_rem : Ref[UInt64],
) -> Bytes raise ElfError {
  if link == 0U || link.to_uint64() >= self.sections.length().to_uint64() {
    raise Format("section has invalid string table link")
  }
  self.sections[link.reinterpret_as_int()].data_with_budget(budget_rem)
}

///|
fn File::string_table(self : File, link : UInt32) -> Bytes raise ElfError {
  let budget_rem : Ref[UInt64] = { val: MAX_DECOMPRESS_BYTES, }
  self.string_table_with_budget(link, budget_rem)
}

///|
fn File::get_symbols(self : File, typ : UInt32) -> Array[Symbol] raise ElfError {
  let sec = match self.section_by_type(typ) {
    Some(s) => s
    None => raise NoSymbols
  }
  let budget_rem : Ref[UInt64] = { val: MAX_DECOMPRESS_BYTES, }
  let data = sec.data_with_budget(budget_rem)
  if data.is_empty() {
    raise NoSymbols
  }
  let be = self.header.data_order == BigEndian
  let sym_size = match self.header.elf_class {
    Elf32 => 16
    Elf64 => 24
  }
  if data.length() % sym_size != 0 {
    raise Format("symbol section length is not a multiple of symbol size")
  }
  let strdata = self.string_table_with_budget(sec.link, budget_rem)
  let str_cache = StrtabCache::new(strdata)
  let count = data.length() / sym_size
  if count <= 1 {
    return []
  }
  let syms : Array[Symbol] = Array(capacity=count - 1)
  // Entry 0 is the null symbol; omit it to match Go's debug/elf.
  for i = 1; i < count; i = i + 1 {
    let p = i * sym_size
    let (name_off, info, other, shndx, value, size) = match
      self.header.elf_class {
      Elf32 =>
        (
          read_u32(data, p, be),
          data[p + 12],
          data[p + 13],
          read_u16(data, p + 14, be),
          read_u32(data, p + 4, be).to_uint64(),
          read_u32(data, p + 8, be).to_uint64(),
        )
      Elf64 =>
        (
          read_u32(data, p, be),
          data[p + 4],
          data[p + 5],
          read_u16(data, p + 6, be),
          read_u64(data, p + 8, be),
          read_u64(data, p + 16, be),
        )
    }
    let name = match str_cache.get(name_off.to_uint64()) {
      Some(s) => s
      None => ""
    }
    syms.push({ name, info, other, section: shndx, value, size, })
  }
  syms
}

///|
/// Return the static symbol table (`SHT_SYMTAB`), omitting the null symbol at index 0.
pub fn File::symbols(self : File) -> Array[Symbol] raise ElfError {
  self.get_symbols(SHT_SYMTAB)
}

///|
/// Return the dynamic symbol table (`SHT_DYNSYM`), omitting the null symbol at index 0.
pub fn File::dynamic_symbols(self : File) -> Array[Symbol] raise ElfError {
  self.get_symbols(SHT_DYNSYM)
}

///|
/// Return numeric values associated with `tag` in `SHT_DYNAMIC`.
pub fn File::dyn_value(
  self : File,
  tag : UInt64,
) -> Array[UInt64] raise ElfError {
  let ds = match self.section_by_type(SHT_DYNAMIC) {
    Some(s) => s
    None => return []
  }
  let d = ds.data()
  let dyn_size = match self.header.elf_class {
    Elf32 => 8
    Elf64 => 16
  }
  if d.length() % dyn_size != 0 {
    raise Format("dynamic section length is not a multiple of entry size")
  }
  let be = self.header.data_order == BigEndian
  let vals : Array[UInt64] = []
  let mut p = 0
  while p < d.length() {
    let (t, v) = match self.header.elf_class {
      Elf32 =>
        (read_u32(d, p, be).to_uint64(), read_u32(d, p + 4, be).to_uint64())
      Elf64 => (read_u64(d, p, be), read_u64(d, p + 8, be))
    }
    p += dyn_size
    if t == tag {
      vals.push(v)
    }
  }
  vals
}

///|
/// Return strings associated with `tag` (`DT_NEEDED`, `DT_SONAME`, `DT_RPATH`, or `DT_RUNPATH`).
pub fn File::dyn_string(
  self : File,
  tag : UInt64,
) -> Array[String] raise ElfError {
  if tag != DT_NEEDED &&
    tag != DT_SONAME &&
    tag != DT_RPATH &&
    tag != DT_RUNPATH {
    raise Format("non-string-valued dynamic tag")
  }
  let ds = match self.section_by_type(SHT_DYNAMIC) {
    Some(s) => s
    None => return []
  }
  let d = ds.data()
  let dyn_size = match self.header.elf_class {
    Elf32 => 8
    Elf64 => 16
  }
  if d.length() % dyn_size != 0 {
    raise Format("dynamic section length is not a multiple of entry size")
  }
  let str = self.string_table(ds.link)
  let str_cache = StrtabCache::new(str)
  let be = self.header.data_order == BigEndian
  let all : Array[String] = []
  let mut p = 0
  while p < d.length() {
    let (t, v) = match self.header.elf_class {
      Elf32 =>
        (read_u32(d, p, be).to_uint64(), read_u32(d, p + 4, be).to_uint64())
      Elf64 => (read_u64(d, p, be), read_u64(d, p + 8, be))
    }
    p += dyn_size
    if t == tag {
      match str_cache.get(v) {
        Some(s) => all.push(s)
        None => ()
      }
    }
  }
  all
}

///|
/// Return the names of shared libraries required at dynamic link time (`DT_NEEDED`).
pub fn File::imported_libraries(self : File) -> Array[String] raise ElfError {
  self.dyn_string(DT_NEEDED)
}

///|
/// Return names of global undefined symbols from `SHT_DYNSYM`.
pub fn File::imported_symbols(self : File) -> Array[String] raise ElfError {
  let syms = self.dynamic_symbols()
  let all : Array[String] = []
  for s in syms {
    if st_bind(s.info) == STB_GLOBAL && s.section == SHN_UNDEF {
      all.push(s.name)
    }
  }
  all
}

///|
fn put_uint(
  dst : FixedArray[Byte],
  be : Bool,
  start : UInt64,
  width : Int32,
  sym_val : UInt64,
  addend : Int64,
  read_existing : Bool,
) -> Unit {
  if addend < 0L {
    return
  }
  let w = width.to_uint64()
  let limit = dst.length().to_uint64()
  if start > limit || w > limit - start {
    return
  }
  let p = start.to_int()
  if width == 4 {
    let mut existing = 0U
    if read_existing {
      existing = if be {
        (dst[p].to_uint() << 24) |
        (dst[p + 1].to_uint() << 16) |
        (dst[p + 2].to_uint() << 8) |
        dst[p + 3].to_uint()
      } else {
        dst[p].to_uint() |
        (dst[p + 1].to_uint() << 8) |
        (dst[p + 2].to_uint() << 16) |
        (dst[p + 3].to_uint() << 24)
      }
    }
    let v = sym_val.to_uint() +
      addend.reinterpret_as_uint64().to_uint() +
      existing
    if be {
      dst[p] = ((v >> 24) & 0xFFU).to_byte()
      dst[p + 1] = ((v >> 16) & 0xFFU).to_byte()
      dst[p + 2] = ((v >> 8) & 0xFFU).to_byte()
      dst[p + 3] = (v & 0xFFU).to_byte()
    } else {
      dst[p] = (v & 0xFFU).to_byte()
      dst[p + 1] = ((v >> 8) & 0xFFU).to_byte()
      dst[p + 2] = ((v >> 16) & 0xFFU).to_byte()
      dst[p + 3] = ((v >> 24) & 0xFFU).to_byte()
    }
  } else if width == 8 {
    let mut existing = 0UL
    if read_existing {
      existing = if be {
        (dst[p].to_uint64() << 56) |
        (dst[p + 1].to_uint64() << 48) |
        (dst[p + 2].to_uint64() << 40) |
        (dst[p + 3].to_uint64() << 32) |
        (dst[p + 4].to_uint64() << 24) |
        (dst[p + 5].to_uint64() << 16) |
        (dst[p + 6].to_uint64() << 8) |
        dst[p + 7].to_uint64()
      } else {
        dst[p].to_uint64() |
        (dst[p + 1].to_uint64() << 8) |
        (dst[p + 2].to_uint64() << 16) |
        (dst[p + 3].to_uint64() << 24) |
        (dst[p + 4].to_uint64() << 32) |
        (dst[p + 5].to_uint64() << 40) |
        (dst[p + 6].to_uint64() << 48) |
        (dst[p + 7].to_uint64() << 56)
      }
    }
    let v = sym_val + addend.reinterpret_as_uint64() + existing
    if be {
      for k = 0; k < 8; k = k + 1 {
        dst[p + k] = ((v >> ((7 - k) * 8)) & 0xFFUL).to_byte()
      }
    } else {
      for k = 0; k < 8; k = k + 1 {
        dst[p + k] = ((v >> (k * 8)) & 0xFFUL).to_byte()
      }
    }
  }
}

///|
fn can_apply_relocation(sym : Symbol) -> Bool {
  sym.section != SHN_UNDEF && sym.section < SHN_LORESERVE
}

///|
fn File::apply_relocations(
  self : File,
  dst : FixedArray[Byte],
  rels : BytesView,
  is_rela : Bool,
  syms_cache : Ref[Array[Symbol]?],
) -> Unit raise ElfError {
  let be = self.header.data_order == BigEndian
  let load_syms = fn() -> Array[Symbol] raise ElfError {
    match syms_cache.val {
      Some(s) => s
      None => {
        let s = self.symbols()
        syms_cache.val = Some(s)
        s
      }
    }
  }
  match (self.header.elf_class, self.header.machine) {
    (Elf64, EM_X86_64)
    | (Elf64, EM_AARCH64)
    | (Elf64, EM_RISCV)
    | (Elf64, EM_PPC64)
    | (Elf64, EM_LOONGARCH)
    | (Elf64, EM_S390)
    | (Elf64, EM_SPARCV9) => {
      if !is_rela || rels.length() % 24 != 0 {
        raise Format("invalid RELA64 relocation section length")
      }
      let syms = load_syms()
      let mut p = 0
      while p < rels.length() {
        let r_off = read_u64(rels, p, be)
        let r_info = read_u64(rels, p + 8, be)
        let r_addend = read_u64(rels, p + 16, be).reinterpret_as_int64()
        p += 24
        let sym_no = r_info >> 32
        let r_type = (r_info & 0xFFFF_FFFFUL).to_uint()
        if sym_no == 0UL || sym_no > syms.length().to_uint64() {
          continue
        }
        let sym = syms[sym_no.to_int() - 1]
        if !can_apply_relocation(sym) {
          continue
        }
        let width : Int32 = match self.header.machine {
          EM_X86_64 =>
            match r_type {
              1U => 8 // R_X86_64_64
              10U => 4 // R_X86_64_32
              _ => 0
            }
          EM_AARCH64 =>
            match r_type {
              257U => 8 // R_AARCH64_ABS64
              258U => 4 // R_AARCH64_ABS32
              _ => 0
            }
          EM_RISCV =>
            match r_type {
              2U => 8 // R_RISCV_64
              1U => 4 // R_RISCV_32
              _ => 0
            }
          EM_PPC64 =>
            match r_type {
              38U => 8 // R_PPC64_ADDR64
              1U => 4 // R_PPC64_ADDR32
              _ => 0
            }
          EM_LOONGARCH =>
            match r_type {
              2U => 8 // R_LARCH_64
              1U => 4 // R_LARCH_32
              _ => 0
            }
          EM_S390 =>
            match r_type {
              22U => 8 // R_390_64
              4U => 4 // R_390_32
              _ => 0
            }
          EM_SPARCV9 =>
            match r_type & 0xFFU {
              32U | 54U => 8 // R_SPARC_64, R_SPARC_UA64
              3U | 23U => 4 // R_SPARC_32, R_SPARC_UA32
              _ => 0
            }
          _ => 0
        }
        if width > 0 {
          put_uint(dst, be, r_off, width, sym.value, r_addend, false)
        }
      }
    }
    (Elf64, EM_MIPS) => {
      if !is_rela || rels.length() % 24 != 0 {
        raise Format("invalid MIPS64 RELA relocation section length")
      }
      let syms = load_syms()
      let mut p = 0
      while p < rels.length() {
        let r_off = read_u64(rels, p, be)
        let r_info = read_u64(rels, p + 8, be)
        let r_addend = read_u64(rels, p + 16, be).reinterpret_as_int64()
        p += 24
        // MIPS64 encodes (r_sym, r_ssym, r_type3, r_type2, r_type) differently by endianness.
        let (sym_no, r_type) = if be {
          (r_info >> 32, (r_info & 0xFFUL).to_uint())
        } else {
          (r_info & 0xFFFF_FFFFUL, ((r_info >> 56) & 0xFFUL).to_uint())
        }
        if sym_no == 0UL || sym_no > syms.length().to_uint64() {
          continue
        }
        let sym = syms[sym_no.to_int() - 1]
        if !can_apply_relocation(sym) {
          continue
        }
        match r_type {
          18U => put_uint(dst, be, r_off, 8, sym.value, r_addend, false) // R_MIPS_64
          2U => put_uint(dst, be, r_off, 4, sym.value, r_addend, false) // R_MIPS_32
          _ => ()
        }
      }
    }
    (Elf32, EM_PPC) => {
      if !is_rela || rels.length() % 12 != 0 {
        raise Format("invalid PPC RELA32 relocation section length")
      }
      let syms = load_syms()
      let mut p = 0
      while p < rels.length() {
        let r_off = read_u32(rels, p, be).to_uint64()
        let r_info = read_u32(rels, p + 4, be)
        let r_addend = read_u32(rels, p + 8, be).reinterpret_as_int().to_int64()
        p += 12
        let sym_no = r_info >> 8
        let r_type = r_info & 0xFFU
        if sym_no == 0U || sym_no.to_uint64() > syms.length().to_uint64() {
          continue
        }
        let sym = syms[sym_no.reinterpret_as_int() - 1]
        if can_apply_relocation(sym) && r_type == 1U {
          put_uint(dst, be, r_off, 4, sym.value, r_addend, false)
        }
      }
    }
    (Elf32, EM_386) | (Elf32, EM_ARM) | (Elf32, EM_MIPS) => {
      if is_rela || rels.length() % 8 != 0 {
        raise Format("invalid REL32 relocation section length")
      }
      let syms = load_syms()
      let mut p = 0
      while p < rels.length() {
        let r_off = read_u32(rels, p, be).to_uint64()
        let r_info = read_u32(rels, p + 4, be)
        p += 8
        let sym_no = r_info >> 8
        let r_type = r_info & 0xFFU
        if sym_no == 0U || sym_no.to_uint64() > syms.length().to_uint64() {
          continue
        }
        let sym = syms[sym_no.reinterpret_as_int() - 1]
        let ok = match self.header.machine {
          EM_386 => r_type == 1U // R_386_32
          EM_ARM => r_type == 2U // R_ARM_ABS32
          EM_MIPS => can_apply_relocation(sym) && r_type == 2U // R_MIPS_32
          _ => false
        }
        if ok {
          put_uint(dst, be, r_off, 4, sym.value, 0L, true)
        }
      }
    }
    _ => raise Format("apply_relocations: not implemented for architecture")
  }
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
fn File::dwarf_section_data(
  self : File,
  sec_idx : Int32,
  s : Section,
  budget_rem : Ref[UInt64],
  reloc_budget_rem : Ref[UInt64],
  syms_cache : Ref[Array[Symbol]?],
) -> Bytes raise ElfError {
  let b = s.data_with_budget(budget_rem)
  if self.header.elf_type == ET_EXEC {
    return b
  }
  let mut mutable_opt : FixedArray[Byte]? = None
  for r in self.sections {
    if (r.sec_type != SHT_RELA && r.sec_type != SHT_REL) ||
      r.info.reinterpret_as_int() != sec_idx {
      continue
    }
    let rd : BytesView = if (r.flags & SHF_COMPRESSED) == 0UL &&
      !r.name.has_prefix(".zdebug") {
      if r.sec_type == SHT_NOBITS {
        raise Format("unexpected read from SHT_NOBITS section")
      }
      if !check_range(r.backing.length(), r.offset, r.file_size) {
        raise Format("section data truncated")
      }
      r.backing[r.offset.to_int():r.offset.to_int() + r.file_size.to_int()]
    } else {
      r.data_with_budget(budget_rem)
    }
    if rd.length().to_uint64() > reloc_budget_rem.val {
      raise Format("DWARF relocation sections exceed safety budget")
    }
    reloc_budget_rem.val -= rd.length().to_uint64()
    let dst = match mutable_opt {
      Some(arr) => arr
      None => {
        let arr = FixedArray::make(b.length(), b'\x00')
        for k = 0; k < b.length(); k = k + 1 {
          arr[k] = b[k]
        }
        mutable_opt = Some(arr)
        arr
      }
    }
    self.apply_relocations(dst, rd, r.sec_type == SHT_RELA, syms_cache)
  }
  match mutable_opt {
    Some(arr) => Bytes::from_array(arr)
    None => b
  }
}

///|
/// Parse and return the DWARF debugging information embedded in this ELF file,
/// applying relocations to `.debug_*` sections on relocatable object files.
pub fn File::dwarf(self : File) -> @dwarf.Data raise ElfError {
  // Select winning section index per suffix BEFORE decompressing.
  let winners : @hashmap.HashMap[String, Int32] = HashMap([])
  for i = 0; i < self.sections.length(); i = i + 1 {
    let suf = dwarf_suffix(self.sections[i].name)
    match suf {
      "abbrev"
      | "info"
      | "line"
      | "ranges"
      | "str"
      | "addr"
      | "line_str"
      | "str_offsets"
      | "rnglists" => winners.set(suf, i)
      _ => ()
    }
  }
  let budget_rem : Ref[UInt64] = { val: MAX_DECOMPRESS_BYTES, }
  let reloc_budget_rem : Ref[UInt64] = { val: MAX_DECOMPRESS_BYTES, }
  let syms_cache : Ref[Array[Symbol]?] = { val: None, }
  let load = fn(suf : String) -> Bytes raise ElfError {
    match winners.get(suf) {
      Some(idx) =>
        self.dwarf_section_data(
          idx,
          self.sections[idx],
          budget_rem,
          reloc_budget_rem,
          syms_cache,
        )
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
      Some(idx) => {
        let b = self.dwarf_section_data(
          idx,
          self.sections[idx],
          budget_rem,
          reloc_budget_rem,
          syms_cache,
        )
        d.add_section(".debug_\{suf}", b)
      }
      None => ()
    }
  }
  d
}
