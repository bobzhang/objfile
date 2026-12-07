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
/// Errors raised while parsing Mach-O thin or universal (fat) binaries.
#derive(Eq, @debug.Debug)
pub(all) suberror MachoError {
  Format(String)
  NotFat
}

///|
pub impl Show for MachoError with fn output(self, logger) {
  match self {
    Format(msg) => logger.write_string("macho: \{msg}")
    NotFat => logger.write_string("macho: not a fat Mach-O file")
  }
}

// Mach-O magic numbers.

///|
/// 32-bit Mach-O magic (`0xFEEDFACE`).
pub const MAGIC_32 : UInt32 = 0xFEED_FACEU

///|
/// 64-bit Mach-O magic (`0xFEEDFACF`).
pub const MAGIC_64 : UInt32 = 0xFEED_FACFU

///|
/// Mach-O Universal/Fat binary magic (`0xCAFEBABE`).
pub const MAGIC_FAT : UInt32 = 0xCAFE_BABEU

// Mach-O file types.

///|
/// Relocatable object file (`MH_OBJECT`).
pub const TYPE_OBJ : UInt32 = 1U

///|
/// Demand-paged executable (`MH_EXECUTE`).
pub const TYPE_EXEC : UInt32 = 2U

///|
/// Dynamically bound shared library (`MH_DYLIB`).
pub const TYPE_DYLIB : UInt32 = 6U

///|
/// Dynamically bound bundle (`MH_BUNDLE`).
pub const TYPE_BUNDLE : UInt32 = 8U

// Mach-O CPU types.

///|
/// 32-bit x86 (`CPU_TYPE_I386`).
pub const CPU_386 : UInt32 = 7U

///|
/// 64-bit x86-64 (`CPU_TYPE_X86_64`).
pub const CPU_AMD64 : UInt32 = 0x0100_0007U

///|
/// 32-bit ARM (`CPU_TYPE_ARM`).
pub const CPU_ARM : UInt32 = 12U

///|
/// 64-bit ARM64 (`CPU_TYPE_ARM64`).
pub const CPU_ARM64 : UInt32 = 0x0100_000CU

///|
/// 32-bit PowerPC (`CPU_TYPE_POWERPC`).
pub const CPU_PPC : UInt32 = 18U

///|
/// 64-bit PowerPC (`CPU_TYPE_POWERPC64`).
pub const CPU_PPC64 : UInt32 = 0x0100_0012U

// Mach-O load commands.

///|
/// 32-bit segment load command (`LC_SEGMENT`).
pub const LC_SEGMENT : UInt32 = 0x01U

///|
/// Symbol table load command (`LC_SYMTAB`).
pub const LC_SYMTAB : UInt32 = 0x02U

///|
/// Dynamic symbol table load command (`LC_DYSYMTAB`).
pub const LC_DYSYMTAB : UInt32 = 0x0BU

///|
/// Load dynamic library command (`LC_LOAD_DYLIB`).
pub const LC_LOAD_DYLIB : UInt32 = 0x0CU

///|
/// 64-bit segment load command (`LC_SEGMENT_64`).
pub const LC_SEGMENT_64 : UInt32 = 0x19U

///|
/// Runtime search path command (`LC_RPATH`).
pub const LC_RPATH : UInt32 = 0x8000_001CU

///|
const MAX_DECOMPRESS_BYTES : UInt64 = 128UL * 1024UL * 1024UL

///|
const MAX_STRING_BYTES : Int64 = 16L * 1024L * 1024L

///|
const S_ZEROFILL : UInt32 = 0x01U

///|
const S_GB_ZEROFILL : UInt32 = 0x0CU

///|
const S_THREAD_LOCAL_ZEROFILL : UInt32 = 0x12U

///|
/// Mach-O file header (`mach_header` / `mach_header_64`).
#derive(Eq, @debug.Debug)
pub(all) struct FileHeader {
  magic : UInt32
  cpu : UInt32
  sub_cpu : UInt32
  file_type : UInt32
  ncmd : UInt32
  cmdsz : UInt32
  flags : UInt32
}

///|
/// A Mach-O 32-bit or 64-bit segment load command.
/// Backing file bytes are shared lazily and materialized on demand via `Segment::data`.
pub struct Segment {
  cmd : UInt32
  len : UInt32
  name : String
  addr : UInt64
  memsz : UInt64
  offset : UInt64
  filesz : UInt64
  maxprot : UInt32
  prot : UInt32
  nsect : UInt32
  flag : UInt32
  priv backing : Bytes
}

///|
/// Return the segment's raw byte contents, raising `MachoError` if truncated past EOF.
pub fn Segment::data(self : Segment) -> Bytes raise MachoError {
  if self.filesz == 0UL {
    return b""
  }
  if !check_range(self.backing.length(), self.offset, self.filesz) {
    raise Format("segment data truncated")
  }
  self.backing[self.offset.to_int():self.offset.to_int() + self.filesz.to_int()].to_owned()
}

///|
/// A Mach-O section relocation entry.
#derive(Eq, @debug.Debug)
pub(all) struct Reloc {
  addr : UInt32
  value : UInt32
  reloc_type : Byte
  len : Byte
  pcrel : Bool
  is_extern : Bool
  scattered : Bool
}

///|
/// A Mach-O section header and its relocations.
/// Backing file bytes are shared lazily and materialized on demand via `Section::data`.
pub struct Section {
  name : String
  seg : String
  addr : UInt64
  size : UInt64
  offset : UInt32
  align : UInt32
  reloff : UInt32
  nreloc : UInt32
  flags : UInt32
  relocs : Array[Reloc]
  priv backing : Bytes
}

///|
fn is_zerofill(flags : UInt32) -> Bool {
  let stype = flags & 0xFFU
  stype == S_ZEROFILL ||
  stype == S_GB_ZEROFILL ||
  stype == S_THREAD_LOCAL_ZEROFILL
}

///|
/// Return the section's raw byte contents, raising `MachoError` for zerofill
/// sections or if the section extends past EOF.
pub fn Section::data(self : Section) -> Bytes raise MachoError {
  if is_zerofill(self.flags) {
    raise Format("unexpected read from zerofill section")
  }
  if self.size == 0UL {
    return b""
  }
  let off = self.offset.to_uint64()
  if !check_range(self.backing.length(), off, self.size) {
    raise Format("section data truncated")
  }
  self.backing[off.to_int():off.to_int() + self.size.to_int()].to_owned()
}

///|
/// A Mach-O `LC_LOAD_DYLIB` entry.
#derive(Eq, @debug.Debug)
pub(all) struct Dylib {
  name : String
  time : UInt32
  current_version : UInt32
  compat_version : UInt32
}

///|
/// A Mach-O symbol table entry (`nlist` / `nlist_64`).
#derive(Eq, @debug.Debug)
pub(all) struct Symbol {
  name : String
  sym_type : Byte
  sect : Byte
  desc : UInt16
  value : UInt64
}

///|
/// Parsed Mach-O symbol table (`LC_SYMTAB`).
pub struct Symtab {
  symoff : UInt32
  nsyms : UInt32
  stroff : UInt32
  strsize : UInt32
  syms : Array[Symbol]
}

///|
/// Parsed Mach-O dynamic symbol table (`LC_DYSYMTAB`).
pub struct Dysymtab {
  ilocalsym : UInt32
  nlocalsym : UInt32
  iextdefsym : UInt32
  nextdefsym : UInt32
  iundefsym : UInt32
  nundefsym : UInt32
  indirect_syms : Array[UInt32]
}

///|
/// A parsed thin Mach-O binary (32-bit or 64-bit, little-endian or big-endian).
pub struct File {
  header : FileHeader
  big_endian : Bool
  segments : Array[Segment]
  sections : Array[Section]
  dylibs : Array[Dylib]
  rpaths : Array[String]
  symtab : Symtab?
  dysymtab : Dysymtab?
}

///|
/// A single architecture slice inside a universal (fat) Mach-O binary.
pub struct FatArch {
  cpu : UInt32
  sub_cpu : UInt32
  offset : UInt32
  size : UInt32
  align : UInt32
  file : File
}

///|
/// A parsed Mach-O universal (fat) binary containing one or more architecture slices.
pub struct FatFile {
  magic : UInt32
  arches : Array[FatArch]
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
fn cstring(b : BytesView) -> String {
  let mut end = 0
  while end < b.length() && b[end] != b'\x00' {
    end += 1
  }
  @utf8.decode_lossy(b[0:end])
}

///|
fn zlib_decompress_exact(
  input : BytesView,
  expected_len : UInt64,
  budget_rem : Ref[UInt64],
) -> Bytes raise MachoError {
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
fn parse_relocs(
  input : BytesView,
  reloff : UInt32,
  nreloc : UInt32,
  be : Bool,
  total_reloc_bytes : Ref[UInt64],
) -> Array[Reloc] raise MachoError {
  if nreloc == 0U {
    return []
  }
  let off = reloff.to_uint64()
  let need = nreloc.to_uint64() * 8UL
  let max_bytes = input.length().to_uint64()
  if !check_range(input.length(), off, need) {
    raise Format("section relocations truncated")
  }
  if need > max_bytes - total_reloc_bytes.val {
    raise Format("total section relocations exceed file size")
  }
  total_reloc_bytes.val += need
  let n = nreloc.reinterpret_as_int()
  let relocs : Array[Reloc] = Array(capacity=n)
  for i = 0; i < n; i = i + 1 {
    let p = off.to_int() + i * 8
    let r_addr = read_u32(input, p, be)
    let r_sym = read_u32(input, p + 4, be)
    if (r_addr & 0x8000_0000U) != 0U {
      relocs.push({
        addr: r_addr & 0x00FF_FFFFU,
        reloc_type: ((r_addr >> 24) & 0x0FU).to_byte(),
        len: ((r_addr >> 28) & 0x03U).to_byte(),
        pcrel: (r_addr & 0x4000_0000U) != 0U,
        value: r_sym,
        is_extern: false,
        scattered: true,
      })
    } else if be {
      relocs.push({
        addr: r_addr,
        value: r_sym >> 8,
        pcrel: (r_sym & 0x80U) != 0U,
        len: ((r_sym >> 5) & 0x03U).to_byte(),
        is_extern: (r_sym & 0x10U) != 0U,
        reloc_type: (r_sym & 0x0FU).to_byte(),
        scattered: false,
      })
    } else {
      relocs.push({
        addr: r_addr,
        value: r_sym & 0x00FF_FFFFU,
        pcrel: (r_sym & 0x0100_0000U) != 0U,
        len: ((r_sym >> 25) & 0x03U).to_byte(),
        is_extern: (r_sym & 0x0800_0000U) != 0U,
        reloc_type: ((r_sym >> 28) & 0x0FU).to_byte(),
        scattered: false,
      })
    }
  }
  relocs
}

///|
/// Parse a thin 32-bit or 64-bit Mach-O file from `input`.
pub fn parse(input : BytesView) -> File raise MachoError {
  let len = input.length()
  if len < 28 {
    raise Format("file too short")
  }
  let be_magic = read_u32(input, 0, true)
  let le_magic = read_u32(input, 0, false)
  let (big_endian, magic) = if (be_magic & 0xFFFF_FFFEU) ==
    (MAGIC_32 & 0xFFFF_FFFEU) {
    (true, be_magic)
  } else if (le_magic & 0xFFFF_FFFEU) == (MAGIC_32 & 0xFFFF_FFFEU) {
    (false, le_magic)
  } else {
    raise Format("invalid magic number")
  }
  let is64 = magic == MAGIC_64
  let hdr_size : UInt64 = if is64 { 32UL } else { 28UL }
  if !check_range(len, 0UL, hdr_size) {
    raise Format("file header truncated")
  }
  let header : FileHeader = {
    magic,
    cpu: read_u32(input, 4, big_endian),
    sub_cpu: read_u32(input, 8, big_endian),
    file_type: read_u32(input, 12, big_endian),
    ncmd: read_u32(input, 16, big_endian),
    cmdsz: read_u32(input, 20, big_endian),
    flags: read_u32(input, 24, big_endian),
  }
  if !check_range(len, hdr_size, header.cmdsz.to_uint64()) {
    raise Format("load commands truncated")
  }
  let backing = input.to_owned()
  let cmd_end = hdr_size.to_int() + header.cmdsz.reinterpret_as_int()
  let mut pos = hdr_size.to_int()
  let segments : Array[Segment] = []
  let sections : Array[Section] = []
  let dylibs : Array[Dylib] = []
  let rpaths : Array[String] = []
  let mut symtab : Symtab? = None
  let mut dysymtab : Dysymtab? = None
  let total_reloc_bytes : Ref[UInt64] = { val: 0UL, }
  for _i = 0UL; _i < header.ncmd.to_uint64(); _i = _i + 1UL {
    if cmd_end - pos < 8 {
      raise Format("command block too small")
    }
    let cmd = read_u32(input, pos, big_endian)
    let siz_u = read_u32(input, pos + 4, big_endian)
    if siz_u < 8U || siz_u.to_uint64() > (cmd_end - pos).to_uint64() {
      raise Format("invalid command block size")
    }
    let siz = siz_u.reinterpret_as_int()
    let cmddat = input[pos:pos + siz]
    pos += siz
    if cmd == LC_RPATH {
      if siz < 12 {
        raise Format("LC_RPATH too small")
      }
      let path_off = read_u32(cmddat, 8, big_endian)
      if path_off < 12U || path_off.to_uint64() >= siz.to_uint64() {
        raise Format("invalid path offset in LC_RPATH")
      }
      rpaths.push(cstring(cmddat[path_off.reinterpret_as_int():]))
    } else if cmd == LC_LOAD_DYLIB {
      if siz < 24 {
        raise Format("LC_LOAD_DYLIB too small")
      }
      let name_off = read_u32(cmddat, 8, big_endian)
      if name_off < 24U || name_off.to_uint64() >= siz.to_uint64() {
        raise Format("invalid name offset in LC_LOAD_DYLIB")
      }
      dylibs.push({
        name: cstring(cmddat[name_off.reinterpret_as_int():]),
        time: read_u32(cmddat, 12, big_endian),
        current_version: read_u32(cmddat, 16, big_endian),
        compat_version: read_u32(cmddat, 20, big_endian),
      })
    } else if cmd == LC_SYMTAB {
      if symtab is Some(_) {
        raise Format("duplicate LC_SYMTAB command")
      }
      if siz < 24 {
        raise Format("LC_SYMTAB too small")
      }
      let symoff = read_u32(cmddat, 8, big_endian)
      let nsyms = read_u32(cmddat, 12, big_endian)
      let stroff = read_u32(cmddat, 16, big_endian)
      let strsize = read_u32(cmddat, 20, big_endian)
      let strtab : BytesView = if strsize == 0U {
        b""
      } else {
        if !check_range(len, stroff.to_uint64(), strsize.to_uint64()) {
          raise Format("symbol string table truncated")
        }
        input[stroff.reinterpret_as_int():stroff.reinterpret_as_int() +
        strsize.reinterpret_as_int()]
      }
      let syms : Array[Symbol] = if nsyms == 0U {
        []
      } else {
        let symsz : UInt64 = if is64 { 16UL } else { 12UL }
        if !check_range(len, symoff.to_uint64(), nsyms.to_uint64() * symsz) {
          raise Format("symbol table truncated")
        }
        let n = nsyms.reinterpret_as_int()
        let arr : Array[Symbol] = Array(capacity=n)
        let sym_base = symoff.reinterpret_as_int()
        let step = symsz.to_int()
        let name_cache : @hashmap.HashMap[UInt32, String] = HashMap([])
        let mut total_str_bytes = 0L
        for k = 0; k < n; k = k + 1 {
          let sp = sym_base + k * step
          let name_idx = read_u32(input, sp, big_endian)
          if name_idx.to_uint64() >= strsize.to_uint64() {
            raise Format("invalid name offset in symbol table")
          }
          let name = match name_cache.get(name_idx) {
            Some(s) => s
            None => {
              let mut s = cstring(strtab[name_idx.reinterpret_as_int():])
              if s.contains(".") && s.has_prefix("_") {
                s = s[1:].to_owned()
              }
              total_str_bytes += s.length().to_int64()
              if total_str_bytes > MAX_STRING_BYTES {
                raise Format(
                  "symbol string table exceeds decoded string budget",
                )
              }
              name_cache.set(name_idx, s)
              s
            }
          }
          let sym_type = input[sp + 4]
          let sect = input[sp + 5]
          let desc = read_u16(input, sp + 6, big_endian)
          let value = if is64 {
            read_u64(input, sp + 8, big_endian)
          } else {
            read_u32(input, sp + 8, big_endian).to_uint64()
          }
          arr.push({ name, sym_type, sect, desc, value, })
        }
        arr
      }
      symtab = Some({ symoff, nsyms, stroff, strsize, syms, })
    } else if cmd == LC_DYSYMTAB {
      if dysymtab is Some(_) {
        raise Format("duplicate LC_DYSYMTAB command")
      }
      if siz < 80 {
        raise Format("LC_DYSYMTAB too small")
      }
      let st = match symtab {
        Some(s) => s
        None => raise Format("dynamic symbol table seen before symbol table")
      }
      let ilocalsym = read_u32(cmddat, 8, big_endian)
      let nlocalsym = read_u32(cmddat, 12, big_endian)
      let iextdefsym = read_u32(cmddat, 16, big_endian)
      let nextdefsym = read_u32(cmddat, 20, big_endian)
      let iundefsym = read_u32(cmddat, 24, big_endian)
      let nundefsym = read_u32(cmddat, 28, big_endian)
      let indirect_off = read_u32(cmddat, 56, big_endian)
      let n_indirect = read_u32(cmddat, 60, big_endian)
      let total_syms = st.syms.length().to_uint64()
      if iundefsym.to_uint64() > total_syms ||
        iundefsym.to_uint64() + nundefsym.to_uint64() > total_syms {
        raise Format("undefined symbols range exceeds symbol table length")
      }
      let indirect_syms : Array[UInt32] = if n_indirect == 0U {
        []
      } else {
        if !check_range(
            len,
            indirect_off.to_uint64(),
            n_indirect.to_uint64() * 4UL,
          ) {
          raise Format("indirect symbol table truncated")
        }
        let ni = n_indirect.reinterpret_as_int()
        let arr : Array[UInt32] = Array(capacity=ni)
        let ibase = indirect_off.reinterpret_as_int()
        for k = 0; k < ni; k = k + 1 {
          arr.push(read_u32(input, ibase + k * 4, big_endian))
        }
        arr
      }
      dysymtab = Some({
        ilocalsym,
        nlocalsym,
        iextdefsym,
        nextdefsym,
        iundefsym,
        nundefsym,
        indirect_syms,
      })
    } else if cmd == LC_SEGMENT {
      if siz < 56 {
        raise Format("LC_SEGMENT too small")
      }
      let name = cstring(cmddat[8:24])
      let addr = read_u32(cmddat, 24, big_endian).to_uint64()
      let memsz = read_u32(cmddat, 28, big_endian).to_uint64()
      let offset = read_u32(cmddat, 32, big_endian).to_uint64()
      let filesz = read_u32(cmddat, 36, big_endian).to_uint64()
      let maxprot = read_u32(cmddat, 40, big_endian)
      let prot = read_u32(cmddat, 44, big_endian)
      let nsect = read_u32(cmddat, 48, big_endian)
      let flag = read_u32(cmddat, 52, big_endian)
      if 56UL + nsect.to_uint64() * 68UL > siz.to_uint64() {
        raise Format("LC_SEGMENT sections truncated")
      }
      segments.push({
        cmd,
        len: siz_u,
        name,
        addr,
        memsz,
        offset,
        filesz,
        maxprot,
        prot,
        nsect,
        flag,
        backing,
      })
      for s = 0; s < nsect.reinterpret_as_int(); s = s + 1 {
        let sp = 56 + s * 68
        let s_name = cstring(cmddat[sp:sp + 16])
        let s_seg = cstring(cmddat[sp + 16:sp + 32])
        let s_addr = read_u32(cmddat, sp + 32, big_endian).to_uint64()
        let s_size = read_u32(cmddat, sp + 36, big_endian).to_uint64()
        let s_off = read_u32(cmddat, sp + 40, big_endian)
        let s_align = read_u32(cmddat, sp + 44, big_endian)
        let s_reloff = read_u32(cmddat, sp + 48, big_endian)
        let s_nreloc = read_u32(cmddat, sp + 52, big_endian)
        let s_flags = read_u32(cmddat, sp + 56, big_endian)
        let relocs = parse_relocs(
          input, s_reloff, s_nreloc, big_endian, total_reloc_bytes,
        )
        sections.push({
          name: s_name,
          seg: s_seg,
          addr: s_addr,
          size: s_size,
          offset: s_off,
          align: s_align,
          reloff: s_reloff,
          nreloc: s_nreloc,
          flags: s_flags,
          relocs,
          backing,
        })
      }
    } else if cmd == LC_SEGMENT_64 {
      if siz < 72 {
        raise Format("LC_SEGMENT_64 too small")
      }
      let name = cstring(cmddat[8:24])
      let addr = read_u64(cmddat, 24, big_endian)
      let memsz = read_u64(cmddat, 32, big_endian)
      let offset = read_u64(cmddat, 40, big_endian)
      let filesz = read_u64(cmddat, 48, big_endian)
      let maxprot = read_u32(cmddat, 56, big_endian)
      let prot = read_u32(cmddat, 60, big_endian)
      let nsect = read_u32(cmddat, 64, big_endian)
      let flag = read_u32(cmddat, 68, big_endian)
      if offset.reinterpret_as_int64() < 0L ||
        filesz.reinterpret_as_int64() < 0L {
        raise Format("invalid segment offset or file size")
      }
      if 72UL + nsect.to_uint64() * 80UL > siz.to_uint64() {
        raise Format("LC_SEGMENT_64 sections truncated")
      }
      segments.push({
        cmd,
        len: siz_u,
        name,
        addr,
        memsz,
        offset,
        filesz,
        maxprot,
        prot,
        nsect,
        flag,
        backing,
      })
      for s = 0; s < nsect.reinterpret_as_int(); s = s + 1 {
        let sp = 72 + s * 80
        let s_name = cstring(cmddat[sp:sp + 16])
        let s_seg = cstring(cmddat[sp + 16:sp + 32])
        let s_addr = read_u64(cmddat, sp + 32, big_endian)
        let s_size = read_u64(cmddat, sp + 40, big_endian)
        if s_size.reinterpret_as_int64() < 0L {
          raise Format("invalid section size")
        }
        let s_off = read_u32(cmddat, sp + 48, big_endian)
        let s_align = read_u32(cmddat, sp + 52, big_endian)
        let s_reloff = read_u32(cmddat, sp + 56, big_endian)
        let s_nreloc = read_u32(cmddat, sp + 60, big_endian)
        let s_flags = read_u32(cmddat, sp + 64, big_endian)
        let relocs = parse_relocs(
          input, s_reloff, s_nreloc, big_endian, total_reloc_bytes,
        )
        sections.push({
          name: s_name,
          seg: s_seg,
          addr: s_addr,
          size: s_size,
          offset: s_off,
          align: s_align,
          reloff: s_reloff,
          nreloc: s_nreloc,
          flags: s_flags,
          relocs,
          backing,
        })
      }
    }
  }
  { header, big_endian, segments, sections, dylibs, rpaths, symtab, dysymtab, }
}

///|
/// Parse a Mach-O universal (fat) binary from `input`.
/// Raises `NotFat` if `input` starts with a thin Mach-O magic number.
pub fn parse_fat(input : BytesView) -> FatFile raise MachoError {
  let len = input.length()
  if len < 4 {
    raise Format("fat file too short")
  }
  let magic = read_u32(input, 0, true)
  if magic != MAGIC_FAT {
    let le_magic = read_u32(input, 0, false)
    if le_magic == MAGIC_32 ||
      le_magic == MAGIC_64 ||
      magic == MAGIC_32 ||
      magic == MAGIC_64 {
      raise NotFat
    }
    raise Format("invalid fat magic number")
  }
  if len < 8 {
    raise Format("fat file too short")
  }
  let narch = read_u32(input, 4, true)
  // Java .class files share 0xCAFEBABE magic with u16 minor + u16 major (>= 45).
  let major = narch & 0xFFFFU
  let minor = narch >> 16
  if major >= 45U && (minor == 0U || minor == 0xFFFFU) {
    raise NotFat
  }
  if narch == 0U {
    raise Format("fat file contains no images")
  }
  let header_end = 8UL + narch.to_uint64() * 20UL
  if !check_range(len, 8UL, narch.to_uint64() * 20UL) {
    raise Format("fat arch headers truncated")
  }
  // Pre-validate all slice bounds and reject overlapping slices before parsing.
  let n = narch.reinterpret_as_int()
  let ranges : Array[(UInt64, UInt64)] = Array(capacity=n)
  for i = 0; i < n; i = i + 1 {
    let p = 8 + i * 20
    let offset = read_u32(input, p + 8, true).to_uint64()
    let size = read_u32(input, p + 12, true).to_uint64()
    if offset < header_end || !check_range(len, offset, size) {
      raise Format("fat arch slice out of range")
    }
    ranges.push((offset, offset + size))
  }
  ranges.sort_by(fn(a, b) { a.0.compare(b.0) })
  for i = 1; i < ranges.length(); i = i + 1 {
    if ranges[i].0 < ranges[i - 1].1 {
      raise Format("overlapping architecture slices in fat file")
    }
  }
  let seen : @hashmap.HashMap[UInt64, Bool] = HashMap([])
  let arches : Array[FatArch] = Array(capacity=n)
  let mut first_type = 0U
  for i = 0; i < n; i = i + 1 {
    let p = 8 + i * 20
    let cpu = read_u32(input, p, true)
    let sub_cpu = read_u32(input, p + 4, true)
    let offset = read_u32(input, p + 8, true)
    let size = read_u32(input, p + 12, true)
    let align = read_u32(input, p + 16, true)
    let slice = input[offset.reinterpret_as_int():offset.reinterpret_as_int() +
      size.reinterpret_as_int()]
    let file = parse(slice)
    let key = (cpu.to_uint64() << 32) | sub_cpu.to_uint64()
    if seen.get(key) is Some(_) {
      raise Format("duplicate architecture in fat file")
    }
    seen.set(key, true)
    if i == 0 {
      first_type = file.header.file_type
    } else if file.header.file_type != first_type {
      raise Format("mismatched Mach-O file types in fat binary")
    }
    arches.push({ cpu, sub_cpu, offset, size, align, file, })
  }
  { magic, arches, }
}

///|
/// Return the first segment with `name`, or `None`.
pub fn File::segment(self : File, name : String) -> Segment? {
  for s in self.segments {
    if s.name == name {
      return Some(s)
    }
  }
  None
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
/// Return dynamically imported symbol names.
pub fn File::imported_symbols(self : File) -> Array[String] raise MachoError {
  let st = match self.symtab {
    Some(s) => s
    None => raise Format("missing symbol table")
  }
  let all : Array[String] = []
  match self.dysymtab {
    Some(dt) => {
      let total = st.syms.length().to_uint64()
      let start_u = dt.iundefsym.to_uint64()
      let count_u = dt.nundefsym.to_uint64()
      if start_u > total || count_u > total - start_u {
        raise Format("undefined symbols range exceeds symbol table length")
      }
      let start = start_u.to_int()
      let end = (start_u + count_u).to_int()
      for i = start; i < end; i = i + 1 {
        all.push(st.syms[i].name)
      }
    }
    None =>
      for s in st.syms {
        let t = s.sym_type.to_int()
        if (t & 0xE0) == 0 && (t & 0x0E) == 0 && (t & 0x01) != 0 {
          all.push(s.name)
        }
      }
  }
  all
}

///|
/// Return the paths of dynamic libraries loaded by this Mach-O file.
pub fn File::imported_libraries(self : File) -> Array[String] {
  let all : Array[String] = Array(capacity=self.dylibs.length())
  for d in self.dylibs {
    all.push(d.name)
  }
  all
}

///|
fn dwarf_suffix(sectname : String) -> String {
  let pfx = if sectname.has_prefix("__debug_") {
    8
  } else if sectname.has_prefix("__zdebug_") {
    9
  } else {
    return ""
  }
  let full = match sectname {
    "__debug_str_offs" => "__debug_str_offsets"
    "__zdebug_line_st" => "__zdebug_line_str"
    "__zdebug_rnglist" => "__zdebug_rnglists"
    "__zdebug_str_off" => "__zdebug_str_offsets"
    _ => sectname
  }
  full[pfx:].to_owned()
}

///|
fn macho_dwarf_section_data(
  s : Section,
  budget_rem : Ref[UInt64],
) -> Bytes raise MachoError {
  let raw = s.data()
  if raw.length() >= 12 &&
    raw[0] == b'Z' &&
    raw[1] == b'L' &&
    raw[2] == b'I' &&
    raw[3] == b'B' {
    let dlen = read_u64(raw, 4, true)
    return zlib_decompress_exact(raw[12:], dlen, budget_rem)
  }
  raw
}

///|
/// Parse and return the DWARF debugging information embedded in this Mach-O file.
pub fn File::dwarf(self : File) -> @dwarf.Data raise MachoError {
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
  let load = fn(suf : String) -> Bytes raise MachoError {
    match winners.get(suf) {
      Some(s) => macho_dwarf_section_data(s, budget_rem)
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
        let b = macho_dwarf_section_data(s, budget_rem)
        d.add_section(".debug_\{suf}", b)
      }
      None => ()
    }
  }
  d
}
