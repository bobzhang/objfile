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
/// Errors raised while auto-detecting or inspecting an object file.
#derive(Eq, @debug.Debug)
pub(all) suberror ObjfileError {
  UnknownFormat
  Elf(@elf.ElfError)
  MachO(@macho.MachoError)
  Pe(@pe.PeError)
}

///|
pub impl Show for ObjfileError with fn output(self, logger) {
  match self {
    UnknownFormat => logger.write_string("objfile: unrecognized binary format")
    Elf(e) => logger.write_string(e.to_string())
    MachO(e) => logger.write_string(e.to_string())
    Pe(e) => logger.write_string(e.to_string())
  }
}

///|
/// Binary container format tag.
#derive(Eq, @debug.Debug)
pub(all) enum Format {
  Elf
  MachO
  MachOFat
  Pe
}

///|
/// Unified parsed object file across ELF, Mach-O (thin & universal), and PE/COFF.
pub(all) enum ObjectFile {
  Elf(@elf.File)
  MachO(@macho.File)
  MachOFat(@macho.FatFile)
  Pe(@pe.File)
}

///|
/// Format-neutral section summary returned by `ObjectFile::sections`.
#derive(Eq, @debug.Debug)
pub(all) struct SectionSummary {
  name : String
  addr : UInt64
  size : UInt64
}

///|
/// Format-neutral symbol summary returned by `ObjectFile::symbols`.
#derive(Eq, @debug.Debug)
pub(all) struct SymbolSummary {
  name : String
  addr : UInt64
  size : UInt64
}

///|
fn read_u32_be(b : BytesView, off : Int32) -> UInt32 {
  (b[off].to_uint() << 24) |
  (b[off + 1].to_uint() << 16) |
  (b[off + 2].to_uint() << 8) |
  b[off + 3].to_uint()
}

///|
fn read_u32_le(b : BytesView, off : Int32) -> UInt32 {
  b[off].to_uint() |
  (b[off + 1].to_uint() << 8) |
  (b[off + 2].to_uint() << 16) |
  (b[off + 3].to_uint() << 24)
}

///|
/// Auto-detect and parse an ELF, Mach-O (thin or fat), or PE/COFF binary from `input`.
pub fn parse(input : BytesView) -> ObjectFile raise ObjfileError {
  if input.length() < 4 {
    raise UnknownFormat
  }
  if input[0] == b'\x7F' &&
    input[1] == b'E' &&
    input[2] == b'L' &&
    input[3] == b'F' {
    let f = @elf.parse(input) catch { err => raise Elf(err) }
    return Elf(f)
  }
  let m_be = read_u32_be(input, 0)
  let m_le = read_u32_le(input, 0)
  if m_be == @macho.MAGIC_FAT {
    // Java .class files also start with 0xCAFEBABE, followed by minor/major class version
    // (narch >= 45). Treat NotFat as UnknownFormat.
    let f = @macho.parse_fat(input) catch {
      NotFat => raise UnknownFormat
      err => raise MachO(err)
    }
    return MachOFat(f)
  }
  if m_be == @macho.MAGIC_32 ||
    m_be == @macho.MAGIC_64 ||
    m_le == @macho.MAGIC_32 ||
    m_le == @macho.MAGIC_64 {
    let f = @macho.parse(input) catch { err => raise MachO(err) }
    return MachO(f)
  }
  if input[0] == b'M' && input[1] == b'Z' {
    let f = @pe.parse(input) catch { err => raise Pe(err) }
    return Pe(f)
  }
  // Speculatively probe bare COFF object files; fall back to UnknownFormat if invalid.
  if input.length() >= 20 {
    let mach = (input[0].to_uint() | (input[1].to_uint() << 8)).to_uint16()
    match mach {
      @pe.IMAGE_FILE_MACHINE_AMD64
      | @pe.IMAGE_FILE_MACHINE_ARM64
      | @pe.IMAGE_FILE_MACHINE_ARMNT
      | @pe.IMAGE_FILE_MACHINE_I386
      | @pe.IMAGE_FILE_MACHINE_RISCV32
      | @pe.IMAGE_FILE_MACHINE_RISCV64
      | @pe.IMAGE_FILE_MACHINE_RISCV128 => {
        let parsed : @pe.File? = Some(@pe.parse(input)) catch { _ => None }
        match parsed {
          Some(f) => return Pe(f)
          None => ()
        }
      }
      _ => ()
    }
  }
  raise UnknownFormat
}

///|
/// Return the detected container format of `self`.
pub fn ObjectFile::format(self : ObjectFile) -> Format {
  match self {
    Elf(_) => Elf
    MachO(_) => MachO
    MachOFat(_) => MachOFat
    Pe(_) => Pe
  }
}

///|
/// Return a format-neutral summary of all sections in `self`.
/// For a `MachOFat` universal binary, inspects the first architecture slice.
pub fn ObjectFile::sections(self : ObjectFile) -> Array[SectionSummary] {
  match self {
    Elf(f) => {
      let out : Array[SectionSummary] = Array(capacity=f.sections.length())
      for s in f.sections {
        out.push({ name: s.name, addr: s.addr, size: s.size, })
      }
      out
    }
    MachO(f) => {
      let out : Array[SectionSummary] = Array(capacity=f.sections.length())
      for s in f.sections {
        out.push({ name: s.name, addr: s.addr, size: s.size, })
      }
      out
    }
    MachOFat(fat) =>
      if fat.arches.is_empty() {
        []
      } else {
        ObjectFile::MachO(fat.arches[0].file).sections()
      }
    Pe(f) => {
      let image_base = match f.optional_header {
        Some(oh) => oh.image_base
        None => 0UL
      }
      let out : Array[SectionSummary] = Array(capacity=f.sections.length())
      for s in f.sections {
        let sz = if s.virtual_size > 0U {
          s.virtual_size.to_uint64()
        } else {
          s.size.to_uint64()
        }
        out.push({
          name: s.name,
          addr: image_base + s.virtual_address.to_uint64(),
          size: sz,
        })
      }
      out
    }
  }
}

///|
/// Return a format-neutral summary of static symbols in `self`.
/// For a `MachOFat` universal binary, inspects the first architecture slice.
pub fn ObjectFile::symbols(
  self : ObjectFile,
) -> Array[SymbolSummary] raise ObjfileError {
  match self {
    Elf(f) => {
      let syms = {
        let s = f.symbols() catch {
          NoSymbols => []
          err => raise Elf(err)
        }
        if s.is_empty() {
          f.dynamic_symbols() catch {
            NoSymbols => []
            err => raise Elf(err)
          }
        } else {
          s
        }
      }
      let out : Array[SymbolSummary] = Array(capacity=syms.length())
      for s in syms {
        out.push({ name: s.name, addr: s.value, size: s.size, })
      }
      out
    }
    MachO(f) =>
      match f.symtab {
        None => []
        Some(st) => {
          let out : Array[SymbolSummary] = Array(capacity=st.syms.length())
          for s in st.syms {
            out.push({ name: s.name, addr: s.value, size: 0UL, })
          }
          out
        }
      }
    MachOFat(fat) =>
      if fat.arches.is_empty() {
        []
      } else {
        ObjectFile::MachO(fat.arches[0].file).symbols()
      }
    Pe(f) => {
      let image_base = match f.optional_header {
        Some(oh) => oh.image_base
        None => 0UL
      }
      let out : Array[SymbolSummary] = Array(capacity=f.symbols.length())
      for s in f.symbols {
        let sec_idx = s.section_number.to_int()
        let addr = if sec_idx > 0 && sec_idx <= f.sections.length() {
          image_base +
          f.sections[sec_idx - 1].virtual_address.to_uint64() +
          s.value.to_uint64()
        } else {
          s.value.to_uint64()
        }
        out.push({ name: s.name, addr, size: 0UL, })
      }
      out
    }
  }
}

///|
/// Parse and return the DWARF debugging data embedded in `self`.
/// For a `MachOFat` universal binary, inspects the first architecture slice.
pub fn ObjectFile::dwarf(self : ObjectFile) -> @dwarf.Data raise ObjfileError {
  match self {
    Elf(f) => f.dwarf() catch { err => raise Elf(err) }
    MachO(f) => f.dwarf() catch { err => raise MachO(err) }
    MachOFat(fat) =>
      if fat.arches.is_empty() {
        raise MachO(Format("fat file contains no images"))
      } else {
        fat.arches[0].file.dwarf() catch {
          err => raise MachO(err)
        }
      }
    Pe(f) => f.dwarf() catch { err => raise Pe(err) }
  }
}
