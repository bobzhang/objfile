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
const MAX_UI_SYMBOLS : Int32 = 4000

///|
const MAX_UI_IMPORTS : Int32 = 2000

///|
const MAX_UI_DIES : Int32 = 400

///|
const MAX_UI_LINE_ENTRIES : Int32 = 50000

///|
fn hex_u64(v : UInt64) -> String {
  if v == 0UL {
    return "0x0"
  }
  let digits = "0123456789abcdef"
  let rev : Array[Char] = []
  let mut x = v
  while x > 0UL {
    let nib = (x & 0xFUL).to_int()
    rev.push(digits[nib].unsafe_to_char())
    x = x >> 4
  }
  let sb = StringBuilder(capacity=rev.length() + 2)
  sb.write_string("0x")
  for i = rev.length() - 1; i >= 0; i = i - 1 {
    sb.write_char(rev[i])
  }
  sb.to_string()
}

///|
fn parse_pc_token(raw : String) -> UInt64? {
  let s = raw.trim()
  if s.is_empty() {
    return None
  }
  let body = if s.has_prefix("0x") || s.has_prefix("0X") { s[2:] } else { s }
  if body.is_empty() || body.length() > 16 {
    return None
  }
  let mut acc = 0UL
  for c in body {
    let d : Int32 = if c >= '0' && c <= '9' {
      c.to_int() - '0'.to_int()
    } else if c >= 'a' && c <= 'f' {
      10 + (c.to_int() - 'a'.to_int())
    } else if c >= 'A' && c <= 'F' {
      10 + (c.to_int() - 'A'.to_int())
    } else if c == '_' {
      continue
    } else {
      return None
    }
    acc = (acc << 4) | d.to_uint64()
  }
  Some(acc)
}

///|
fn split_pc_tokens(input : String) -> Array[String] {
  let out : Array[String] = []
  let cur = StringBuilder()
  for c in input {
    if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == ';' {
      let tok = cur.to_string()
      if !tok.is_empty() {
        out.push(tok)
        cur.reset()
      }
    } else {
      cur.write_char(c)
    }
  }
  let tail = cur.to_string()
  if !tail.is_empty() {
    out.push(tail)
  }
  out
}

///|
fn elf_machine_name(m : UInt16) -> String {
  if m == @elf.EM_X86_64 {
    "x86_64 (AMD64)"
  } else if m == @elf.EM_AARCH64 {
    "ARM64 (AArch64)"
  } else if m == @elf.EM_386 {
    "x86 (i386)"
  } else if m == @elf.EM_ARM {
    "ARM"
  } else if m == @elf.EM_RISCV {
    "RISC-V"
  } else if m == @elf.EM_PPC64 {
    "PowerPC 64"
  } else if m == @elf.EM_PPC {
    "PowerPC"
  } else if m == @elf.EM_MIPS {
    "MIPS"
  } else if m == @elf.EM_LOONGARCH {
    "LoongArch"
  } else if m == @elf.EM_S390 {
    "s390x"
  } else if m == @elf.EM_SPARCV9 {
    "SPARC v9"
  } else {
    "Machine(\{m})"
  }
}

///|
fn elf_type_name(t : UInt16) -> String {
  if t == @elf.ET_REL {
    "Relocatable (.o)"
  } else if t == @elf.ET_EXEC {
    "Executable"
  } else if t == @elf.ET_DYN {
    "Shared Object / PIE"
  } else if t == @elf.ET_CORE {
    "Core Dump"
  } else {
    "Type(\{t})"
  }
}

///|
fn elf_sec_flags(f : UInt64) -> String {
  let sb = StringBuilder()
  if (f & @elf.SHF_WRITE) != 0UL {
    sb.write_char('W')
  }
  if (f & @elf.SHF_ALLOC) != 0UL {
    sb.write_char('A')
  }
  if (f & @elf.SHF_EXECINSTR) != 0UL {
    sb.write_char('X')
  }
  if (f & @elf.SHF_COMPRESSED) != 0UL {
    sb.write_char('C')
  }
  sb.to_string()
}

///|
fn elf_sym_kind(info : Byte) -> String {
  let bind = match @elf.st_bind(info) {
    b'\x00' => "LOCAL"
    b'\x01' => "GLOBAL"
    b'\x02' => "WEAK"
    _ => "OTHER"
  }
  let typ = match @elf.st_type(info) {
    b'\x00' => "NOTYPE"
    b'\x01' => "OBJECT"
    b'\x02' => "FUNC"
    b'\x03' => "SECTION"
    b'\x04' => "FILE"
    _ => "SYM"
  }
  "\{bind} \{typ}"
}

///|
fn macho_cpu_name(cpu : UInt32) -> String {
  if cpu == @macho.CPU_AMD64 {
    "x86_64 (AMD64)"
  } else if cpu == @macho.CPU_ARM64 {
    "ARM64 (Apple Silicon)"
  } else if cpu == @macho.CPU_386 {
    "x86 (i386)"
  } else if cpu == @macho.CPU_ARM {
    "ARM"
  } else if cpu == @macho.CPU_PPC64 {
    "PowerPC 64"
  } else if cpu == @macho.CPU_PPC {
    "PowerPC"
  } else {
    "CPU(\{hex_u64(cpu.to_uint64())})"
  }
}

///|
fn macho_type_name(t : UInt32) -> String {
  if t == @macho.TYPE_OBJ {
    "Relocatable (.o)"
  } else if t == @macho.TYPE_EXEC {
    "Executable"
  } else if t == @macho.TYPE_DYLIB {
    "Dynamic Library (.dylib)"
  } else if t == @macho.TYPE_BUNDLE {
    "Bundle"
  } else {
    "Type(\{t})"
  }
}

///|
fn pe_machine_name(m : UInt16) -> String {
  if m == @pe.IMAGE_FILE_MACHINE_AMD64 {
    "x86_64 (AMD64)"
  } else if m == @pe.IMAGE_FILE_MACHINE_I386 {
    "x86 (i386)"
  } else if m == @pe.IMAGE_FILE_MACHINE_ARM64 {
    "ARM64"
  } else if m == @pe.IMAGE_FILE_MACHINE_ARMNT {
    "ARM Thumb-2"
  } else if m == @pe.IMAGE_FILE_MACHINE_RISCV64 {
    "RISC-V 64"
  } else if m == @pe.IMAGE_FILE_MACHINE_RISCV32 {
    "RISC-V 32"
  } else {
    "Machine(\{hex_u64(m.to_uint64())})"
  }
}

///|
fn pe_sec_flags(c : UInt32) -> String {
  let sb = StringBuilder()
  if (c & @pe.IMAGE_SCN_MEM_READ) != 0U {
    sb.write_char('R')
  }
  if (c & @pe.IMAGE_SCN_MEM_WRITE) != 0U {
    sb.write_char('W')
  }
  if (c & @pe.IMAGE_SCN_MEM_EXECUTE) != 0U {
    sb.write_char('X')
  }
  if (c & @pe.IMAGE_SCN_CNT_CODE) != 0U {
    if sb.to_string().length() > 0 {
      sb.write_char(' ')
    }
    sb.write_string("CODE")
  }
  sb.to_string()
}

///|
fn dwarf_value_string(v : @dwarf.Value) -> String {
  match v {
    Addr(a) => hex_u64(a)
    Bool(b) => if b { "true" } else { "false" }
    Bytes(bs) => "<\{bs.length()} bytes>"
    Int(i) => i.to_string()
    UInt(u) => hex_u64(u)
    Str(s) => s
    Offset(o) => hex_u64(o)
  }
}

///|
fn entry_str_attr(e : @dwarf.Entry, attr : UInt32) -> String {
  match e.val(attr) {
    Some(Str(s)) => s
    _ => ""
  }
}

///|
fn build_dwarf_json(res : Result[@dwarf.Data, String]) -> Json {
  match res {
    Err(msg) =>
      Json::object({
        "available": Json::boolean(false),
        "error": Json::string(msg),
        "unit_count": Json::number(0.0),
        "units": Json::array([]),
        "dies": Json::array([]),
        "dies_truncated": Json::boolean(false),
        "sample_pcs": Json::array([]),
      })
    Ok(d) => {
      let units_json : Array[Json] = []
      let dies_json : Array[Json] = []
      let sample_pcs : Array[String] = []
      let seen_pcs : Map[String, Bool] = Map([])
      let mut dies_truncated = false
      let r = d.reader()
      let mut depth = 0
      while true {
        let entry_opt = r.next() catch { _ => break }
        match entry_opt {
          None => break
          Some(e) => {
            if e.tag == 0U {
              if depth > 0 {
                depth -= 1
              }
              continue
            }
            let cur_depth = depth
            if e.children {
              depth += 1
            }
            if dies_json.length() < MAX_UI_DIES {
              let attrs : Array[Json] = []
              for f in e.fields {
                attrs.push(
                  Json::array([
                    Json::string(@dwarf.attr_name(f.attr)),
                    Json::string(dwarf_value_string(f.val)),
                  ]),
                )
              }
              let name = entry_str_attr(e, @dwarf.ATTR_NAME)
              let ranges_for_die = if e.tag == @dwarf.TAG_SUBPROGRAM ||
                e.tag == @dwarf.TAG_INLINED_SUBROUTINE ||
                e.tag == @dwarf.TAG_COMPILE_UNIT {
                d.ranges(e) catch {
                  _ => []
                }
              } else {
                []
              }
              let low_str = if ranges_for_die.length() > 0 {
                hex_u64(ranges_for_die[0].0)
              } else {
                ""
              }
              let high_str = if ranges_for_die.length() > 0 {
                hex_u64(ranges_for_die[0].1)
              } else {
                ""
              }
              dies_json.push(
                Json::object({
                  "depth": Json::number(cur_depth.to_double()),
                  "offset": Json::string(hex_u64(e.offset)),
                  "tag": Json::string(@dwarf.tag_name(e.tag)),
                  "name": Json::string(name),
                  "low_pc": Json::string(low_str),
                  "high_pc": Json::string(high_str),
                  "attrs": Json::array(attrs),
                }),
              )
            } else {
              dies_truncated = true
            }
            if e.tag == @dwarf.TAG_COMPILE_UNIT ||
              e.tag == @dwarf.TAG_PARTIAL_UNIT ||
              e.tag == @dwarf.TAG_SKELETON_UNIT {
              let ranges = d.ranges(e) catch { _ => [] }
              let ranges_json : Array[Json] = []
              let r_limit = if ranges.length() > 16 {
                16
              } else {
                ranges.length()
              }
              for i = 0; i < r_limit; i = i + 1 {
                let (lo, hi) = ranges[i]
                ranges_json.push(
                  Json::array([
                    Json::string(hex_u64(lo)),
                    Json::string(hex_u64(hi)),
                  ]),
                )
              }
              let files_json : Array[Json] = []
              let mut line_count = 0
              let lr_opt = d.line_reader(e) catch { _ => None }
              match lr_opt {
                Some(lr) => {
                  for fopt in lr.files() {
                    match fopt {
                      Some(lf) =>
                        if !lf.name.is_empty() {
                          files_json.push(Json::string(lf.name))
                        }
                      None => ()
                    }
                  }
                  while line_count < MAX_UI_LINE_ENTRIES {
                    let le_opt = lr.next() catch { _ => break }
                    match le_opt {
                      None => break
                      Some(le) => {
                        line_count += 1
                        if !le.end_sequence &&
                          le.line > 0 &&
                          sample_pcs.length() < 12 {
                          let h = hex_u64(le.address)
                          if seen_pcs.get(h) is None {
                            seen_pcs.set(h, true)
                            sample_pcs.push(h)
                          }
                        }
                      }
                    }
                  }
                }
                None => ()
              }
              units_json.push(
                Json::object({
                  "offset": Json::string(hex_u64(e.offset)),
                  "name": Json::string(entry_str_attr(e, @dwarf.ATTR_NAME)),
                  "comp_dir": Json::string(
                    entry_str_attr(e, @dwarf.ATTR_COMP_DIR),
                  ),
                  "producer": Json::string(
                    entry_str_attr(e, @dwarf.ATTR_PRODUCER),
                  ),
                  "ranges": Json::array(ranges_json),
                  "files": Json::array(files_json),
                  "line_count": Json::number(line_count.to_double()),
                }),
              )
            }
          }
        }
      }
      let sample_pcs_json : Array[Json] = []
      for pc in sample_pcs {
        sample_pcs_json.push(Json::string(pc))
      }
      Json::object({
        "available": Json::boolean(true),
        "error": Json::string(""),
        "unit_count": Json::number(d.unit_count().to_double()),
        "units": Json::array(units_json),
        "dies": Json::array(dies_json),
        "dies_truncated": Json::boolean(dies_truncated),
        "sample_pcs": Json::array(sample_pcs_json),
      })
    }
  }
}

///|
fn cap_strings(arr : Array[String], limit : Int32) -> Array[Json] {
  let out : Array[Json] = []
  let n = if arr.length() > limit { limit } else { arr.length() }
  for i = 0; i < n; i = i + 1 {
    out.push(Json::string(arr[i]))
  }
  out
}

///|
fn inspect_elf(f : @elf.File, file_size : Int32) -> Json {
  let h = f.header
  let sections_json : Array[Json] = []
  for s in f.sections {
    if s.name.is_empty() && s.size == 0UL {
      continue
    }
    let compressed = (s.flags & @elf.SHF_COMPRESSED) != 0UL ||
      s.name.has_prefix(".zdebug_")
    sections_json.push(
      Json::object({
        "name": Json::string(s.name),
        "segment": Json::string(""),
        "addr": Json::string(hex_u64(s.addr)),
        "offset": Json::string(hex_u64(s.offset)),
        "size": Json::number(s.size.to_double()),
        "flags": Json::string(elf_sec_flags(s.flags)),
        "compressed": Json::boolean(compressed),
      }),
    )
  }
  let syms = f.symbols() catch { _ => f.dynamic_symbols() catch { _ => [] } }
  let syms_json : Array[Json] = []
  let mut sym_total = 0
  for sym in syms {
    if sym.name.is_empty() {
      continue
    }
    sym_total += 1
    if syms_json.length() < MAX_UI_SYMBOLS {
      syms_json.push(
        Json::object({
          "name": Json::string(sym.name),
          "addr": Json::string(hex_u64(sym.value)),
          "size": Json::number(sym.size.to_double()),
          "kind": Json::string(elf_sym_kind(sym.info)),
        }),
      )
    }
  }
  let libs = f.imported_libraries() catch { _ => [] }
  let rpaths = f.dyn_string(@elf.DT_RUNPATH) catch {
    _ => f.dyn_string(@elf.DT_RPATH) catch { _ => [] }
  }
  let imp_syms = f.imported_symbols() catch { _ => [] }
  let dwarf_res : Result[@dwarf.Data, String] = Ok(f.dwarf()) catch {
    err => Err(err.to_string())
  }
  let bits = match h.elf_class {
    Elf32 => 32
    Elf64 => 64
  }
  let endian = match h.data_order {
    LittleEndian => "Little-Endian"
    BigEndian => "Big-Endian"
  }
  Json::object({
    "ok": Json::boolean(true),
    "format": Json::string("ELF"),
    "file_size": Json::number(file_size.to_double()),
    "header": Json::object({
      "arch": Json::string(elf_machine_name(h.machine)),
      "bits": Json::number(bits.to_double()),
      "endian": Json::string(endian),
      "kind": Json::string(elf_type_name(h.elf_type)),
      "entry": Json::string(hex_u64(h.entry)),
      "extra": Json::array([
        Json::array([
          Json::string("Program Headers"),
          Json::string(f.progs.length().to_string()),
        ]),
        Json::array([
          Json::string("Section Headers"),
          Json::string(f.sections.length().to_string()),
        ]),
      ]),
    }),
    "fat_arches": Json::array([]),
    "active_slice": Json::number(-1.0),
    "sections": Json::array(sections_json),
    "symbols": Json::array(syms_json),
    "symbols_total": Json::number(sym_total.to_double()),
    "imports": Json::object({
      "libraries": Json::array(cap_strings(libs, MAX_UI_IMPORTS)),
      "rpaths": Json::array(cap_strings(rpaths, MAX_UI_IMPORTS)),
      "symbols": Json::array(cap_strings(imp_syms, MAX_UI_IMPORTS)),
      "symbols_total": Json::number(imp_syms.length().to_double()),
    }),
    "dwarf": build_dwarf_json(dwarf_res),
  })
}

///|
fn inspect_macho(
  f : @macho.File,
  file_size : Int32,
  fat_arches : Array[Json],
  active_slice : Int32,
) -> Json {
  let h = f.header
  let sections_json : Array[Json] = []
  for s in f.sections {
    let compressed = s.name.has_prefix("__zdebug_")
    sections_json.push(
      Json::object({
        "name": Json::string(s.name),
        "segment": Json::string(s.seg),
        "addr": Json::string(hex_u64(s.addr)),
        "offset": Json::string(hex_u64(s.offset.to_uint64())),
        "size": Json::number(s.size.to_double()),
        "flags": Json::string(hex_u64(s.flags.to_uint64())),
        "compressed": Json::boolean(compressed),
      }),
    )
  }
  let syms_json : Array[Json] = []
  let mut sym_total = 0
  match f.symtab {
    Some(st) =>
      for sym in st.syms {
        if sym.name.is_empty() {
          continue
        }
        sym_total += 1
        if syms_json.length() < MAX_UI_SYMBOLS {
          let kind = if (sym.sym_type & b'\x01') != b'\x00' {
            "EXT"
          } else {
            "LOCAL"
          }
          syms_json.push(
            Json::object({
              "name": Json::string(sym.name),
              "addr": Json::string(hex_u64(sym.value)),
              "size": Json::number(0.0),
              "kind": Json::string(kind),
            }),
          )
        }
      }
    None => ()
  }
  let libs = f.imported_libraries()
  let imp_syms = f.imported_symbols() catch { _ => [] }
  let dwarf_res : Result[@dwarf.Data, String] = Ok(f.dwarf()) catch {
    err => Err(err.to_string())
  }
  let bits = if h.magic == @macho.MAGIC_64 { 64 } else { 32 }
  let endian = if f.big_endian { "Big-Endian" } else { "Little-Endian" }
  let fmt = if fat_arches.length() > 0 { "Mach-O Fat" } else { "Mach-O" }
  Json::object({
    "ok": Json::boolean(true),
    "format": Json::string(fmt),
    "file_size": Json::number(file_size.to_double()),
    "header": Json::object({
      "arch": Json::string(macho_cpu_name(h.cpu)),
      "bits": Json::number(bits.to_double()),
      "endian": Json::string(endian),
      "kind": Json::string(macho_type_name(h.file_type)),
      "entry": Json::string("—"),
      "extra": Json::array([
        Json::array([
          Json::string("Load Commands"),
          Json::string(h.ncmd.to_string()),
        ]),
        Json::array([
          Json::string("Segments"),
          Json::string(f.segments.length().to_string()),
        ]),
      ]),
    }),
    "fat_arches": Json::array(fat_arches),
    "active_slice": Json::number(active_slice.to_double()),
    "sections": Json::array(sections_json),
    "symbols": Json::array(syms_json),
    "symbols_total": Json::number(sym_total.to_double()),
    "imports": Json::object({
      "libraries": Json::array(cap_strings(libs, MAX_UI_IMPORTS)),
      "rpaths": Json::array(cap_strings(f.rpaths, MAX_UI_IMPORTS)),
      "symbols": Json::array(cap_strings(imp_syms, MAX_UI_IMPORTS)),
      "symbols_total": Json::number(imp_syms.length().to_double()),
    }),
    "dwarf": build_dwarf_json(dwarf_res),
  })
}

///|
fn inspect_pe(f : @pe.File, file_size : Int32) -> Json {
  let h = f.header
  let (bits, kind, image_base, entry_str) = match f.optional_header {
    Some(oh) =>
      (
        if oh.is_pe64 {
          64
        } else {
          32
        },
        if oh.is_pe64 {
          "PE32+ Executable / DLL"
        } else {
          "PE32 Executable / DLL"
        },
        oh.image_base,
        hex_u64(oh.image_base + oh.address_of_entry_point.to_uint64()),
      )
    None => (32, "COFF Object (.obj)", 0UL, "—")
  }
  let sections_json : Array[Json] = []
  for s in f.sections {
    let sz = if s.virtual_size > 0U {
      s.virtual_size.to_uint64()
    } else {
      s.size.to_uint64()
    }
    let compressed = s.name.has_prefix(".zdebug_")
    sections_json.push(
      Json::object({
        "name": Json::string(s.name),
        "segment": Json::string(""),
        "addr": Json::string(
          hex_u64(image_base + s.virtual_address.to_uint64()),
        ),
        "offset": Json::string(hex_u64(s.offset.to_uint64())),
        "size": Json::number(sz.to_double()),
        "flags": Json::string(pe_sec_flags(s.characteristics)),
        "compressed": Json::boolean(compressed),
      }),
    )
  }
  let syms_json : Array[Json] = []
  let mut sym_total = 0
  for sym in f.symbols {
    if sym.name.is_empty() {
      continue
    }
    sym_total += 1
    if syms_json.length() < MAX_UI_SYMBOLS {
      let mut addr = sym.value.to_uint64()
      let sec_idx = sym.section_number.to_int()
      if sec_idx > 0 && sec_idx <= f.sections.length() {
        addr = image_base +
          f.sections[sec_idx - 1].virtual_address.to_uint64() +
          addr
      }
      let kind_s = match sym.storage_class {
        b'\x02' => "EXTERNAL"
        b'\x03' => "STATIC"
        b'\x67' => "FILE"
        _ => "CLASS(\{sym.storage_class.to_int()})"
      }
      syms_json.push(
        Json::object({
          "name": Json::string(sym.name),
          "addr": Json::string(hex_u64(addr)),
          "size": Json::number(0.0),
          "kind": Json::string(kind_s),
        }),
      )
    }
  }
  let libs = f.imported_libraries() catch { _ => [] }
  let imp_syms = f.imported_symbols() catch { _ => [] }
  let dwarf_res : Result[@dwarf.Data, String] = Ok(f.dwarf()) catch {
    err => Err(err.to_string())
  }
  Json::object({
    "ok": Json::boolean(true),
    "format": Json::string("PE/COFF"),
    "file_size": Json::number(file_size.to_double()),
    "header": Json::object({
      "arch": Json::string(pe_machine_name(h.machine)),
      "bits": Json::number(bits.to_double()),
      "endian": Json::string("Little-Endian"),
      "kind": Json::string(kind),
      "entry": Json::string(entry_str),
      "extra": Json::array([
        Json::array([
          Json::string("Image Base"),
          Json::string(hex_u64(image_base)),
        ]),
        Json::array([
          Json::string("Sections"),
          Json::string(f.sections.length().to_string()),
        ]),
      ]),
    }),
    "fat_arches": Json::array([]),
    "active_slice": Json::number(-1.0),
    "sections": Json::array(sections_json),
    "symbols": Json::array(syms_json),
    "symbols_total": Json::number(sym_total.to_double()),
    "imports": Json::object({
      "libraries": Json::array(cap_strings(libs, MAX_UI_IMPORTS)),
      "rpaths": Json::array([]),
      "symbols": Json::array(cap_strings(imp_syms, MAX_UI_IMPORTS)),
      "symbols_total": Json::number(imp_syms.length().to_double()),
    }),
    "dwarf": build_dwarf_json(dwarf_res),
  })
}

///|
fn inspect_with_slice(data : Bytes, slice_index : Int32) -> String {
  let obj = @objfile.parse(data) catch {
    err =>
      return Json::object({
        "ok": Json::boolean(false),
        "error": Json::string(err.to_string()),
      }).stringify()
  }
  let report = match obj {
    Elf(f) => inspect_elf(f, data.length())
    MachO(f) => inspect_macho(f, data.length(), [], -1)
    MachOFat(fat) => {
      let fat_json : Array[Json] = []
      for i = 0; i < fat.arches.length(); i = i + 1 {
        let a = fat.arches[i]
        fat_json.push(
          Json::object({
            "index": Json::number(i.to_double()),
            "cpu": Json::string(macho_cpu_name(a.cpu)),
            "offset": Json::string(hex_u64(a.offset.to_uint64())),
            "size": Json::number(a.size.to_double()),
          }),
        )
      }
      if fat.arches.is_empty() {
        return Json::object({
          "ok": Json::boolean(false),
          "error": Json::string("Mach-O fat binary contains no slices"),
        }).stringify()
      }
      let idx = if slice_index >= 0 && slice_index < fat.arches.length() {
        slice_index
      } else {
        0
      }
      inspect_macho(fat.arches[idx].file, data.length(), fat_json, idx)
    }
    Pe(f) => inspect_pe(f, data.length())
  }
  report.stringify()
}

///|
/// Parse any ELF, Mach-O, Mach-O Universal/Fat, or PE/COFF binary and return a
/// structured JSON inspection report.
#export_name("inspect_binary")
pub fn inspect_binary(data : Bytes) -> String {
  inspect_with_slice(data, 0)
}

///|
/// Parse a binary and inspect a specific architecture slice of a Mach-O
/// Universal/Fat binary.
#export_name("inspect_fat_slice")
pub fn inspect_fat_slice(data : Bytes, index : Int32) -> String {
  inspect_with_slice(data, index)
}

///|
fn ranges_contain(ranges : Array[(UInt64, UInt64)], pc : UInt64) -> Bool {
  for r in ranges {
    if pc >= r.0 && pc < r.1 {
      return true
    }
  }
  false
}

///|
fn find_dwarf_function(
  d : @dwarf.Data,
  cu : @dwarf.Entry,
  pc : UInt64,
) -> String {
  let r = d.reader()
  r.seek(cu.offset) catch {
    _ => return ""
  }
  ignore(r.next() catch { _ => return "" })
  let mut depth = if cu.children { 1 } else { 0 }
  let mut best = ""
  while depth > 0 {
    let e_opt = r.next() catch { _ => break }
    match e_opt {
      None => break
      Some(e) => {
        if e.tag == 0U {
          depth -= 1
          continue
        }
        if e.children {
          depth += 1
        }
        if e.tag == @dwarf.TAG_SUBPROGRAM ||
          e.tag == @dwarf.TAG_INLINED_SUBROUTINE {
          let rs = d.ranges(e) catch { _ => [] }
          if ranges_contain(rs, pc) {
            let name = entry_str_attr(e, @dwarf.ATTR_NAME)
            let linkage = entry_str_attr(e, @dwarf.ATTR_LINKAGE_NAME)
            let picked = if !name.is_empty() { name } else { linkage }
            if !picked.is_empty() {
              best = picked
            }
          }
        }
      }
    }
  }
  best
}

///|
fn find_nearest_symbol(
  syms : Array[@objfile.SymbolSummary],
  pc : UInt64,
) -> (String, UInt64)? {
  let mut best_name = ""
  let mut best_off = 0xFFFF_FFFF_FFFF_FFFFUL
  let mut found = false
  for s in syms {
    if s.name.is_empty() || s.addr > pc {
      continue
    }
    let diff = pc - s.addr
    if !found || diff < best_off {
      found = true
      best_name = s.name
      best_off = diff
    }
  }
  if found {
    Some((best_name, best_off))
  } else {
    None
  }
}

///|
/// Symbolize one or more whitespace/comma-separated hex PC addresses against a
/// binary using DWARF line tables, DIE ranges, and nearest symbol fallback.
#export_name("symbolize_pc")
pub fn symbolize_pc(
  data : Bytes,
  pcs_text : String,
  slice_index : Int32,
) -> String {
  let obj = @objfile.parse(data) catch {
    err =>
      return Json::object({
        "ok": Json::boolean(false),
        "error": Json::string(err.to_string()),
      }).stringify()
  }
  let target : @objfile.ObjectFile = match obj {
    MachOFat(fat) =>
      if fat.arches.is_empty() {
        return Json::object({
          "ok": Json::boolean(false),
          "error": Json::string("Mach-O fat binary contains no slices"),
        }).stringify()
      } else {
        let idx = if slice_index >= 0 && slice_index < fat.arches.length() {
          slice_index
        } else {
          0
        }
        MachO(fat.arches[idx].file)
      }
    other => other
  }
  let syms = target.symbols() catch { _ => [] }
  let dwarf_opt : @dwarf.Data? = Some(target.dwarf()) catch { _ => None }
  let tokens = split_pc_tokens(pcs_text)
  let results : Array[Json] = []
  for tok in tokens {
    match parse_pc_token(tok) {
      None =>
        results.push(
          Json::object({
            "input": Json::string(tok),
            "error": Json::string("invalid hex address"),
          }),
        )
      Some(pc) => {
        let mut func_name = ""
        let mut file_name = ""
        let mut line_no = 0
        let mut col_no = 0
        let mut cu_name = ""
        let mut matched_dwarf = false
        match dwarf_opt {
          Some(d) => {
            let r = d.reader()
            let cu_opt : @dwarf.Entry? = Some(r.seek_pc(pc)) catch { _ => None }
            match cu_opt {
              Some(cu) => {
                cu_name = entry_str_attr(cu, @dwarf.ATTR_NAME)
                func_name = find_dwarf_function(d, cu, pc)
                let lr_opt = d.line_reader(cu) catch { _ => None }
                match lr_opt {
                  Some(lr) => {
                    let le_opt : @dwarf.LineEntry? = Some(lr.seek_pc(pc)) catch {
                      _ => None
                    }
                    match le_opt {
                      Some(le) => {
                        matched_dwarf = true
                        line_no = le.line
                        col_no = le.column
                        match le.file {
                          Some(lf) => file_name = lf.name
                          None => ()
                        }
                      }
                      None => ()
                    }
                  }
                  None => ()
                }
              }
              None => ()
            }
          }
          None => ()
        }
        let (near_name, near_off) = match find_nearest_symbol(syms, pc) {
          Some((n, off)) => (n, hex_u64(off))
          None => ("", "")
        }
        results.push(
          Json::object({
            "input": Json::string(tok),
            "pc": Json::string(hex_u64(pc)),
            "matched_dwarf": Json::boolean(matched_dwarf),
            "function": Json::string(func_name),
            "file": Json::string(file_name),
            "line": Json::number(line_no.to_double()),
            "column": Json::number(col_no.to_double()),
            "compile_unit": Json::string(cu_name),
            "nearest_symbol": Json::string(near_name),
            "symbol_offset": Json::string(near_off),
          }),
        )
      }
    }
  }
  Json::object({ "ok": Json::boolean(true), "results": Json::array(results) }).stringify()
}
