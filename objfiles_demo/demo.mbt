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
const MAX_UI_SECTIONS : Int32 = 2000

///|
const MAX_UI_SYMBOLS : Int32 = 4000

///|
const MAX_UI_IMPORTS : Int32 = 2000

///|
const MAX_UI_UNITS : Int32 = 128

///|
const MAX_UI_DIES : Int32 = 400

///|
const MAX_UI_DIE_ATTRS : Int32 = 32

///|
const MAX_UI_DIE_SCANS : Int32 = 20000

///|
const MAX_UI_CU_FILES : Int32 = 64

///|
const MAX_UI_LINE_ENTRIES : Int32 = 50000

///|
const MAX_UI_STR_LEN : Int32 = 512

///|
const MAX_UI_JSON_STR_BYTES : Int32 = 4 * 1024 * 1024

///|
const MAX_PC_TOKENS : Int32 = 64

///|
const MAX_FUNC_SCAN_DIES : Int32 = 50000

///|
fn hex_u64(v : UInt64) -> String {
  "0x" + v.to_string(radix=16)
}

///|
fn truncate_ui_str(s : String, budget : Ref[Int32]) -> String {
  if budget.val <= 0 {
    return "…"
  }
  let mut out = if s.length() > MAX_UI_STR_LEN {
    s[:MAX_UI_STR_LEN].to_owned() + "…"
  } else {
    s
  }
  if out.length() > budget.val {
    out = out[:budget.val].to_owned() + "…"
    budget.val = 0
  } else {
    budget.val -= out.length()
  }
  out
}

///|
fn parse_pc_token(raw : String) -> UInt64? {
  let s = raw.trim()
  if s.is_empty() {
    return None
  }
  let body = if s.has_prefix("0x") || s.has_prefix("0X") { s[2:] } else { s }
  if body.is_empty() || body.length() > 32 {
    return None
  }
  let mut acc = 0UL
  let mut hex_digits = 0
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
    hex_digits += 1
    if hex_digits > 16 {
      return None
    }
    acc = (acc << 4) | d.to_uint64()
  }
  if hex_digits == 0 {
    None
  } else {
    Some(acc)
  }
}

///|
fn split_pc_tokens(input : String) -> (Array[String], Bool) {
  let out : Array[String] = []
  let cur = StringBuilder()
  let mut truncated = false
  for c in input {
    if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == ';' {
      let tok = cur.to_string()
      if !tok.is_empty() {
        if out.length() >= MAX_PC_TOKENS {
          truncated = true
          cur.reset()
          break
        }
        out.push(tok)
        cur.reset()
      }
    } else {
      cur.write_char(c)
    }
  }
  if !truncated {
    let tail = cur.to_string()
    if !tail.is_empty() {
      if out.length() >= MAX_PC_TOKENS {
        truncated = true
      } else {
        out.push(tail)
      }
    }
  }
  (out, truncated)
}

///|
fn elf_machine_name(m : UInt16) -> String {
  match m {
    @elf.EM_X86_64 => "x86_64 (AMD64)"
    @elf.EM_AARCH64 => "ARM64 (AArch64)"
    @elf.EM_386 => "x86 (i386)"
    @elf.EM_ARM => "ARM"
    @elf.EM_RISCV => "RISC-V"
    @elf.EM_PPC64 => "PowerPC 64"
    @elf.EM_PPC => "PowerPC"
    @elf.EM_MIPS => "MIPS"
    @elf.EM_LOONGARCH => "LoongArch"
    @elf.EM_S390 => "s390x"
    @elf.EM_SPARCV9 => "SPARC v9"
    _ => "Machine(\{m})"
  }
}

///|
fn elf_type_name(t : UInt16) -> String {
  match t {
    @elf.ET_REL => "Relocatable (.o)"
    @elf.ET_EXEC => "Executable"
    @elf.ET_DYN => "Shared Object / PIE"
    @elf.ET_CORE => "Core Dump"
    _ => "Type(\{t})"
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
    @elf.STB_LOCAL => "LOCAL"
    @elf.STB_GLOBAL => "GLOBAL"
    @elf.STB_WEAK => "WEAK"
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
  match cpu {
    @macho.CPU_AMD64 => "x86_64 (AMD64)"
    @macho.CPU_ARM64 => "ARM64 (Apple Silicon)"
    @macho.CPU_386 => "x86 (i386)"
    @macho.CPU_ARM => "ARM"
    @macho.CPU_PPC64 => "PowerPC 64"
    @macho.CPU_PPC => "PowerPC"
    _ => "CPU(\{hex_u64(cpu.to_uint64())})"
  }
}

///|
fn macho_type_name(t : UInt32) -> String {
  match t {
    @macho.TYPE_OBJ => "Relocatable (.o)"
    @macho.TYPE_EXEC => "Executable"
    @macho.TYPE_DYLIB => "Dynamic Library (.dylib)"
    @macho.TYPE_BUNDLE => "Bundle"
    _ => "Type(\{t})"
  }
}

///|
fn macho_sym_kind(sym_type : Byte) -> String {
  let t = sym_type.to_int()
  if (t & 0xE0) != 0 {
    "STAB"
  } else if (t & 0x0E) == 0 {
    if (t & 0x01) != 0 {
      "UNDEF EXT"
    } else {
      "UNDEF"
    }
  } else if (t & 0x01) != 0 {
    "EXT"
  } else {
    "LOCAL"
  }
}

///|
fn pe_machine_name(m : UInt16) -> String {
  match m {
    @pe.IMAGE_FILE_MACHINE_AMD64 => "x86_64 (AMD64)"
    @pe.IMAGE_FILE_MACHINE_I386 => "x86 (i386)"
    @pe.IMAGE_FILE_MACHINE_ARM64 => "ARM64"
    @pe.IMAGE_FILE_MACHINE_ARMNT => "ARM Thumb-2"
    @pe.IMAGE_FILE_MACHINE_RISCV64 => "RISC-V 64"
    @pe.IMAGE_FILE_MACHINE_RISCV32 => "RISC-V 32"
    @pe.IMAGE_FILE_MACHINE_RISCV128 => "RISC-V 128"
    _ => "Machine(\{hex_u64(m.to_uint64())})"
  }
}

///|
fn coff_machine_bits(m : UInt16) -> Int32 {
  match m {
    @pe.IMAGE_FILE_MACHINE_AMD64
    | @pe.IMAGE_FILE_MACHINE_ARM64
    | @pe.IMAGE_FILE_MACHINE_RISCV64 => 64
    @pe.IMAGE_FILE_MACHINE_RISCV128 => 128
    _ => 32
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
    if !sb.is_empty() {
      sb.write_char(' ')
    }
    sb.write_string("CODE")
  }
  sb.to_string()
}

///|
fn dwarf_value_string(v : @dwarf.Value, budget : Ref[Int32]) -> String {
  match v {
    Addr(a) => hex_u64(a)
    Bool(b) => if b { "true" } else { "false" }
    Bytes(bs) => "<\{bs.length()} bytes>"
    Int(i) => i.to_string()
    UInt(u) => hex_u64(u)
    Str(s) => truncate_ui_str(s, budget)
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
fn is_unit_root_tag(tag : UInt32) -> Bool {
  tag == @dwarf.TAG_COMPILE_UNIT ||
  tag == @dwarf.TAG_PARTIAL_UNIT ||
  tag == @dwarf.TAG_SKELETON_UNIT ||
  tag == @dwarf.TAG_TYPE_UNIT
}

///|
fn build_dwarf_json(
  res : Result[@dwarf.Data, String],
  str_budget : Ref[Int32],
) -> Json {
  match res {
    Err(msg) =>
      Json::object({
        "available": Json::boolean(false),
        "error": Json::string(truncate_ui_str(msg, str_budget)),
        "partial_error": Json::string(""),
        "unit_count": Json::number(0.0),
        "units_total": Json::number(0.0),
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
      let stmt_cache : Map[Int64, (Array[String], Int32, Int32)] = Map([])
      let mut dies_truncated = false
      let mut partial_error = ""
      let mut total_die_scans = 0
      let mut total_line_rows = 0
      let r = d.reader()
      let mut depth = 0
      while total_die_scans < MAX_UI_DIE_SCANS {
        let entry_opt = r.next() catch {
          err => {
            partial_error = truncate_ui_str(err.to_string(), str_budget)
            break
          }
        }
        match entry_opt {
          None => break
          Some(e) => {
            total_die_scans += 1
            if e.tag == 0U {
              if depth > 0 {
                depth -= 1
              }
              continue
            }
            let is_unit = is_unit_root_tag(e.tag)
            let cur_depth = if is_unit { 0 } else { depth }
            depth = if e.children { cur_depth + 1 } else { cur_depth }
            let want_die = dies_json.length() < MAX_UI_DIES
            let mut cached_ranges : Array[(UInt64, UInt64)]? = None
            if want_die {
              let attrs : Array[Json] = []
              let attr_limit = if e.fields.length() > MAX_UI_DIE_ATTRS {
                MAX_UI_DIE_ATTRS
              } else {
                e.fields.length()
              }
              for fi = 0; fi < attr_limit; fi = fi + 1 {
                let f = e.fields[fi]
                attrs.push(
                  Json::array([
                    Json::string(@dwarf.attr_name(f.attr)),
                    Json::string(dwarf_value_string(f.val, str_budget)),
                  ]),
                )
              }
              let name = truncate_ui_str(
                entry_str_attr(e, @dwarf.ATTR_NAME),
                str_budget,
              )
              let ranges_for_die = if e.tag == @dwarf.TAG_SUBPROGRAM ||
                e.tag == @dwarf.TAG_INLINED_SUBROUTINE ||
                is_unit {
                let rs = d.ranges(e) catch { _ => [] }
                if is_unit {
                  cached_ranges = Some(rs)
                }
                rs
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
            if is_unit &&
              e.tag != @dwarf.TAG_TYPE_UNIT &&
              units_json.length() < MAX_UI_UNITS {
              let ranges = match cached_ranges {
                Some(rs) => rs
                None => d.ranges(e) catch { _ => [] }
              }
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
              let stmt_key : Int64? = match e.val(@dwarf.ATTR_STMT_LIST) {
                Some(Int(off)) => Some(off)
                Some(UInt(off)) => Some(off.reinterpret_as_int64())
                _ => None
              }
              let (files_list, files_total, line_count) = match stmt_key {
                Some(k) if stmt_cache.get(k) is Some(cached) => cached
                _ => {
                  let files_acc : Array[String] = []
                  let mut f_total = 0
                  let mut l_count = 0
                  if total_line_rows < MAX_UI_LINE_ENTRIES {
                    let lr_opt = d.line_reader(e) catch { _ => None }
                    match lr_opt {
                      Some(lr) => {
                        for fopt in lr.files() {
                          match fopt {
                            Some(lf) =>
                              if !lf.name.is_empty() {
                                f_total += 1
                                if files_acc.length() < MAX_UI_CU_FILES {
                                  files_acc.push(
                                    truncate_ui_str(lf.name, str_budget),
                                  )
                                }
                              }
                            None => ()
                          }
                        }
                        while total_line_rows < MAX_UI_LINE_ENTRIES {
                          let le_opt = lr.next() catch { _ => break }
                          match le_opt {
                            None => break
                            Some(le) => {
                              l_count += 1
                              total_line_rows += 1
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
                  }
                  let entry = (files_acc, f_total, l_count)
                  match stmt_key {
                    Some(k) => stmt_cache.set(k, entry)
                    None => ()
                  }
                  entry
                }
              }
              let files_json : Array[Json] = []
              for f in files_list {
                files_json.push(Json::string(f))
              }
              units_json.push(
                Json::object({
                  "offset": Json::string(hex_u64(e.offset)),
                  "name": Json::string(
                    truncate_ui_str(
                      entry_str_attr(e, @dwarf.ATTR_NAME),
                      str_budget,
                    ),
                  ),
                  "comp_dir": Json::string(
                    truncate_ui_str(
                      entry_str_attr(e, @dwarf.ATTR_COMP_DIR),
                      str_budget,
                    ),
                  ),
                  "producer": Json::string(
                    truncate_ui_str(
                      entry_str_attr(e, @dwarf.ATTR_PRODUCER),
                      str_budget,
                    ),
                  ),
                  "ranges": Json::array(ranges_json),
                  "files": Json::array(files_json),
                  "files_total": Json::number(files_total.to_double()),
                  "line_count": Json::number(line_count.to_double()),
                }),
              )
            }
            // Once DIE cap is reached, fast-skip unit children (O(1) on unit roots).
            if dies_truncated && is_unit && e.children {
              if units_json.length() >= MAX_UI_UNITS {
                break
              }
              r.skip_children() catch {
                err => {
                  partial_error = truncate_ui_str(err.to_string(), str_budget)
                  break
                }
              }
              depth = cur_depth
            }
          }
        }
      }
      if total_die_scans >= MAX_UI_DIE_SCANS {
        dies_truncated = true
      }
      let sample_pcs_json : Array[Json] = []
      for pc in sample_pcs {
        sample_pcs_json.push(Json::string(pc))
      }
      Json::object({
        "available": Json::boolean(true),
        "error": Json::string(""),
        "partial_error": Json::string(partial_error),
        "unit_count": Json::number(d.unit_count().to_double()),
        "units_total": Json::number(d.unit_count().to_double()),
        "units": Json::array(units_json),
        "dies": Json::array(dies_json),
        "dies_truncated": Json::boolean(dies_truncated),
        "sample_pcs": Json::array(sample_pcs_json),
      })
    }
  }
}

///|
fn cap_strings(
  arr : Array[String],
  limit : Int32,
  budget : Ref[Int32],
) -> Array[Json] {
  let out : Array[Json] = []
  let n = if arr.length() > limit { limit } else { arr.length() }
  for i = 0; i < n; i = i + 1 {
    out.push(Json::string(truncate_ui_str(arr[i], budget)))
  }
  out
}

///|
priv struct CandidateSym {
  name : String
  addr : UInt64
  size : UInt64
  priority : Int32
}

///|
priv struct CachedBinary {
  bytes : Bytes
  slice_index : Int32
  dwarf : @dwarf.Data?
  candidates : Array[CandidateSym]
}

///|
let last_cached : Ref[CachedBinary?] = { val: None, }

///|
fn elf_symbols_with_fallback(f : @elf.File) -> Array[@elf.Symbol] {
  let s = f.symbols() catch { _ => [] }
  if s.is_empty() {
    f.dynamic_symbols() catch {
      _ => []
    }
  } else {
    s
  }
}

///|
fn elf_candidates(syms : Array[@elf.Symbol]) -> Array[CandidateSym] {
  let out : Array[CandidateSym] = []
  for sym in syms {
    if sym.name.is_empty() ||
      sym.section == @elf.SHN_UNDEF ||
      sym.section >= @elf.SHN_LORESERVE {
      continue
    }
    let stype = @elf.st_type(sym.info)
    if stype == b'\x03' || stype == b'\x04' {
      // Skip STT_SECTION and STT_FILE metadata symbols
      continue
    }
    let bind = @elf.st_bind(sym.info)
    let mut prio = if stype == b'\x02' {
      4 // STT_FUNC
    } else if stype == b'\x01' {
      2 // STT_OBJECT
    } else {
      1
    }
    if bind == @elf.STB_GLOBAL || bind == @elf.STB_WEAK {
      prio += 2
    }
    if sym.size > 0UL {
      prio += 1
    }
    out.push({
      name: sym.name,
      addr: sym.value,
      size: sym.size,
      priority: prio,
    })
  }
  out
}

///|
fn macho_candidates(f : @macho.File) -> Array[CandidateSym] {
  let out : Array[CandidateSym] = []
  match f.symtab {
    None => ()
    Some(st) =>
      for sym in st.syms {
        if sym.name.is_empty() {
          continue
        }
        let t = sym.sym_type.to_int()
        // Exclude N_STAB (0xE0) debug symbols and N_UNDF (0x0E == 0) undefined imports
        if (t & 0xE0) != 0 || (t & 0x0E) == 0 {
          continue
        }
        let prio = if (t & 0x01) != 0 { 3 } else { 1 }
        out.push({ name: sym.name, addr: sym.value, size: 0UL, priority: prio, })
      }
  }
  out
}

///|
fn pe_candidates(f : @pe.File) -> Array[CandidateSym] {
  let out : Array[CandidateSym] = []
  let image_base = match f.optional_header {
    Some(oh) => oh.image_base
    None => 0UL
  }
  for sym in f.symbols {
    if sym.name.is_empty() ||
      sym.section_number <= 0 ||
      sym.storage_class == b'\x67' {
      // Skip undefined/absolute/debug symbols and IMAGE_SYM_CLASS_FILE
      continue
    }
    let sec_idx = sym.section_number.to_int()
    if sec_idx > f.sections.length() {
      continue
    }
    let addr = image_base +
      f.sections[sec_idx - 1].virtual_address.to_uint64() +
      sym.value.to_uint64()
    let prio = if sym.storage_class == b'\x02' {
      3 // EXTERNAL
    } else if sym.storage_class == b'\x03' {
      2 // STATIC
    } else {
      1
    }
    out.push({ name: sym.name, addr, size: 0UL, priority: prio, })
  }
  out
}

///|
fn elf_has_dwarf(f : @elf.File) -> Bool {
  for s in f.sections {
    if s.name == ".debug_info" || s.name == ".zdebug_info" {
      return true
    }
  }
  false
}

///|
fn macho_has_dwarf(f : @macho.File) -> Bool {
  for s in f.sections {
    if s.name == "__debug_info" || s.name == "__zdebug_info" {
      return true
    }
  }
  false
}

///|
fn pe_has_dwarf(f : @pe.File) -> Bool {
  for s in f.sections {
    if s.name == ".debug_info" || s.name == ".zdebug_info" {
      return true
    }
  }
  false
}

///|
fn inspect_elf(
  raw_bytes : Bytes,
  f : @elf.File,
  str_budget : Ref[Int32],
) -> Json {
  let h = f.header
  let sections_json : Array[Json] = []
  let mut sections_total = 0
  for s in f.sections {
    if s.name.is_empty() && s.size == 0UL {
      continue
    }
    sections_total += 1
    if sections_json.length() < MAX_UI_SECTIONS {
      let compressed = (s.flags & @elf.SHF_COMPRESSED) != 0UL ||
        s.name.has_prefix(".zdebug_")
      sections_json.push(
        Json::object({
          "name": Json::string(truncate_ui_str(s.name, str_budget)),
          "segment": Json::string(""),
          "addr": Json::string(hex_u64(s.addr)),
          "offset": Json::string(hex_u64(s.offset)),
          "size": Json::number(s.size.to_double()),
          "flags": Json::string(elf_sec_flags(s.flags)),
          "compressed": Json::boolean(compressed),
        }),
      )
    }
  }
  let syms = elf_symbols_with_fallback(f)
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
          "name": Json::string(truncate_ui_str(sym.name, str_budget)),
          "addr": Json::string(hex_u64(sym.value)),
          "size": Json::number(sym.size.to_double()),
          "kind": Json::string(elf_sym_kind(sym.info)),
        }),
      )
    }
  }
  let libs = f.imported_libraries() catch { _ => [] }
  let runpaths = f.dyn_string(@elf.DT_RUNPATH) catch { _ => [] }
  let dt_rpaths = f.dyn_string(@elf.DT_RPATH) catch { _ => [] }
  let rpaths : Array[String] = []
  let seen_rp : Map[String, Bool] = Map([])
  for rp in runpaths {
    if seen_rp.get(rp) is None {
      seen_rp.set(rp, true)
      rpaths.push(rp)
    }
  }
  for rp in dt_rpaths {
    if seen_rp.get(rp) is None {
      seen_rp.set(rp, true)
      rpaths.push(rp)
    }
  }
  let imp_syms = f.imported_symbols() catch { _ => [] }
  let dwarf_res : Result[@dwarf.Data, String] = if !elf_has_dwarf(f) {
    Err("no DWARF debug info")
  } else {
    Ok(f.dwarf()) catch {
      err => Err(err.to_string())
    }
  }
  let dwarf_opt = match dwarf_res {
    Ok(d) => Some(d)
    Err(_) => None
  }
  last_cached.val = Some({
    bytes: raw_bytes,
    slice_index: 0,
    dwarf: dwarf_opt,
    candidates: elf_candidates(syms),
  })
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
    "file_size": Json::number(raw_bytes.length().to_double()),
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
    "sections_total": Json::number(sections_total.to_double()),
    "symbols": Json::array(syms_json),
    "symbols_total": Json::number(sym_total.to_double()),
    "imports": Json::object({
      "libraries": Json::array(cap_strings(libs, MAX_UI_IMPORTS, str_budget)),
      "rpaths": Json::array(cap_strings(rpaths, MAX_UI_IMPORTS, str_budget)),
      "symbols": Json::array(cap_strings(imp_syms, MAX_UI_IMPORTS, str_budget)),
      "symbols_total": Json::number(imp_syms.length().to_double()),
    }),
    "dwarf": build_dwarf_json(dwarf_res, str_budget),
  })
}

///|
fn inspect_macho(
  raw_bytes : Bytes,
  f : @macho.File,
  fat_arches : Array[Json],
  active_slice : Int32,
  str_budget : Ref[Int32],
) -> Json {
  let h = f.header
  let sections_json : Array[Json] = []
  let sections_total = f.sections.length()
  for s in f.sections {
    if sections_json.length() < MAX_UI_SECTIONS {
      let compressed = s.name.has_prefix("__zdebug_")
      sections_json.push(
        Json::object({
          "name": Json::string(truncate_ui_str(s.name, str_budget)),
          "segment": Json::string(truncate_ui_str(s.seg, str_budget)),
          "addr": Json::string(hex_u64(s.addr)),
          "offset": Json::string(hex_u64(s.offset.to_uint64())),
          "size": Json::number(s.size.to_double()),
          "flags": Json::string(hex_u64(s.flags.to_uint64())),
          "compressed": Json::boolean(compressed),
        }),
      )
    }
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
          syms_json.push(
            Json::object({
              "name": Json::string(truncate_ui_str(sym.name, str_budget)),
              "addr": Json::string(hex_u64(sym.value)),
              "size": Json::number(0.0),
              "kind": Json::string(macho_sym_kind(sym.sym_type)),
            }),
          )
        }
      }
    None => ()
  }
  let libs = f.imported_libraries()
  let imp_syms = f.imported_symbols() catch { _ => [] }
  let dwarf_res : Result[@dwarf.Data, String] = if !macho_has_dwarf(f) {
    Err("no DWARF debug info")
  } else {
    Ok(f.dwarf()) catch {
      err => Err(err.to_string())
    }
  }
  let dwarf_opt = match dwarf_res {
    Ok(d) => Some(d)
    Err(_) => None
  }
  let cache_slice = if active_slice < 0 { 0 } else { active_slice }
  last_cached.val = Some({
    bytes: raw_bytes,
    slice_index: cache_slice,
    dwarf: dwarf_opt,
    candidates: macho_candidates(f),
  })
  let bits = if h.magic == @macho.MAGIC_64 { 64 } else { 32 }
  let endian = if f.big_endian { "Big-Endian" } else { "Little-Endian" }
  let fmt = if fat_arches.length() > 0 { "Mach-O Fat" } else { "Mach-O" }
  Json::object({
    "ok": Json::boolean(true),
    "format": Json::string(fmt),
    "file_size": Json::number(raw_bytes.length().to_double()),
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
    "sections_total": Json::number(sections_total.to_double()),
    "symbols": Json::array(syms_json),
    "symbols_total": Json::number(sym_total.to_double()),
    "imports": Json::object({
      "libraries": Json::array(cap_strings(libs, MAX_UI_IMPORTS, str_budget)),
      "rpaths": Json::array(cap_strings(f.rpaths, MAX_UI_IMPORTS, str_budget)),
      "symbols": Json::array(cap_strings(imp_syms, MAX_UI_IMPORTS, str_budget)),
      "symbols_total": Json::number(imp_syms.length().to_double()),
    }),
    "dwarf": build_dwarf_json(dwarf_res, str_budget),
  })
}

///|
fn inspect_pe(raw_bytes : Bytes, f : @pe.File, str_budget : Ref[Int32]) -> Json {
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
        if oh.address_of_entry_point == 0U {
          "—"
        } else {
          hex_u64(oh.image_base + oh.address_of_entry_point.to_uint64())
        },
      )
    None => (coff_machine_bits(h.machine), "COFF Object (.obj)", 0UL, "—")
  }
  let sections_json : Array[Json] = []
  let sections_total = f.sections.length()
  for s in f.sections {
    if sections_json.length() < MAX_UI_SECTIONS {
      let sz = if s.virtual_size > 0U {
        s.virtual_size.to_uint64()
      } else {
        s.size.to_uint64()
      }
      let compressed = s.name.has_prefix(".zdebug_")
      sections_json.push(
        Json::object({
          "name": Json::string(truncate_ui_str(s.name, str_budget)),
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
          "name": Json::string(truncate_ui_str(sym.name, str_budget)),
          "addr": Json::string(hex_u64(addr)),
          "size": Json::number(0.0),
          "kind": Json::string(kind_s),
        }),
      )
    }
  }
  let libs = f.imported_libraries() catch { _ => [] }
  let imp_syms = f.imported_symbols() catch { _ => [] }
  let dwarf_res : Result[@dwarf.Data, String] = if !pe_has_dwarf(f) {
    Err("no DWARF debug info")
  } else {
    Ok(f.dwarf()) catch {
      err => Err(err.to_string())
    }
  }
  let dwarf_opt = match dwarf_res {
    Ok(d) => Some(d)
    Err(_) => None
  }
  last_cached.val = Some({
    bytes: raw_bytes,
    slice_index: 0,
    dwarf: dwarf_opt,
    candidates: pe_candidates(f),
  })
  Json::object({
    "ok": Json::boolean(true),
    "format": Json::string("PE/COFF"),
    "file_size": Json::number(raw_bytes.length().to_double()),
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
    "sections_total": Json::number(sections_total.to_double()),
    "symbols": Json::array(syms_json),
    "symbols_total": Json::number(sym_total.to_double()),
    "imports": Json::object({
      "libraries": Json::array(cap_strings(libs, MAX_UI_IMPORTS, str_budget)),
      "rpaths": Json::array([]),
      "symbols": Json::array(cap_strings(imp_syms, MAX_UI_IMPORTS, str_budget)),
      "symbols_total": Json::number(imp_syms.length().to_double()),
    }),
    "dwarf": build_dwarf_json(dwarf_res, str_budget),
  })
}

///|
fn inspect_with_slice(data : Bytes, slice_index : Int32) -> String {
  let str_budget : Ref[Int32] = { val: MAX_UI_JSON_STR_BYTES, }
  let obj = @objfile.parse(data) catch {
    err =>
      return Json::object({
        "ok": Json::boolean(false),
        "error": Json::string(truncate_ui_str(err.to_string(), str_budget)),
      }).stringify()
  }
  let report = match obj {
    Elf(f) => inspect_elf(data, f, str_budget)
    MachO(f) => inspect_macho(data, f, [], -1, str_budget)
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
      inspect_macho(data, fat.arches[idx].file, fat_json, idx, str_budget)
    }
    Pe(f) => inspect_pe(data, f, str_budget)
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
fn resolve_die_name(d : @dwarf.Data, entry : @dwarf.Entry) -> String {
  let mut cur = entry
  for _hop = 0; _hop < 8; _hop = _hop + 1 {
    let name = entry_str_attr(cur, @dwarf.ATTR_NAME)
    if !name.is_empty() {
      return name
    }
    let linkage = entry_str_attr(cur, @dwarf.ATTR_LINKAGE_NAME)
    if !linkage.is_empty() {
      return linkage
    }
    let next_off : UInt64? = match cur.val(@dwarf.ATTR_ABSTRACT_ORIGIN) {
      Some(Offset(o)) => Some(o)
      _ =>
        match cur.val(@dwarf.ATTR_SPECIFICATION) {
          Some(Offset(o)) => Some(o)
          _ => None
        }
    }
    match next_off {
      None => break
      Some(off) => {
        let r2 = d.reader()
        r2.seek(off) catch {
          _ => break
        }
        match (r2.next() catch { _ => None }) {
          Some(target) => cur = target
          None => break
        }
      }
    }
  }
  ""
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
  let mut scanned = 0
  while depth > 0 && scanned < MAX_FUNC_SCAN_DIES {
    let e_opt = r.next() catch { _ => break }
    match e_opt {
      None => break
      Some(e) => {
        scanned += 1
        if e.tag == 0U {
          depth -= 1
          continue
        }
        if is_unit_root_tag(e.tag) {
          // Malformed unterminated CU: stop before bleeding into next unit.
          break
        }
        if e.children {
          depth += 1
        }
        if e.tag == @dwarf.TAG_SUBPROGRAM ||
          e.tag == @dwarf.TAG_INLINED_SUBROUTINE {
          if (d.contains_pc(e, pc) catch { _ => false }) {
            let picked = resolve_die_name(d, e)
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
fn seek_line_bounded(
  lr : @dwarf.LineReader,
  pc : UInt64,
  max_rows : Int32,
) -> @dwarf.LineEntry? {
  let mut prev : @dwarf.LineEntry? = None
  let mut rows = 0
  while rows < max_rows {
    let cur_opt = lr.next() catch { _ => return None }
    match cur_opt {
      None => return None
      Some(cur) => {
        rows += 1
        match prev {
          Some(p) =>
            if !p.end_sequence && p.address <= pc && pc < cur.address {
              return Some(p)
            }
          None => ()
        }
        if cur.end_sequence {
          prev = None
        } else {
          prev = Some(cur)
        }
      }
    }
  }
  None
}

///|
fn find_nearest_symbol(
  syms : Array[CandidateSym],
  pc : UInt64,
) -> (String, UInt64)? {
  let mut best_name = ""
  let mut best_off = 0xFFFF_FFFF_FFFF_FFFFUL
  let mut best_contains = false
  let mut best_prio = -1
  let mut found = false
  for s in syms {
    if s.addr > pc {
      continue
    }
    let diff = pc - s.addr
    let contains = s.size > 0UL && diff < s.size
    let better = if !found {
      true
    } else if contains != best_contains {
      contains
    } else if diff != best_off {
      diff < best_off
    } else {
      s.priority > best_prio
    }
    if better {
      found = true
      best_name = s.name
      best_off = diff
      best_contains = contains
      best_prio = s.priority
    }
  }
  if found {
    Some((best_name, best_off))
  } else {
    None
  }
}

///|
fn get_or_parse_cached(
  data : Bytes,
  slice_index : Int32,
) -> Result[(@dwarf.Data?, Array[CandidateSym]), String] {
  let norm_slice = if slice_index < 0 { 0 } else { slice_index }
  match last_cached.val {
    Some(c) if c.slice_index == norm_slice && c.bytes == data =>
      return Ok((c.dwarf, c.candidates))
    _ => ()
  }
  let obj = @objfile.parse(data) catch { err => return Err(err.to_string()) }
  let (dwarf_opt, candidates) : (@dwarf.Data?, Array[CandidateSym]) = match
    obj {
    Elf(f) => {
      let syms = elf_symbols_with_fallback(f)
      let d : @dwarf.Data? = if elf_has_dwarf(f) {
        Some(f.dwarf()) catch {
          _ => None
        }
      } else {
        None
      }
      (d, elf_candidates(syms))
    }
    MachO(f) => {
      let d : @dwarf.Data? = if macho_has_dwarf(f) {
        Some(f.dwarf()) catch {
          _ => None
        }
      } else {
        None
      }
      (d, macho_candidates(f))
    }
    MachOFat(fat) =>
      if fat.arches.is_empty() {
        return Err("Mach-O fat binary contains no slices")
      } else {
        let idx = if norm_slice < fat.arches.length() { norm_slice } else { 0 }
        let f = fat.arches[idx].file
        let d : @dwarf.Data? = if macho_has_dwarf(f) {
          Some(f.dwarf()) catch {
            _ => None
          }
        } else {
          None
        }
        (d, macho_candidates(f))
      }
    Pe(f) => {
      let d : @dwarf.Data? = if pe_has_dwarf(f) {
        Some(f.dwarf()) catch {
          _ => None
        }
      } else {
        None
      }
      (d, pe_candidates(f))
    }
  }
  last_cached.val = Some({
    bytes: data,
    slice_index: norm_slice,
    dwarf: dwarf_opt,
    candidates,
  })
  Ok((dwarf_opt, candidates))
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
  let str_budget : Ref[Int32] = { val: MAX_UI_JSON_STR_BYTES, }
  let (dwarf_opt, candidates) = match get_or_parse_cached(data, slice_index) {
    Ok(v) => v
    Err(msg) =>
      return Json::object({
        "ok": Json::boolean(false),
        "error": Json::string(truncate_ui_str(msg, str_budget)),
      }).stringify()
  }
  let (tokens, tokens_truncated) = split_pc_tokens(pcs_text)
  let results : Array[Json] = []
  for tok in tokens {
    match parse_pc_token(tok) {
      None =>
        results.push(
          Json::object({
            "input": Json::string(truncate_ui_str(tok, str_budget)),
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
                  Some(lr) =>
                    match seek_line_bounded(lr, pc, MAX_UI_LINE_ENTRIES) {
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
                  None => ()
                }
              }
              None => ()
            }
          }
          None => ()
        }
        let (near_name, near_off) = match find_nearest_symbol(candidates, pc) {
          Some((n, off)) => (n, hex_u64(off))
          None => ("", "")
        }
        results.push(
          Json::object({
            "input": Json::string(truncate_ui_str(tok, str_budget)),
            "pc": Json::string(hex_u64(pc)),
            "matched_dwarf": Json::boolean(matched_dwarf),
            "function": Json::string(truncate_ui_str(func_name, str_budget)),
            "file": Json::string(truncate_ui_str(file_name, str_budget)),
            "line": Json::number(line_no.to_double()),
            "column": Json::number(col_no.to_double()),
            "compile_unit": Json::string(truncate_ui_str(cu_name, str_budget)),
            "nearest_symbol": Json::string(
              truncate_ui_str(near_name, str_budget),
            ),
            "symbol_offset": Json::string(near_off),
          }),
        )
      }
    }
  }
  Json::object({
    "ok": Json::boolean(true),
    "tokens_truncated": Json::boolean(tokens_truncated),
    "results": Json::array(results),
  }).stringify()
}
