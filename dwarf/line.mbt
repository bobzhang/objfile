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
const MAX_LINE_STRING_BYTES : Int64 = 16L * 1024L * 1024L

///|
/// A source file referenced by a DWARF line table entry.
#derive(Eq, @debug.Debug)
pub(all) struct LineFile {
  name : String
  mtime : UInt64
  length : UInt64
}

///|
/// A row in a DWARF line number table.
#derive(Eq, @debug.Debug)
pub(all) struct LineEntry {
  address : UInt64
  op_index : Int32
  file : LineFile?
  line : Int32
  column : Int32
  is_stmt : Bool
  basic_block : Bool
  prologue_end : Bool
  epilogue_begin : Bool
  isa : Int32
  discriminator : Int32
  end_sequence : Bool
}

///|
/// Saved cursor position within a `LineReader`.
struct LineReaderPos {
  off : UInt64
  num_file_entries : Int32
  state : LineEntry
  file_index : UInt64
}

///|
priv struct LnctForm {
  lnct : UInt32
  form : UInt32
}

///|
/// Stateful decoder for a single compilation unit's DWARF line number program.
struct LineReader {
  mut buf : Buf
  section : Bytes
  str : Bytes
  line_str : Bytes
  mut version : Int32
  mut addrsize : Int32
  mut min_instruction_length : Int32
  mut max_ops_per_instruction : Int32
  mut default_is_stmt : Bool
  mut line_base : Int32
  mut line_range : Int32
  mut opcode_base : Int32
  mut opcode_lengths : Array[Int32]
  mut directories : Array[String]
  file_entries : Array[LineFile?]
  mut num_file_entries : Int32
  mut string_bytes : Int64
  mut program_offset : UInt64
  mut end_offset : UInt64
  mut initial_file_entries : Int32
  mut state : LineEntry
  mut file_index : UInt64
}

///|
fn empty_line_entry(is_stmt : Bool) -> LineEntry {
  {
    address: 0UL,
    op_index: 0,
    file: None,
    line: 1,
    column: 0,
    is_stmt,
    basic_block: false,
    prologue_end: false,
    epilogue_begin: false,
    isa: 0,
    discriminator: 0,
    end_sequence: false,
  }
}

///|
fn known_opcode_length(op : Int32) -> Int32? {
  match op {
    LNS_COPY
    | LNS_NEGATE_STMT
    | LNS_SET_BASIC_BLOCK
    | LNS_CONST_ADD_PC
    | LNS_SET_PROLOGUE_END
    | LNS_SET_EPILOGUE_BEGIN => Some(0)
    LNS_ADVANCE_PC | LNS_ADVANCE_LINE | LNS_SET_FILE | LNS_SET_ISA => Some(1)
    _ => None
  }
}

///|
fn split_drive(path : String) -> (String, String) {
  let n = path.length()
  if n >= 2 && path[1] == ':' {
    let c = path[0]
    if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
      return (path[0:2].to_owned(), path[2:].to_owned())
    }
  }
  if n > 3 &&
    (path[0] == '\\' || path[0] == '/') &&
    (path[1] == '\\' || path[1] == '/') {
    let mut slash1 = -1
    for i = 2; i < n; i = i + 1 {
      if path[i] == '\\' || path[i] == '/' {
        slash1 = i
        break
      }
    }
    if slash1 > 2 {
      let mut slash2 = -1
      for i = slash1 + 1; i < n; i = i + 1 {
        if path[i] == '\\' || path[i] == '/' {
          slash2 = i
          break
        }
      }
      if slash2 > slash1 {
        return (path[0:slash2].to_owned(), path[slash2:].to_owned())
      }
    }
  }
  ("", path)
}

///|
fn path_is_abs(path : String) -> Bool {
  let (_, rest) = split_drive(path)
  rest.length() > 0 && (rest[0] == '/' || rest[0] == '\\')
}

///|
fn posix_clean_join(a : String, b : String) -> String {
  let combined = if a.is_empty() {
    b
  } else if b.is_empty() {
    a
  } else {
    a + "/" + b
  }
  if combined.is_empty() {
    return ""
  }
  let rooted = combined[0] == '/'
  let parts : Array[String] = []
  let mut start = 0
  let n = combined.length()
  for i = 0; i <= n; i = i + 1 {
    if i == n || combined[i] == '/' {
      let seg = combined[start:i].to_owned()
      start = i + 1
      if seg.is_empty() || seg == "." {
        continue
      }
      if seg == ".." {
        if !parts.is_empty() && parts[parts.length() - 1] != ".." {
          ignore(parts.pop())
        } else if !rooted {
          parts.push("..")
        }
      } else {
        parts.push(seg)
      }
    }
  }
  if parts.is_empty() {
    if rooted {
      "/"
    } else {
      "."
    }
  } else {
    let out = StringBuilder(capacity=combined.length())
    if rooted {
      out.write_char('/')
    }
    for idx = 0; idx < parts.length(); idx = idx + 1 {
      if idx > 0 {
        out.write_char('/')
      }
      out.write_string(parts[idx])
    }
    out.to_string()
  }
}

///|
fn ascii_lower(c : UInt16) -> UInt16 {
  if c >= 'A' && c <= 'Z' {
    c + 32
  } else {
    c
  }
}

///|
fn equal_fold_ascii(a : String, b : String) -> Bool {
  if a.length() != b.length() {
    return false
  }
  for i = 0; i < a.length(); i = i + 1 {
    if ascii_lower(a[i]) != ascii_lower(b[i]) {
      return false
    }
  }
  true
}

///|
fn path_join(dirname : String, filename : String) -> String {
  if dirname.is_empty() {
    return filename
  }
  let (drive, dir_rest) = split_drive(dirname)
  if drive.is_empty() {
    return posix_clean_join(dir_rest, filename)
  }
  let (drive2, file_rest) = split_drive(filename)
  if !drive2.is_empty() {
    if !equal_fold_ascii(drive, drive2) {
      return drive2 + file_rest
    }
  }
  let mut d = dir_rest
  if !d.is_empty() && d[d.length() - 1] != '/' && d[d.length() - 1] != '\\' {
    let sep = if d[0] == '/' { "/" } else { "\\" }
    d = d + sep
  }
  drive + d + file_rest
}

///|
fn LineReader::charge_string(
  self : LineReader,
  s : String,
) -> Unit raise DwarfError {
  self.string_bytes += s.length().to_int64()
  if self.string_bytes > MAX_LINE_STRING_BYTES {
    raise Decode(
      "line",
      self.buf.off,
      "line table string memory limit exceeded",
    )
  }
}

///|
/// Create a `LineReader` for compilation unit `cu`, or `None` if `cu` has no line table.
pub fn Data::line_reader(
  self : Data,
  cu : Entry,
) -> LineReader? raise DwarfError {
  if self.line.is_empty() {
    return None
  }
  let off = match cu.val(ATTR_STMT_LIST) {
    Some(Int(v)) => v
    _ => return None
  }
  if off < 0L || off > self.line.length().to_int64() {
    raise Decode("line", 0UL, "AttrStmtList value out of range")
  }
  let comp_dir = match cu.val(ATTR_COMP_DIR) {
    Some(Str(s)) => s
    _ => ""
  }
  let uidx = self.offset_to_unit(cu.offset)
  if uidx < 0 {
    raise Decode("line", off.reinterpret_as_uint64(), "no unit for entry")
  }
  let u = self.units[uidx]
  let buf = Buf::new(
    self.big_endian,
    u.format(),
    "line",
    off.reinterpret_as_uint64(),
    self.line[off.to_int():],
  )
  let r : LineReader = {
    buf,
    section: self.line,
    str: self.str,
    line_str: self.line_str,
    version: 0,
    addrsize: 0,
    min_instruction_length: 0,
    max_ops_per_instruction: 1,
    default_is_stmt: false,
    line_base: 0,
    line_range: 1,
    opcode_base: 0,
    opcode_lengths: [],
    directories: [],
    file_entries: [],
    num_file_entries: 0,
    string_bytes: 0L,
    program_offset: 0UL,
    end_offset: 0UL,
    initial_file_entries: 0,
    state: empty_line_entry(false),
    file_index: 1UL,
  }
  r.read_header(comp_dir)
  r.reset()
  Some(r)
}

///|
fn LineReader::read_lnct_format(
  self : LineReader,
) -> Array[LnctForm] raise DwarfError {
  let c = self.buf.uint8().to_int()
  let ret : Array[LnctForm] = Array(capacity=c)
  for _i = 0; _i < c; _i = _i + 1 {
    let lnct_u64 = self.buf.uleb128()
    let form_u64 = self.buf.uleb128()
    if lnct_u64 > 0xFFFF_FFFFUL || form_u64 > 0xFFFF_FFFFUL {
      raise self.buf.err("LNCT code or form overflow")
    }
    ret.push({ lnct: lnct_u64.to_uint(), form: form_u64.to_uint(), })
  }
  ret
}

///|
fn lnct_min_entry_bytes(forms : Array[LnctForm], dwarf64 : Bool) -> UInt64 {
  let mut total = 0UL
  for lf in forms {
    let sz : UInt64 = match lf.form {
      FORM_STRING => 1UL
      FORM_STRP | FORM_LINE_STRP | FORM_STRP_SUP =>
        if dwarf64 {
          8UL
        } else {
          4UL
        }
      FORM_STRX | FORM_UDATA | FORM_BLOCK => 1UL
      FORM_STRX1 | FORM_DATA1 => 1UL
      FORM_STRX2 | FORM_DATA2 => 2UL
      FORM_STRX3 => 3UL
      FORM_STRX4 | FORM_DATA4 => 4UL
      FORM_DATA8 => 8UL
      FORM_DATA16 => 16UL
      _ => 1UL
    }
    total += sz
  }
  total
}

///|
fn LineReader::read_lnct(
  self : LineReader,
  forms : Array[LnctForm],
  dwarf64 : Bool,
) -> (String, UInt64, UInt64) raise DwarfError {
  let mut path = ""
  let mut dir = ""
  let mut mtime = 0UL
  let mut size = 0UL
  for lf in forms {
    let mut str_val = ""
    let mut num_val = 0UL
    match lf.form {
      FORM_STRING =>
        if lf.lnct == LNCT_PATH {
          str_val = self.buf.string()
          self.charge_string(str_val)
        } else {
          self.buf.skip_string()
        }
      FORM_STRP | FORM_LINE_STRP => {
        let off = if dwarf64 {
          self.buf.uint64()
        } else {
          self.buf.uint32().to_uint64()
        }
        if lf.lnct == LNCT_PATH {
          let b1 = if lf.form == FORM_STRP {
            Buf::new(self.buf.big_endian, self.buf.format, "str", 0UL, self.str)
          } else {
            Buf::new(
              self.buf.big_endian,
              self.buf.format,
              "line_str",
              0UL,
              self.line_str,
            )
          }
          b1.skip_u64(off)
          str_val = b1.string()
          self.charge_string(str_val)
        }
      }
      FORM_STRP_SUP =>
        if dwarf64 {
          ignore(self.buf.uint64())
        } else {
          ignore(self.buf.uint32())
        }
      FORM_STRX => ignore(self.buf.uleb128())
      FORM_STRX1 => ignore(self.buf.uint8())
      FORM_STRX2 => ignore(self.buf.uint16())
      FORM_STRX3 => ignore(self.buf.uint24())
      FORM_STRX4 => ignore(self.buf.uint32())
      FORM_DATA1 => num_val = self.buf.uint8().to_uint64()
      FORM_DATA2 => num_val = self.buf.uint16().to_uint64()
      FORM_DATA4 => num_val = self.buf.uint32().to_uint64()
      FORM_DATA8 => num_val = self.buf.uint64()
      FORM_DATA16 => self.buf.skip(16)
      FORM_BLOCK => {
        let n = self.buf.uleb128()
        self.buf.skip_u64(n)
      }
      FORM_UDATA => num_val = self.buf.uleb128()
      _ => raise self.buf.err("unsupported LNCT form \{lf.form}")
    }
    match lf.lnct {
      LNCT_PATH => path = str_val
      LNCT_DIRECTORY_INDEX => {
        if num_val >= self.directories.length().to_uint64() {
          raise self.buf.err("directory index out of range")
        }
        dir = self.directories[num_val.to_int()]
      }
      LNCT_TIMESTAMP => mtime = num_val
      LNCT_SIZE => size = num_val
      LNCT_MD5 => ()
      _ => ()
    }
  }
  if !dir.is_empty() && !path.is_empty() && !path_is_abs(path) {
    self.charge_string(dir)
    path = path_join(dir, path)
    self.charge_string(path)
  }
  (path, mtime, size)
}

///|
fn LineReader::push_file_entry(self : LineReader, f : LineFile?) -> Unit {
  if self.num_file_entries < self.file_entries.length() {
    // Replaying past a previously defined file after reset/seek: keep existing entry.
    self.num_file_entries += 1
  } else {
    self.file_entries.push(f)
    self.num_file_entries = self.file_entries.length()
  }
}

///|
fn LineReader::read_file_entry(self : LineReader) -> Bool raise DwarfError {
  let mut name = self.buf.string()
  if name.is_empty() {
    return true
  }
  let off = self.buf.off
  let dir_index = self.buf.uleb128()
  let is_replay = self.num_file_entries < self.file_entries.length()
  if !path_is_abs(name) {
    if dir_index >= self.directories.length().to_uint64() {
      raise Decode("line", off, "directory index too large")
    }
    if !is_replay {
      let dir = self.directories[dir_index.to_int()]
      self.charge_string(dir)
      self.charge_string(name)
      name = path_join(dir, name)
    }
  }
  if !is_replay {
    self.charge_string(name)
  }
  let mtime = self.buf.uleb128()
  let length = self.buf.uleb128()
  self.push_file_entry(Some({ name, mtime, length, }))
  false
}

///|
fn LineReader::read_header(
  self : LineReader,
  comp_dir : String,
) -> Unit raise DwarfError {
  let hdr_off = self.buf.off
  let (unit_len, dwarf64) = self.buf.unit_length()
  if unit_len > self.buf.remaining().to_uint64() {
    raise Decode("line", hdr_off, "line table end exceeds section size")
  }
  // Clamp buffer strictly to unit_len so header reads cannot overrun end_offset.
  let unit_start_off = self.buf.off
  let unit_slice = self.buf.bytes_view(unit_len.to_int())
  self.buf = Buf::new(
    self.buf.big_endian,
    self.buf.format,
    "line",
    unit_start_off,
    unit_slice,
  )
  self.end_offset = unit_start_off + unit_len
  self.version = self.buf.uint16().reinterpret_as_int()
  if self.version < 2 || self.version > 5 {
    raise Decode("line", hdr_off, "unknown line table version \{self.version}")
  }
  if self.version >= 5 {
    self.addrsize = self.buf.uint8().to_int()
    let seg_sel = self.buf.uint8().to_int()
    if seg_sel != 0 {
      raise Decode(
        "line", hdr_off, "non-zero segment_selector_size not supported",
      )
    }
  } else {
    self.addrsize = self.buf.format.asize
  }
  let header_len = if dwarf64 {
    self.buf.uint64()
  } else {
    self.buf.uint32().to_uint64()
  }
  if self.buf.off > self.end_offset ||
    header_len > self.end_offset - self.buf.off {
    raise Decode(
      "line", hdr_off, "malformed line table: program offset exceeds end offset",
    )
  }
  self.program_offset = self.buf.off + header_len
  // Clamp buffer strictly to header_len while parsing the header fields.
  let hdr_body_off = self.buf.off
  let hdr_body = self.buf.bytes_view(header_len.to_int())
  self.buf = Buf::new(
    self.buf.big_endian,
    self.buf.format,
    "line",
    hdr_body_off,
    hdr_body,
  )
  self.min_instruction_length = self.buf.uint8().to_int()
  self.max_ops_per_instruction = if self.version >= 4 {
    self.buf.uint8().to_int()
  } else {
    1
  }
  self.default_is_stmt = self.buf.uint8() != b'\x00'
  let lb_raw = self.buf.uint8().to_int()
  self.line_base = if lb_raw >= 128 { lb_raw - 256 } else { lb_raw }
  self.line_range = self.buf.uint8().to_int()
  if self.max_ops_per_instruction == 0 {
    raise Decode(
      "line", hdr_off, "invalid maximum operations per instruction: 0",
    )
  }
  if self.line_range == 0 {
    raise Decode("line", hdr_off, "invalid line range: 0")
  }
  self.opcode_base = self.buf.uint8().to_int()
  if self.opcode_base == 0 {
    raise Decode("line", hdr_off, "invalid opcode_base: 0")
  }
  self.opcode_lengths = Array::make(self.opcode_base, 0)
  for i = 1; i < self.opcode_base; i = i + 1 {
    let n = self.buf.uint8().to_int()
    match known_opcode_length(i) {
      Some(expected) if expected != n =>
        raise Decode(
          "line",
          hdr_off,
          "opcode \{i} expected to have length \{expected}, but has length \{n}",
        )
      _ => ()
    }
    self.opcode_lengths[i] = n
  }
  if self.version < 5 {
    self.charge_string(comp_dir)
    self.directories = [comp_dir]
    while true {
      let mut dir = self.buf.string()
      if dir.is_empty() {
        break
      }
      if !path_is_abs(dir) {
        self.charge_string(comp_dir)
        self.charge_string(dir)
        dir = path_join(comp_dir, dir)
      }
      self.charge_string(dir)
      self.directories.push(dir)
    }
    // DWARF < 5 file numbering starts at 1; slot 0 is None.
    self.push_file_entry(None)
    while !self.read_file_entry() {
      ()
    }
  } else {
    let dir_fmt = self.read_lnct_format()
    let dir_count = self.buf.uleb128()
    let min_dir_bytes = lnct_min_entry_bytes(dir_fmt, dwarf64)
    if dir_count > 0UL {
      if dir_fmt.is_empty() ||
        dir_count > 0x10_0000UL ||
        dir_count > self.buf.remaining().to_uint64() / min_dir_bytes {
        raise Decode("line", hdr_off, "directory count exceeds section size")
      }
    }
    self.directories = Array(capacity=dir_count.to_int())
    for _i = 0; _i < dir_count.to_int(); _i = _i + 1 {
      let (dir, _, _) = self.read_lnct(dir_fmt, dwarf64)
      self.directories.push(dir)
    }
    let file_fmt = self.read_lnct_format()
    let file_count = self.buf.uleb128()
    let min_file_bytes = lnct_min_entry_bytes(file_fmt, dwarf64)
    if file_count > 0UL {
      if file_fmt.is_empty() ||
        file_count > 0x10_0000UL ||
        file_count > self.buf.remaining().to_uint64() / min_file_bytes {
        raise Decode("line", hdr_off, "file count exceeds section size")
      }
    }
    for _i = 0; _i < file_count.to_int(); _i = _i + 1 {
      let (name, mtime, size) = self.read_lnct(file_fmt, dwarf64)
      self.push_file_entry(Some({ name, mtime, length: size, }))
    }
  }
  self.initial_file_entries = self.num_file_entries
}

///|
fn LineReader::update_file(self : LineReader) -> Unit {
  let f : LineFile? = if self.file_index < self.num_file_entries.to_uint64() {
    self.file_entries[self.file_index.to_int()]
  } else {
    None
  }
  self.state = { ..self.state, file: f, }
}

///|
fn LineReader::reset_state(self : LineReader) -> Unit {
  self.state = empty_line_entry(self.default_is_stmt)
  self.file_index = 1UL
  self.update_file()
}

///|
/// Reposition the line reader at the start of the line number program.
pub fn LineReader::reset(self : LineReader) -> Unit {
  let start = self.program_offset.to_int()
  let end = self.end_offset.to_int()
  self.buf = Buf::new(
    self.buf.big_endian,
    self.buf.format,
    "line",
    self.program_offset,
    self.section[start:end],
  )
  self.num_file_entries = self.initial_file_entries
  self.reset_state()
}

///|
/// Return the current position in the line table for later restoration with `seek`.
pub fn LineReader::tell(self : LineReader) -> LineReaderPos {
  {
    off: self.buf.off,
    num_file_entries: self.num_file_entries,
    state: self.state,
    file_index: self.file_index,
  }
}

///|
/// Restore the line reader to a position previously returned by `tell`.
/// Out-of-range positions (e.g. from another `LineReader`) are ignored safely.
pub fn LineReader::seek(self : LineReader, pos : LineReaderPos) -> Unit {
  if pos.off < self.program_offset ||
    pos.off > self.end_offset ||
    pos.num_file_entries < 0 ||
    pos.num_file_entries > self.file_entries.length() {
    return
  }
  let start = pos.off.to_int()
  let end = self.end_offset.to_int()
  self.buf = Buf::new(
    self.buf.big_endian,
    self.buf.format,
    "line",
    pos.off,
    self.section[start:end],
  )
  self.num_file_entries = pos.num_file_entries
  self.state = pos.state
  self.file_index = pos.file_index
}

///|
/// Return the file table of this compilation unit (index 0 is `None` in DWARF < 5).
pub fn LineReader::files(self : LineReader) -> Array[LineFile?] {
  let out : Array[LineFile?] = Array(capacity=self.num_file_entries)
  for i = 0; i < self.num_file_entries; i = i + 1 {
    out.push(self.file_entries[i])
  }
  out
}

///|
fn LineReader::advance_pc(self : LineReader, op_advance : UInt64) -> Unit {
  let max_ops = self.max_ops_per_instruction.to_uint64()
  let cur_op = self.state.op_index.to_uint64()
  let q = op_advance / max_ops
  let rem = cur_op + op_advance % max_ops
  let carry = rem / max_ops
  let new_op = (rem % max_ops).to_int()
  let addr_delta = self.min_instruction_length.to_uint64() * (q + carry)
  self.state = {
    ..self.state,
    address: self.state.address + addr_delta,
    op_index: new_op,
  }
}

///|
fn LineReader::step(self : LineReader) -> LineEntry? raise DwarfError {
  let opcode = self.buf.uint8().to_int()
  if opcode >= self.opcode_base {
    let adjusted = opcode - self.opcode_base
    self.advance_pc((adjusted / self.line_range).to_uint64())
    let line_delta = self.line_base + adjusted % self.line_range
    self.state = { ..self.state, line: self.state.line + line_delta, }
    let emitted = self.state
    self.state = {
      ..self.state,
      basic_block: false,
      prologue_end: false,
      epilogue_begin: false,
      discriminator: 0,
    }
    return Some(emitted)
  }
  match opcode {
    0 => {
      let length = self.buf.uleb128()
      let start_off = self.buf.off
      if length == 0UL || length > self.buf.remaining().to_uint64() {
        raise Decode("line", start_off, "malformed extended opcode length")
      }
      let ext_op = self.buf.uint8()
      let mut emitted : LineEntry? = None
      if ext_op == LNE_END_SEQUENCE {
        self.state = { ..self.state, end_sequence: true, }
        emitted = Some(self.state)
        self.reset_state()
      } else if ext_op == LNE_SET_ADDRESS {
        let addr = match self.addrsize {
          1 => self.buf.uint8().to_uint64()
          2 => self.buf.uint16().to_uint64()
          4 => self.buf.uint32().to_uint64()
          8 => self.buf.uint64()
          _ => raise self.buf.err("unknown address size")
        }
        self.state = { ..self.state, address: addr, op_index: 0, }
      } else if ext_op == LNE_DEFINE_FILE {
        if self.read_file_entry() {
          raise Decode("line", start_off, "malformed DW_LNE_define_file")
        }
        self.update_file()
      } else if ext_op == LNE_SET_DISCRIMINATOR {
        let disc = self.buf.uleb128().to_int()
        self.state = { ..self.state, discriminator: disc, }
      }
      let consumed = self.buf.off - start_off
      if consumed > length {
        raise Decode("line", start_off, "extended opcode exceeded length")
      }
      self.buf.skip_u64(length - consumed)
      return emitted
    }
    LNS_COPY => {
      let emitted = self.state
      self.state = {
        ..self.state,
        basic_block: false,
        prologue_end: false,
        epilogue_begin: false,
        discriminator: 0,
      }
      return Some(emitted)
    }
    LNS_ADVANCE_PC => self.advance_pc(self.buf.uleb128())
    LNS_ADVANCE_LINE => {
      let delta = self.buf.sleb128().to_int()
      self.state = { ..self.state, line: self.state.line + delta, }
    }
    LNS_SET_FILE => {
      self.file_index = self.buf.uleb128()
      self.update_file()
    }
    LNS_SET_COLUMN => {
      let col = self.buf.uleb128().to_int()
      self.state = { ..self.state, column: col, }
    }
    LNS_NEGATE_STMT =>
      self.state = { ..self.state, is_stmt: !self.state.is_stmt, }
    LNS_SET_BASIC_BLOCK => self.state = { ..self.state, basic_block: true, }
    LNS_CONST_ADD_PC =>
      self.advance_pc(((255 - self.opcode_base) / self.line_range).to_uint64())
    LNS_FIXED_ADVANCE_PC => {
      let delta = self.buf.uint16().to_uint64()
      self.state = {
        ..self.state,
        address: self.state.address + delta,
        op_index: 0,
      }
    }
    LNS_SET_PROLOGUE_END => self.state = { ..self.state, prologue_end: true, }
    LNS_SET_EPILOGUE_BEGIN =>
      self.state = { ..self.state, epilogue_begin: true, }
    LNS_SET_ISA => {
      let isa = self.buf.uleb128().to_int()
      self.state = { ..self.state, isa, }
    }
    _ => {
      let n = self.opcode_lengths[opcode]
      for _i = 0; _i < n; _i = _i + 1 {
        ignore(self.buf.uleb128())
      }
    }
  }
  None
}

///|
/// Advance to the next row in the line table, or `None` at end of table.
pub fn LineReader::next(self : LineReader) -> LineEntry? raise DwarfError {
  while self.buf.remaining() > 0 {
    match self.step() {
      Some(e) => return Some(e)
      None => ()
    }
  }
  None
}

///|
/// Find the `LineEntry` covering `pc`, positioning the reader on the following entry.
pub fn LineReader::seek_pc(
  self : LineReader,
  pc : UInt64,
) -> LineEntry raise DwarfError {
  let mut entry = match self.next() {
    Some(e) => e
    None => {
      self.reset()
      match self.next() {
        Some(e) => e
        None => raise UnknownPC
      }
    }
  }
  if entry.address > pc {
    self.reset()
    entry = match self.next() {
      Some(e) => e
      None => raise UnknownPC
    }
    if entry.address > pc {
      self.reset()
      raise UnknownPC
    }
  }
  while true {
    let pos = self.tell()
    match self.next() {
      None => raise UnknownPC
      Some(next) => {
        if next.address > pc {
          if entry.end_sequence {
            raise UnknownPC
          }
          self.seek(pos)
          return entry
        }
        entry = next
      }
    }
  }
  raise UnknownPC
}
