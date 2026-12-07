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
const MAX_ABBREV_FIELDS_TOTAL : Int32 = 524_288

///|
const MAX_FIELDS_PER_ENTRY : Int32 = 4096

///|
const MAX_ENTRY_STRING_BYTES : Int64 = 4L * 1024L * 1024L

///|
/// Attribute value class as defined by DWARF 4/5.
#derive(Eq, @debug.Debug)
pub(all) enum Class {
  Unknown
  Address
  Block
  Constant
  ExprLoc
  Flag
  LinePtr
  LocListPtr
  MacPtr
  RangeListPtr
  Reference
  ReferenceSig
  String
  ReferenceAlt
  StringAlt
  AddrPtr
  LocList
  RngList
  RngListsPtr
  StrOffsetsPtr
}

///|
/// Decoded value of a DWARF entry attribute.
#derive(Eq, @debug.Debug)
pub(all) enum Value {
  Addr(UInt64)
  Bool(Bool)
  Bytes(Bytes)
  Int(Int64)
  UInt(UInt64)
  Str(String)
  Offset(UInt64)
}

///|
/// A single attribute/value pair inside a DWARF `Entry`.
#derive(Eq, @debug.Debug)
pub(all) struct Field {
  attr : UInt32
  val : Value
  class : Class
}

///|
/// A DWARF debugging information entry (DIE).
#derive(Eq, @debug.Debug)
pub(all) struct Entry {
  offset : UInt64
  tag : UInt32
  children : Bool
  fields : Array[Field]
}

///|
/// Return the `Field` associated with attribute `attr`, or `None` if absent.
pub fn Entry::attr_field(self : Entry, attr : UInt32) -> Field? {
  for f in self.fields {
    if f.attr == attr {
      return Some(f)
    }
  }
  None
}

///|
/// Return the `Value` associated with attribute `attr`, or `None` if absent.
pub fn Entry::val(self : Entry, attr : UInt32) -> Value? {
  match self.attr_field(attr) {
    Some(f) => Some(f.val)
    None => None
  }
}

///|
priv struct AbbrevField {
  attr : UInt32
  form : UInt32
  class : Class
  implicit_val : Int64
}

///|
priv struct Abbrev {
  tag : UInt32
  children : Bool
  fields : Array[AbbrevField]
}

///|
priv struct Unit5 {
  addr_base : UInt64
  str_offsets_base : UInt64
  rng_lists_base : UInt64
}

///|
priv struct CompileUnit {
  base : UInt64
  off : UInt64
  data : BytesView
  atable : @hashmap.HashMap[UInt32, Abbrev]
  mut unit5 : Unit5?
  asize : Int32
  vers : Int32
  is64 : Bool
}

///|
fn CompileUnit::format(self : CompileUnit) -> UnitFormat {
  { vers: self.vers, is64: self.is64, known64: true, asize: self.asize, }
}

///|
fn CompileUnit::addr_base(self : CompileUnit) -> UInt64 {
  match self.unit5 {
    Some(u5) => u5.addr_base
    None => 0UL
  }
}

///|
fn CompileUnit::str_offsets_base(self : CompileUnit) -> UInt64 {
  match self.unit5 {
    Some(u5) => u5.str_offsets_base
    None => 0UL
  }
}

///|
fn CompileUnit::rng_lists_base(self : CompileUnit) -> UInt64 {
  match self.unit5 {
    Some(u5) => u5.rng_lists_base
    None => 0UL
  }
}

///|
/// Parsed DWARF debugging information loaded from an executable or object file.
struct Data {
  abbrev : Bytes
  info : Bytes
  line : Bytes
  ranges : Bytes
  str : Bytes
  mut addr : Bytes
  mut line_str : Bytes
  mut str_offsets : Bytes
  mut rng_lists : Bytes
  abbrev_cache : @hashmap.HashMap[UInt64, @hashmap.HashMap[UInt32, Abbrev]]
  mut abbrev_fields_total : Int32
  big_endian : Bool
  units : Array[CompileUnit]
}

///|
fn attr_is_exprloc(attr : UInt32) -> Bool {
  match attr {
    ATTR_LOCATION
    | ATTR_BYTE_SIZE
    | ATTR_BIT_OFFSET
    | ATTR_BIT_SIZE
    | ATTR_STRING_LENGTH
    | ATTR_LOWER_BOUND
    | ATTR_RETURN_ADDR
    | ATTR_STRIDE_SIZE
    | ATTR_UPPER_BOUND
    | ATTR_COUNT
    | ATTR_DATA_MEMBER_LOC
    | ATTR_FRAME_BASE
    | ATTR_SEGMENT
    | ATTR_STATIC_LINK
    | ATTR_USE_LOCATION
    | ATTR_VTABLE_ELEM_LOC
    | ATTR_ALLOCATED
    | ATTR_ASSOCIATED
    | ATTR_DATA_LOCATION
    | ATTR_STRIDE => true
    _ => false
  }
}

///|
fn attr_ptr_class(attr : UInt32) -> Class? {
  match attr {
    ATTR_LOCATION
    | ATTR_STRING_LENGTH
    | ATTR_RETURN_ADDR
    | ATTR_DATA_MEMBER_LOC
    | ATTR_FRAME_BASE
    | ATTR_SEGMENT
    | ATTR_STATIC_LINK
    | ATTR_USE_LOCATION
    | ATTR_VTABLE_ELEM_LOC
    | ATTR_LOCLISTS_BASE => Some(LocListPtr)
    ATTR_STMT_LIST => Some(LinePtr)
    ATTR_START_SCOPE | ATTR_RANGES => Some(RangeListPtr)
    ATTR_MACRO_INFO => Some(MacPtr)
    ATTR_STR_OFFSETS_BASE => Some(StrOffsetsPtr)
    ATTR_ADDR_BASE => Some(AddrPtr)
    ATTR_RNGLISTS_BASE => Some(RngListsPtr)
    _ => None
  }
}

///|
fn form_to_class(
  form : UInt32,
  attr : UInt32,
  vers : Int32,
  b : Buf,
) -> Class raise DwarfError {
  match form {
    FORM_INDIRECT => Unknown
    FORM_ADDR
    | FORM_ADDRX
    | FORM_ADDRX1
    | FORM_ADDRX2
    | FORM_ADDRX3
    | FORM_ADDRX4 => Address
    FORM_BLOCK1 | FORM_BLOCK2 | FORM_BLOCK4 | FORM_BLOCK =>
      if attr_is_exprloc(attr) {
        ExprLoc
      } else {
        Block
      }
    FORM_DATA1
    | FORM_DATA2
    | FORM_DATA4
    | FORM_DATA8
    | FORM_SDATA
    | FORM_UDATA
    | FORM_DATA16
    | FORM_IMPLICIT_CONST =>
      if vers < 4 {
        match attr_ptr_class(attr) {
          Some(c) => c
          None => Constant
        }
      } else {
        Constant
      }
    FORM_FLAG | FORM_FLAG_PRESENT => Flag
    FORM_REF_ADDR
    | FORM_REF1
    | FORM_REF2
    | FORM_REF4
    | FORM_REF8
    | FORM_REF_UDATA
    | FORM_REF_SUP4
    | FORM_REF_SUP8 => Reference
    FORM_REF_SIG8 => ReferenceSig
    FORM_STRING
    | FORM_STRP
    | FORM_STRX
    | FORM_STRP_SUP
    | FORM_LINE_STRP
    | FORM_STRX1
    | FORM_STRX2
    | FORM_STRX3
    | FORM_STRX4 => String
    FORM_SEC_OFFSET =>
      match attr_ptr_class(attr) {
        Some(c) => c
        None => Unknown
      }
    FORM_EXPRLOC => ExprLoc
    FORM_GNU_REF_ALT => ReferenceAlt
    FORM_GNU_STRP_ALT => StringAlt
    FORM_LOCLISTX => LocList
    FORM_RNGLISTX => RngList
    _ => raise b.err("cannot determine class of unknown attribute form")
  }
}

///|
fn Data::parse_abbrev(
  self : Data,
  off : UInt64,
  vers : Int32,
) -> @hashmap.HashMap[UInt32, Abbrev] raise DwarfError {
  if off > self.abbrev.length().to_uint64() {
    return HashMap([])
  }
  let cache_key = (off << 1) | (if vers < 4 { 1UL } else { 0UL })
  match self.abbrev_cache.get(cache_key) {
    Some(m) => return m
    None => ()
  }
  let data : BytesView = self.abbrev[off.to_int():]
  let b = Buf::new(self.big_endian, unknown_format, "abbrev", off, data)
  let m : @hashmap.HashMap[UInt32, Abbrev] = HashMap([])
  while b.remaining() > 0 {
    let id_u64 = b.uleb128()
    if id_u64 == 0UL {
      break
    }
    if id_u64 > 0xFFFF_FFFFUL {
      raise b.err("abbreviation id overflow")
    }
    self.abbrev_fields_total += 1
    if self.abbrev_fields_total > MAX_ABBREV_FIELDS_TOTAL {
      raise b.err("abbreviation table exceeds maximum entry budget")
    }
    let id = id_u64.to_uint()
    let tag_u64 = b.uleb128()
    if tag_u64 > 0xFFFF_FFFFUL {
      raise b.err("abbreviation tag overflow")
    }
    let tag = tag_u64.to_uint()
    let children = b.uint8() != b'\x00'
    let fields : Array[AbbrevField] = []
    while true {
      let attr_u64 = b.uleb128()
      let form_u64 = b.uleb128()
      if attr_u64 == 0UL && form_u64 == 0UL {
        break
      }
      if attr_u64 > 0xFFFF_FFFFUL || form_u64 > 0xFFFF_FFFFUL {
        raise b.err("abbreviation attribute or form overflow")
      }
      if fields.length() >= MAX_FIELDS_PER_ENTRY {
        raise b.err("too many attributes in abbreviation entry")
      }
      self.abbrev_fields_total += 1
      if self.abbrev_fields_total > MAX_ABBREV_FIELDS_TOTAL {
        raise b.err("abbreviation table exceeds maximum field budget")
      }
      let attr = attr_u64.to_uint()
      let form = form_u64.to_uint()
      let class = form_to_class(form, attr, vers, b)
      let implicit_val = if form == FORM_IMPLICIT_CONST {
        b.sleb128()
      } else {
        0L
      }
      fields.push({ attr, form, class, implicit_val, })
    }
    m.set(id, { tag, children, fields, })
  }
  self.abbrev_cache.set(cache_key, m)
  m
}

///|
fn Data::parse_units(self : Data) -> Array[CompileUnit] raise DwarfError {
  let b = Buf::new(self.big_endian, unknown_format, "info", 0UL, self.info)
  let units : Array[CompileUnit] = []
  while b.remaining() > 0 {
    let base = b.off
    let (n, is64) = b.unit_length()
    if n == 0UL {
      continue
    }
    if n > b.remaining().to_uint64() {
      raise b.err("unit length exceeds section size")
    }
    // Slice unit payload first so unit header reads can never cross unit boundaries.
    let unit_off = b.off
    let unit_slice = b.bytes_view(n.to_int())
    let ub = Buf::new(
      self.big_endian,
      unknown_format,
      "info",
      unit_off,
      unit_slice,
    )
    let vers = ub.uint16().reinterpret_as_int()
    if vers < 2 || vers > 5 {
      raise ub.err("unsupported DWARF version \{vers}")
    }
    let mut utype : Byte = b'\x00'
    let mut asize = 0
    if vers >= 5 {
      utype = ub.uint8()
      asize = ub.uint8().to_int()
    }
    let abbrev_off = if is64 { ub.uint64() } else { ub.uint32().to_uint64() }
    if vers < 5 {
      asize = ub.uint8().to_int()
    }
    if utype == UT_SKELETON || utype == UT_SPLIT_COMPILE {
      ignore(ub.uint64())
    } else if utype == UT_TYPE || utype == UT_SPLIT_TYPE {
      ignore(ub.uint64())
      if is64 {
        ignore(ub.uint64())
      } else {
        ignore(ub.uint32())
      }
    }
    let atable = self.parse_abbrev(abbrev_off, vers)
    let off = ub.off
    let data = ub.bytes_view(ub.remaining())
    units.push({ base, off, data, atable, unit5: None, asize, vers, is64, })
  }
  units
}

///|
/// Construct a new DWARF `Data` parser from raw debug sections.
pub fn Data::new(
  abbrev~ : BytesView = b"",
  info~ : BytesView = b"",
  line~ : BytesView = b"",
  ranges~ : BytesView = b"",
  str~ : BytesView = b"",
) -> Data raise DwarfError {
  if info.length() < 6 {
    raise Decode("info", info.length().to_uint64(), "too short")
  }
  let offset = if info[0] == b'\xFF' &&
    info[1] == b'\xFF' &&
    info[2] == b'\xFF' &&
    info[3] == b'\xFF' {
    if info.length() < 14 {
      raise Decode("info", info.length().to_uint64(), "too short")
    }
    12
  } else {
    4
  }
  let x = info[offset]
  let y = info[offset + 1]
  let big_endian = if x == b'\x00' && y == b'\x00' {
    raise Decode("info", 4UL, "unsupported version 0")
  } else if x == b'\x00' {
    true
  } else if y == b'\x00' {
    false
  } else {
    raise Decode("info", 4UL, "cannot determine byte order")
  }
  let d : Data = {
    abbrev: abbrev.to_owned(),
    info: info.to_owned(),
    line: line.to_owned(),
    ranges: ranges.to_owned(),
    str: str.to_owned(),
    addr: b"",
    line_str: b"",
    str_offsets: b"",
    rng_lists: b"",
    abbrev_cache: HashMap([]),
    abbrev_fields_total: 0,
    big_endian,
    units: [],
  }
  let parsed = d.parse_units()
  for u in parsed {
    d.units.push(u)
  }
  d
}

///|
/// Attach an additional DWARF 5 section by name (such as `.debug_addr`,
/// `.debug_line_str`, `.debug_str_offsets`, or `.debug_rnglists`).
pub fn Data::add_section(
  self : Data,
  name : String,
  contents : BytesView,
) -> Unit {
  match name {
    ".debug_addr" => self.addr = contents.to_owned()
    ".debug_line_str" => self.line_str = contents.to_owned()
    ".debug_str_offsets" => self.str_offsets = contents.to_owned()
    ".debug_rnglists" => self.rng_lists = contents.to_owned()
    _ => return
  }
  // Invalidate cached DWARF 5 base offsets in case sections were attached after init.
  for u in self.units {
    u.unit5 = None
  }
}

///|
/// Return the number of compilation/type units parsed from `.debug_info`.
pub fn Data::unit_count(self : Data) -> Int32 {
  self.units.length()
}

///|
fn Data::offset_to_unit(self : Data, off : UInt64) -> Int32 {
  let mut lo = 0
  let mut hi = self.units.length()
  while lo < hi {
    let mid = lo + (hi - lo) / 2
    if self.units[mid].off > off {
      hi = mid
    } else {
      lo = mid + 1
    }
  }
  if lo == 0 {
    return -1
  }
  let u = self.units[lo - 1]
  if u.off <= off && off < u.off + u.data.length().to_uint64() {
    lo - 1
  } else {
    -1
  }
}

///|
fn Data::debug_addr(
  self : Data,
  format : UnitFormat,
  addr_base : UInt64,
  idx : UInt64,
) -> UInt64 raise DwarfError {
  if self.addr.is_empty() {
    raise Decode("addr", 0UL, "DW_FORM_addrx with no .debug_addr section")
  }
  let asize = format.asize.to_uint64()
  let sec_len = self.addr.length().to_uint64()
  if asize == 0UL || addr_base > sec_len || idx > (sec_len - addr_base) / asize {
    raise Decode("addr", 0UL, "offset out of range")
  }
  let off = idx * asize + addr_base
  let b = Buf::new(self.big_endian, format, "addr", 0UL, self.addr)
  b.skip_u64(off)
  b.addr()
}

///|
fn Data::resolve_strx(
  self : Data,
  format : UnitFormat,
  str_base : UInt64,
  idx : UInt64,
) -> String raise DwarfError {
  if self.str_offsets.is_empty() {
    raise Decode(
      "str_offsets", 0UL, "DW_FORM_strx with no .debug_str_offsets section",
    )
  }
  if !format.known64 {
    raise Decode("str_offsets", 0UL, "unknown offset size for DW_FORM_strx")
  }
  let step : UInt64 = if format.is64 { 8UL } else { 4UL }
  let sec_len = self.str_offsets.length().to_uint64()
  if str_base > sec_len || idx > (sec_len - str_base) / step {
    raise Decode("str_offsets", 0UL, "DW_FORM_strx offset out of range")
  }
  let off = str_base + idx * step
  let b1 = Buf::new(
    self.big_endian,
    format,
    "str_offsets",
    0UL,
    self.str_offsets,
  )
  b1.skip_u64(off)
  let str_off = if format.is64 { b1.uint64() } else { b1.uint32().to_uint64() }
  let b2 = Buf::new(self.big_endian, format, "str", 0UL, self.str)
  b2.skip_u64(str_off)
  b2.string()
}

///|
fn Data::resolve_rnglistx(
  self : Data,
  format : UnitFormat,
  rnglists_base : UInt64,
  idx : UInt64,
) -> UInt64 raise DwarfError {
  if self.rng_lists.is_empty() {
    raise Decode("rnglists", 0UL, "DW_FORM_rnglistx with no .debug_rnglists")
  }
  if !format.known64 {
    raise Decode("rnglists", 0UL, "unknown offset size for DW_FORM_rnglistx")
  }
  let step : UInt64 = if format.is64 { 8UL } else { 4UL }
  let sec_len = self.rng_lists.length().to_uint64()
  if rnglists_base > sec_len || idx > (sec_len - rnglists_base) / step {
    raise Decode("rnglists", 0UL, "DW_FORM_rnglistx offset out of range")
  }
  let off = rnglists_base + idx * step
  let b1 = Buf::new(self.big_endian, format, "rnglists", 0UL, self.rng_lists)
  b1.skip_u64(off)
  let rel = if format.is64 { b1.uint64() } else { b1.uint32().to_uint64() }
  if rel > sec_len - rnglists_base {
    raise Decode(
      "rnglists", 0UL, "DW_FORM_rnglistx indirect offset out of range",
    )
  }
  rnglists_base + rel
}

///|
fn add_checked_ref(
  base : UInt64,
  rel : UInt64,
  b : Buf,
) -> UInt64 raise DwarfError {
  if rel > 0xFFFF_FFFF_FFFF_FFFFUL - base {
    raise b.err("reference offset overflow")
  }
  base + rel
}

///|
fn Data::read_entry(
  self : Data,
  b : Buf,
  u : CompileUnit,
) -> Entry raise DwarfError {
  let off = b.off
  let id_u64 = b.uleb128()
  if id_u64 == 0UL {
    return { offset: off, tag: 0U, children: false, fields: [], }
  }
  if id_u64 > 0xFFFF_FFFFUL {
    raise b.err("unknown abbreviation table index")
  }
  let a = match u.atable.get(id_u64.to_uint()) {
    Some(ab) => ab
    None => raise b.err("unknown abbreviation table index")
  }
  let fields : Array[Field] = Array(capacity=a.fields.length())
  let mut entry_str_bytes = 0L
  for af in a.fields {
    let mut form = af.form
    let mut class = af.class
    if form == FORM_INDIRECT {
      let f_u64 = b.uleb128()
      if f_u64 > 0xFFFF_FFFFUL {
        raise b.err("indirect form overflow")
      }
      form = f_u64.to_uint()
      if form == FORM_IMPLICIT_CONST {
        raise b.err(
          "DW_FORM_implicit_const cannot be used via DW_FORM_indirect",
        )
      }
      class = form_to_class(form, af.attr, u.vers, b)
    }
    let val : Value = match form {
      FORM_ADDR => Addr(b.addr())
      FORM_ADDRX | FORM_ADDRX1 | FORM_ADDRX2 | FORM_ADDRX3 | FORM_ADDRX4 => {
        let idx = match form {
          FORM_ADDRX => b.uleb128()
          FORM_ADDRX1 => b.uint8().to_uint64()
          FORM_ADDRX2 => b.uint16().to_uint64()
          FORM_ADDRX3 => b.uint24().to_uint64()
          _ => b.uint32().to_uint64()
        }
        Addr(self.debug_addr(b.format, u.addr_base(), idx))
      }
      FORM_BLOCK1 => Bytes(b.bytes_copy(b.uint8().to_int()))
      FORM_BLOCK2 => Bytes(b.bytes_copy(b.uint16().reinterpret_as_int()))
      FORM_BLOCK4 => {
        let n = b.uint32()
        if n > 0x7FFF_FFFFU {
          raise b.err("block length overflow")
        }
        Bytes(b.bytes_copy(n.reinterpret_as_int()))
      }
      FORM_BLOCK | FORM_EXPRLOC => {
        let n = b.uleb128()
        if n > 0x7FFF_FFFFUL {
          raise b.err("block length overflow")
        }
        Bytes(b.bytes_copy(n.to_int()))
      }
      FORM_DATA1 => Int(b.uint8().to_int64())
      FORM_DATA2 => Int(b.uint16().to_uint64().reinterpret_as_int64())
      FORM_DATA4 => Int(b.uint32().to_uint64().reinterpret_as_int64())
      FORM_DATA8 => Int(b.uint64().reinterpret_as_int64())
      FORM_DATA16 => Bytes(b.bytes_copy(16))
      FORM_SDATA => Int(b.sleb128())
      FORM_UDATA => Int(b.uleb128().reinterpret_as_int64())
      FORM_IMPLICIT_CONST => Int(af.implicit_val)
      FORM_FLAG => Bool(b.uint8() == b'\x01')
      FORM_FLAG_PRESENT => Bool(true)
      FORM_REF_ADDR =>
        if b.format.vers == 0 {
          raise b.err("unknown version for DW_FORM_ref_addr")
        } else if b.format.vers == 2 {
          Offset(b.addr())
        } else if !b.format.known64 {
          raise b.err("unknown size for DW_FORM_ref_addr")
        } else if b.format.is64 {
          Offset(b.uint64())
        } else {
          Offset(b.uint32().to_uint64())
        }
      FORM_REF1 => Offset(add_checked_ref(u.base, b.uint8().to_uint64(), b))
      FORM_REF2 => Offset(add_checked_ref(u.base, b.uint16().to_uint64(), b))
      FORM_REF4 => Offset(add_checked_ref(u.base, b.uint32().to_uint64(), b))
      FORM_REF8 => Offset(add_checked_ref(u.base, b.uint64(), b))
      FORM_REF_UDATA => Offset(add_checked_ref(u.base, b.uleb128(), b))
      FORM_STRING => Str(b.string())
      FORM_STRP | FORM_LINE_STRP => {
        if !b.format.known64 {
          raise b.err("unknown size for DW_FORM_strp/line_strp")
        }
        let str_off = if b.format.is64 {
          b.uint64()
        } else {
          b.uint32().to_uint64()
        }
        let b1 = if form == FORM_STRP {
          Buf::new(self.big_endian, b.format, "str", 0UL, self.str)
        } else {
          if self.line_str.is_empty() {
            raise b.err("DW_FORM_line_strp with no .debug_line_str section")
          }
          Buf::new(self.big_endian, b.format, "line_str", 0UL, self.line_str)
        }
        b1.skip_u64(str_off)
        Str(b1.string())
      }
      FORM_STRX | FORM_STRX1 | FORM_STRX2 | FORM_STRX3 | FORM_STRX4 => {
        let idx = match form {
          FORM_STRX => b.uleb128()
          FORM_STRX1 => b.uint8().to_uint64()
          FORM_STRX2 => b.uint16().to_uint64()
          FORM_STRX3 => b.uint24().to_uint64()
          _ => b.uint32().to_uint64()
        }
        Str(self.resolve_strx(b.format, u.str_offsets_base(), idx))
      }
      FORM_STRP_SUP =>
        if !b.format.known64 {
          raise b.err("unknown size for DW_FORM_strp_sup")
        } else if b.format.is64 {
          UInt(b.uint64())
        } else {
          UInt(b.uint32().to_uint64())
        }
      FORM_SEC_OFFSET | FORM_GNU_REF_ALT | FORM_GNU_STRP_ALT =>
        if !b.format.known64 {
          raise b.err("unknown size for section offset form")
        } else if b.format.is64 {
          Int(b.uint64().reinterpret_as_int64())
        } else {
          Int(b.uint32().to_uint64().reinterpret_as_int64())
        }
      FORM_REF_SIG8 => UInt(b.uint64())
      FORM_REF_SUP4 => UInt(b.uint32().to_uint64())
      FORM_REF_SUP8 => UInt(b.uint64())
      FORM_LOCLISTX => UInt(b.uleb128())
      FORM_RNGLISTX => {
        let idx = b.uleb128()
        UInt(self.resolve_rnglistx(b.format, u.rng_lists_base(), idx))
      }
      _ => raise b.err("unknown entry attr format \{form}")
    }
    match val {
      Str(s) => {
        entry_str_bytes += s.length().to_int64()
        if entry_str_bytes > MAX_ENTRY_STRING_BYTES {
          raise b.err("entry string attributes exceed maximum budget")
        }
      }
      _ => ()
    }
    fields.push({ attr: af.attr, val, class, })
  }
  { offset: off, tag: a.tag, children: a.children, fields, }
}

///|
/// Scan the CU DIE's raw attributes without resolving indexed DWARF 5 forms
/// (`strx*`, `addrx*`, `rnglistx`), extracting `DW_AT_addr_base`,
/// `DW_AT_str_offsets_base`, and `DW_AT_rnglists_base` before decoding entries.
fn Data::collect_dwarf5_base_offsets(
  self : Data,
  u : CompileUnit,
) -> Unit raise DwarfError {
  if u.vers < 5 || u.unit5 is Some(_) {
    return
  }
  let b = Buf::new(self.big_endian, u.format(), "info", u.off, u.data)
  if b.remaining() == 0 {
    u.unit5 = Some({
      addr_base: 0UL,
      str_offsets_base: 0UL,
      rng_lists_base: 0UL,
    })
    return
  }
  let id_u64 = b.uleb128()
  if id_u64 == 0UL {
    u.unit5 = Some({
      addr_base: 0UL,
      str_offsets_base: 0UL,
      rng_lists_base: 0UL,
    })
    return
  }
  if id_u64 > 0xFFFF_FFFFUL {
    raise b.err("unknown abbreviation table index")
  }
  let a = match u.atable.get(id_u64.to_uint()) {
    Some(ab) => ab
    None => raise b.err("unknown abbreviation table index")
  }
  let mut addr_base = 0UL
  let mut str_offsets_base = 0UL
  let mut rng_lists_base = 0UL
  for af in a.fields {
    let mut form = af.form
    if form == FORM_INDIRECT {
      let f_u64 = b.uleb128()
      if f_u64 > 0xFFFF_FFFFUL {
        raise b.err("indirect form overflow")
      }
      form = f_u64.to_uint()
    }
    let mut int_val : UInt64? = None
    match form {
      FORM_ADDR => ignore(b.addr())
      FORM_ADDRX | FORM_STRX | FORM_LOCLISTX | FORM_RNGLISTX =>
        ignore(b.uleb128())
      FORM_ADDRX1 | FORM_STRX1 | FORM_FLAG | FORM_REF1 => ignore(b.uint8())
      FORM_ADDRX2 | FORM_STRX2 | FORM_REF2 => ignore(b.uint16())
      FORM_ADDRX3 | FORM_STRX3 => ignore(b.uint24())
      FORM_ADDRX4 | FORM_STRX4 | FORM_REF4 | FORM_REF_SUP4 => ignore(b.uint32())
      FORM_REF8 | FORM_REF_SIG8 | FORM_REF_SUP8 => ignore(b.uint64())
      FORM_REF_UDATA => ignore(b.uleb128())
      FORM_FLAG_PRESENT => ()
      FORM_STRING => b.skip_string()
      FORM_BLOCK1 => b.skip(b.uint8().to_int())
      FORM_BLOCK2 => b.skip(b.uint16().reinterpret_as_int())
      FORM_BLOCK4 => b.skip_u64(b.uint32().to_uint64())
      FORM_BLOCK | FORM_EXPRLOC => b.skip_u64(b.uleb128())
      FORM_DATA1 => int_val = Some(b.uint8().to_uint64())
      FORM_DATA2 => int_val = Some(b.uint16().to_uint64())
      FORM_DATA4 => int_val = Some(b.uint32().to_uint64())
      FORM_DATA8 => int_val = Some(b.uint64())
      FORM_DATA16 => b.skip(16)
      FORM_SDATA => int_val = Some(b.sleb128().reinterpret_as_uint64())
      FORM_UDATA => int_val = Some(b.uleb128())
      FORM_IMPLICIT_CONST =>
        int_val = Some(af.implicit_val.reinterpret_as_uint64())
      FORM_REF_ADDR
      | FORM_STRP
      | FORM_LINE_STRP
      | FORM_STRP_SUP
      | FORM_GNU_REF_ALT
      | FORM_GNU_STRP_ALT =>
        if b.format.is64 {
          ignore(b.uint64())
        } else {
          ignore(b.uint32())
        }
      FORM_SEC_OFFSET => {
        let v = if b.format.is64 { b.uint64() } else { b.uint32().to_uint64() }
        int_val = Some(v)
      }
      _ => raise b.err("unknown entry attr format \{form}")
    }
    match int_val {
      Some(v) =>
        if af.attr == ATTR_ADDR_BASE {
          addr_base = v
        } else if af.attr == ATTR_STR_OFFSETS_BASE {
          str_offsets_base = v
        } else if af.attr == ATTR_RNGLISTS_BASE {
          rng_lists_base = v
        }
      None => ()
    }
  }
  u.unit5 = Some({ addr_base, str_offsets_base, rng_lists_base, })
}

///|
/// Stateful pre-order reader over DWARF entries in `.debug_info`.
struct Reader {
  d : Data
  mut b : Buf
  mut unit : Int32
  mut last_unit : Bool
  mut last_children : Bool
  mut last_sibling : UInt64
}

///|
/// Create a new `Reader` positioned at the start of `.debug_info`.
pub fn Data::reader(self : Data) -> Reader {
  let empty_buf = Buf::new(self.big_endian, unknown_format, "info", 0UL, b"")
  let r : Reader = {
    d: self,
    b: empty_buf,
    unit: 0,
    last_unit: false,
    last_children: false,
    last_sibling: 0UL,
  }
  if !self.units.is_empty() {
    let u = self.units[0]
    r.b = Buf::new(self.big_endian, u.format(), "info", u.off, u.data)
  }
  r
}

///|
/// Return the target address size in bytes for the current unit.
pub fn Reader::address_size(self : Reader) -> Int32 {
  if self.unit >= 0 && self.unit < self.d.units.length() {
    self.d.units[self.unit].asize
  } else {
    0
  }
}

///|
/// Return whether the DWARF data uses big-endian byte order.
pub fn Reader::is_big_endian(self : Reader) -> Bool {
  self.d.big_endian
}

///|
/// Reposition the `Reader` at byte offset `off` within `.debug_info`.
/// Offset `0` seeks to the first entry of the first unit.
pub fn Reader::seek(self : Reader, off : UInt64) -> Unit raise DwarfError {
  self.last_children = false
  self.last_unit = false
  self.last_sibling = 0UL
  if off == 0UL {
    if self.d.units.is_empty() {
      return
    }
    let u = self.d.units[0]
    self.d.collect_dwarf5_base_offsets(u)
    self.unit = 0
    self.b = Buf::new(self.d.big_endian, u.format(), "info", u.off, u.data)
    return
  }
  let i = self.d.offset_to_unit(off)
  if i < 0 {
    raise Decode("info", off, "offset out of range")
  }
  let u = self.d.units[i]
  self.d.collect_dwarf5_base_offsets(u)
  self.unit = i
  let rel = (off - u.off).to_int()
  self.b = Buf::new(self.d.big_endian, u.format(), "info", off, u.data[rel:])
}

///|
fn Reader::next_unit(self : Reader) -> Unit raise DwarfError {
  let next_idx = self.unit + 1
  let u = self.d.units[next_idx]
  self.d.collect_dwarf5_base_offsets(u)
  self.unit = next_idx
  self.b = Buf::new(self.d.big_endian, u.format(), "info", u.off, u.data)
}

///|
/// Read the next `Entry` in pre-order traversal, or `None` at end of `.debug_info`.
/// Entries with `tag == 0` terminate the child list of the preceding parent entry.
pub fn Reader::next(self : Reader) -> Entry? raise DwarfError {
  while self.b.remaining() == 0 && self.unit + 1 < self.d.units.length() {
    self.next_unit()
  }
  if self.b.remaining() == 0 {
    self.last_children = false
    self.last_unit = false
    self.last_sibling = 0UL
    return None
  }
  let u = self.d.units[self.unit]
  self.d.collect_dwarf5_base_offsets(u)
  let e = self.d.read_entry(self.b, u)
  self.last_unit = false
  self.last_children = e.children
  self.last_sibling = 0UL
  if e.children {
    match e.val(ATTR_SIBLING) {
      Some(Offset(sib)) => self.last_sibling = sib
      _ => ()
    }
  }
  if e.tag == TAG_COMPILE_UNIT || e.tag == TAG_PARTIAL_UNIT {
    self.last_unit = true
  }
  Some(e)
}

///|
/// Skip all children of the most recently returned `Entry`.
pub fn Reader::skip_children(self : Reader) -> Unit raise DwarfError {
  if !self.last_children {
    return
  }
  let sib = self.last_sibling
  let was_unit = self.last_unit
  self.last_children = false
  self.last_unit = false
  self.last_sibling = 0UL
  if sib >= self.b.off {
    self.seek(sib)
    return
  }
  if was_unit && self.unit + 1 < self.d.units.length() {
    self.next_unit()
    return
  }
  let mut depth = 1
  while depth > 0 {
    match self.next() {
      None => break
      Some(e) => if e.tag == 0U { depth -= 1 } else if e.children { depth += 1 }
    }
  }
}

///|
/// Locate the compilation unit covering `pc` and position the reader at its children.
pub fn Reader::seek_pc(self : Reader, pc : UInt64) -> Entry raise DwarfError {
  let n_units = self.d.units.length()
  let mut u_idx = self.unit
  for _i = 0; _i < n_units; _i = _i + 1 {
    if u_idx >= n_units {
      u_idx = 0
    }
    self.last_children = false
    self.last_unit = false
    self.last_sibling = 0UL
    self.unit = u_idx
    let u = self.d.units[u_idx]
    self.b = Buf::new(self.d.big_endian, u.format(), "info", u.off, u.data)
    self.d.collect_dwarf5_base_offsets(u)
    if self.b.remaining() > 0 {
      let e = self.d.read_entry(self.b, u)
      if e.tag != 0U {
        self.last_children = e.children
        self.last_unit = e.tag == TAG_COMPILE_UNIT || e.tag == TAG_PARTIAL_UNIT
        let ranges = self.d.ranges(e)
        for pair in ranges {
          if pair.0 <= pc && pc < pair.1 {
            return e
          }
        }
      }
    }
    u_idx += 1
  }
  raise UnknownPC
}

///|
fn Data::base_address_for_entry(
  self : Data,
  e : Entry,
) -> (Entry, UInt64) raise DwarfError {
  let cu = if e.tag == TAG_COMPILE_UNIT {
    e
  } else {
    let i = self.offset_to_unit(e.offset)
    if i < 0 {
      raise Decode("info", e.offset, "no unit for entry")
    }
    let u = self.units[i]
    self.collect_dwarf5_base_offsets(u)
    let b = Buf::new(self.big_endian, u.format(), "info", u.off, u.data)
    self.read_entry(b, u)
  }
  match cu.val(ATTR_ENTRY_PC) {
    Some(Addr(a)) => (cu, a)
    _ =>
      match cu.val(ATTR_LOW_PC) {
        Some(Addr(a)) => (cu, a)
        _ => (cu, 0UL)
      }
  }
}

///|
fn Data::dwarf2_ranges(
  self : Data,
  u : CompileUnit,
  init_base : UInt64,
  ranges_off : Int64,
  ret : Array[(UInt64, UInt64)],
) -> Array[(UInt64, UInt64)] raise DwarfError {
  if ranges_off < 0L || ranges_off > self.ranges.length().to_int64() {
    raise Decode("ranges", 0UL, "invalid range offset")
  }
  let b = Buf::new(
    self.big_endian,
    u.format(),
    "ranges",
    ranges_off.reinterpret_as_uint64(),
    self.ranges[ranges_off.to_int():],
  )
  let max_addr : UInt64 = match u.asize {
    1 => 0xFFUL
    2 => 0xFFFFUL
    4 => 0xFFFF_FFFFUL
    8 => 0xFFFF_FFFF_FFFF_FFFFUL
    _ => raise b.err("unknown address size")
  }
  let mut base = init_base
  while b.remaining() > 0 {
    let low = b.addr()
    let high = b.addr()
    if low == 0UL && high == 0UL {
      break
    }
    if low == max_addr {
      base = high
    } else {
      ret.push((base + low, base + high))
    }
  }
  ret
}

///|
fn Data::dwarf5_ranges(
  self : Data,
  u : CompileUnit,
  cu : Entry,
  init_base : UInt64,
  ranges_off : Int64,
  ret : Array[(UInt64, UInt64)],
) -> Array[(UInt64, UInt64)] raise DwarfError {
  if ranges_off < 0L || ranges_off > self.rng_lists.length().to_int64() {
    raise Decode("rnglists", 0UL, "invalid rnglist offset")
  }
  let addr_base : UInt64 = match cu.val(ATTR_ADDR_BASE) {
    Some(Int(v)) => v.reinterpret_as_uint64()
    _ => 0UL
  }
  let b = Buf::new(self.big_endian, u.format(), "rnglists", 0UL, self.rng_lists)
  b.skip_u64(ranges_off.reinterpret_as_uint64())
  let mut base = init_base
  while true {
    let opcode = b.uint8()
    if opcode == RLE_END_OF_LIST {
      return ret
    } else if opcode == RLE_BASE_ADDRESSX {
      let base_idx = b.uleb128()
      base = self.debug_addr(u.format(), addr_base, base_idx)
    } else if opcode == RLE_STARTX_ENDX {
      let start_idx = b.uleb128()
      let end_idx = b.uleb128()
      let start = self.debug_addr(u.format(), addr_base, start_idx)
      let end = self.debug_addr(u.format(), addr_base, end_idx)
      ret.push((start, end))
    } else if opcode == RLE_STARTX_LENGTH {
      let start_idx = b.uleb128()
      let len = b.uleb128()
      let start = self.debug_addr(u.format(), addr_base, start_idx)
      ret.push((start, start + len))
    } else if opcode == RLE_OFFSET_PAIR {
      let off1 = b.uleb128()
      let off2 = b.uleb128()
      ret.push((base + off1, base + off2))
    } else if opcode == RLE_BASE_ADDRESS {
      base = b.addr()
    } else if opcode == RLE_START_END {
      let start = b.addr()
      let end = b.addr()
      ret.push((start, end))
    } else if opcode == RLE_START_LENGTH {
      let start = b.addr()
      let len = b.uleb128()
      ret.push((start, start + len))
    } else {
      raise b.err("unknown rnglists opcode \{opcode.to_int()}")
    }
  }
  ret
}

///|
/// Return the `[low, high)` PC ranges covered by entry `e`.
pub fn Data::ranges(
  self : Data,
  e : Entry,
) -> Array[(UInt64, UInt64)] raise DwarfError {
  let ret : Array[(UInt64, UInt64)] = []
  let (low, has_low) = match e.val(ATTR_LOW_PC) {
    Some(Addr(a)) => (a, true)
    _ => (0UL, false)
  }
  let (high, has_high) = match e.attr_field(ATTR_HIGH_PC) {
    Some(hf) =>
      match (hf.class, hf.val) {
        (Address, Addr(h)) => (h, true)
        (Constant, Int(off)) => (low + off.reinterpret_as_uint64(), true)
        _ => (0UL, false)
      }
    None => (0UL, false)
  }
  if has_low && has_high {
    ret.push((low, high))
  }
  let uidx = self.offset_to_unit(e.offset)
  if uidx < 0 {
    return ret
  }
  let u = self.units[uidx]
  if u.vers >= 5 && !self.rng_lists.is_empty() {
    match e.attr_field(ATTR_RANGES) {
      None => return ret
      Some(field) =>
        match (field.class, field.val) {
          (RangeListPtr, Int(r)) => {
            let (cu, base) = self.base_address_for_entry(e)
            return self.dwarf5_ranges(u, cu, base, r, ret)
          }
          (RngList, UInt(r)) => {
            let (cu, base) = self.base_address_for_entry(e)
            return self.dwarf5_ranges(
              u,
              cu,
              base,
              r.reinterpret_as_int64(),
              ret,
            )
          }
          _ => return ret
        }
    }
  }
  match e.val(ATTR_RANGES) {
    Some(Int(r)) if !self.ranges.is_empty() => {
      let (_, base) = self.base_address_for_entry(e)
      return self.dwarf2_ranges(u, base, r, ret)
    }
    _ => ()
  }
  ret
}
