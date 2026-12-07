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
test "DWARF v4 DIE reader, skip_children, seek, ranges, and line table" {
  // Hand-crafted minimal valid DWARF v4 64-bit LE compilation unit:
  // Abbrev 1: DW_TAG_compile_unit (0x11), children=1
  //   DW_AT_name (0x03) DW_FORM_string (0x08)
  //   DW_AT_comp_dir (0x1b) DW_FORM_string (0x08)
  //   DW_AT_low_pc (0x11) DW_FORM_addr (0x01)
  //   DW_AT_high_pc (0x12) DW_FORM_data4 (0x06)
  //   DW_AT_stmt_list (0x10) DW_FORM_sec_offset (0x17)
  // Abbrev 2: DW_TAG_subprogram (0x2e), children=0
  //   DW_AT_name (0x03) DW_FORM_string (0x08)
  //   DW_AT_low_pc (0x11) DW_FORM_addr (0x01)
  //   DW_AT_high_pc (0x12) DW_FORM_data4 (0x06)
  let abbrev : Bytes = b"\x01\x11\x01\x03\x08\x1b\x08\x11\x01\x12\x06\x10\x17\x00\x00\x02\x2e\x00\x03\x08\x11\x01\x12\x06\x00\x00\x00"
  // CU body:
  //   abbrev=1, name="app.c\0", comp_dir="/work\0", low_pc=0x1000 (8B), high_pc=0x40 (4B), stmt_list=0 (4B)
  //   abbrev=2, name="main\0", low_pc=0x1000 (8B), high_pc=0x20 (4B)
  //   end-of-children = 0x00
  // Header after length (7 bytes): vers=4 (2B), abbrev_off=0 (4B), asize=8 (1B)
  // Body = 1 + 6 + 6 + 8 + 4 + 4 + 1 + 5 + 8 + 4 + 1 = 48 bytes -> unit_length = 7 + 48 = 55 = 0x37
  let info : Bytes = b"\x37\x00\x00\x00\x04\x00\x00\x00\x00\x00\x08\x01app.c\x00/work\x00\x00\x10\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00\x00\x00\x00\x00\x02main\x00\x00\x10\x00\x00\x00\x00\x00\x00\x20\x00\x00\x00\x00"
  // Minimal DWARF v4 line table:
  //   unit_length = 45 (0x2d)
  //   version = 4 (2B)
  //   header_length = 26 (4B) -> after header_length:
  //     min_inst=1, max_ops=1, default_is_stmt=1, line_base=-5 (0xfb), line_range=14, opcode_base=13
  //     12 standard opcode lengths: 0,1,1,1,1,0,0,0,1,0,0,1
  //     include_dirs = \0 (1B)
  //     files = "app.c\0", dir=0, mtime=0, size=0, terminator=\0 (10B)
  //     total header_length = 6 + 12 + 1 + 10 = 29 (0x1d)
  //   program (16B):
  //     DW_LNE_set_address (0, 9, 2, 0x1000 as 8B) = 11B
  //     DW_LNS_advance_line (3, 9) -> line = 1 + 9 = 10 (2B)
  //     DW_LNS_copy (1) (1B)
  //     DW_LNS_advance_pc (2, 0x20) (2B)
  //     DW_LNE_end_sequence (0, 1, 1) (3B) -> 11+2+1+2+3 = 19B
  //   unit_length = 2 + 4 + 29 + 19 = 54 (0x36)
  let line : Bytes = b"\x36\x00\x00\x00\x04\x00\x1d\x00\x00\x00\x01\x01\x01\xfb\x0e\x0d\x00\x01\x01\x01\x01\x00\x00\x00\x01\x00\x00\x01\x00app.c\x00\x00\x00\x00\x00\x00\x09\x02\x00\x10\x00\x00\x00\x00\x00\x00\x03\x09\x01\x02\x20\x00\x01\x01"
  let d = @dwarf.Data::new(abbrev~, info~, line~)
  inspect(d.unit_count(), content="1")
  let r = d.reader()
  inspect(r.address_size(), content="8")
  inspect(r.is_big_endian(), content="false")
  let cu = match r.next() {
    Some(e) => e
    None => abort("missing CU")
  }
  @test.assert_eq(cu.tag, @dwarf.TAG_COMPILE_UNIT)
  @test.assert_eq(cu.val(@dwarf.ATTR_NAME), Some(Str("app.c")))
  @test.assert_eq(d.ranges(cu), [(0x1000UL, 0x1040UL)])
  // Verify seek_pc locates the CU and positions at children
  let cu2 = r.seek_pc(0x1010UL)
  @test.assert_eq(cu2.tag, @dwarf.TAG_COMPILE_UNIT)
  let sub = match r.next() {
    Some(e) => e
    None => abort("missing subprogram")
  }
  @test.assert_eq(sub.tag, @dwarf.TAG_SUBPROGRAM)
  @test.assert_eq(sub.val(@dwarf.ATTR_NAME), Some(Str("main")))
  @test.assert_eq(d.ranges(sub), [(0x1000UL, 0x1020UL)])
  // Verify skip_children on CU skips past end of unit
  r.seek(0UL)
  ignore(r.next())
  r.skip_children()
  @test.assert_eq(r.next(), None)
  // Verify LineReader
  let lr = match d.line_reader(cu) {
    Some(lr) => lr
    None => abort("missing line reader")
  }
  inspect(lr.files().length(), content="2")
  let pos0 = lr.tell()
  let row0 = match lr.next() {
    Some(e) => e
    None => abort("missing line row 0")
  }
  inspect(row0.address, content="4096")
  inspect(row0.line, content="10")
  inspect(row0.end_sequence, content="false")
  @test.assert_eq(
    row0.file,
    Some({ name: "/work/app.c", mtime: 0UL, length: 0UL, }),
  )
  lr.seek(pos0)
  let found = lr.seek_pc(0x1000UL)
  inspect(found.line, content="10")
  inspect(@dwarf.tag_name(@dwarf.TAG_SUBPROGRAM), content="Subprogram")
  inspect(@dwarf.attr_name(@dwarf.ATTR_NAME), content="Name")
}

///|
test "DWARF adversarial: truncated info, bad version, LEB128 overflow, huge DWARF5 line file count" {
  let e1 = try {
    ignore(@dwarf.Data::new(info=b"\x01\x02"))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(e1, content="decoding dwarf section info at offset 2: too short")

  // LEB128 overflow (>10 continuation bytes) in abbrev
  let bad_abbrev : Bytes = b"\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x01"
  let minimal_info : Bytes = b"\x07\x00\x00\x00\x04\x00\x00\x00\x00\x00\x08"
  let e2 = try {
    ignore(@dwarf.Data::new(abbrev=bad_abbrev, info=minimal_info))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(
    e2,
    content="decoding dwarf section abbrev at offset 0: varint overflow",
  )

  // Malicious DWARF 5 line table claiming huge directory count (0x10000000) in tiny buffer
  let abbrev2 : Bytes = b"\x01\x11\x00\x10\x17\x00\x00\x00"
  let info2 : Bytes = b"\x0c\x00\x00\x00\x04\x00\x00\x00\x00\x00\x08\x01\x00\x00\x00\x00"
  // DWARF 5 line header with dir_fmt count=1 (LNCT_PATH, FORM_STRING), dir_count = 0x1000000 (ULEB128: 0x80 0x80 0x80 0x08)
  let bomb_line : Bytes = b"\x21\x00\x00\x00\x05\x00\x08\x00\x19\x00\x00\x00\x01\x01\x01\xfb\x0e\x0d\x00\x01\x01\x01\x01\x00\x00\x00\x01\x00\x00\x01\x01\x01\x08\x80\x80\x80\x08"
  let d2 = @dwarf.Data::new(abbrev=abbrev2, info=info2, line=bomb_line)
  let r2 = d2.reader()
  let cu = match r2.next() {
    Some(e) => e
    None => abort("missing cu")
  }
  let e3 = try {
    ignore(d2.line_reader(cu))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(
    e3,
    content="decoding dwarf section line at offset 0: directory count exceeds section size",
  )
}

///|
test "DWARF regression: P0-1 18-byte line underflow, P0-4 empty-fmt bomb, P0-5/P0-6 DWARF5 base offsets, P2-3/P2-5" {
  // P0-1: 18-byte .debug_line with unit_len=2, vers=4, header_len=0 must raise Decode, never panic
  let abbrev : Bytes = b"\x01\x11\x00\x10\x17\x00\x00\x00"
  let info : Bytes = b"\x0c\x00\x00\x00\x04\x00\x00\x00\x00\x00\x08\x01\x00\x00\x00\x00"
  let line_underflow : Bytes = b"\x02\x00\x00\x00\x04\x00\x00\x00\x00\x00\x01\x01\x01\xfb\x0e\x01\x00\x00"
  let d = @dwarf.Data::new(abbrev~, info~, line=line_underflow)
  let r = d.reader()
  let cu = match r.next() {
    Some(e) => e
    None => abort("missing cu")
  }
  let e_underflow = try {
    ignore(d.line_reader(cu))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(
    e_underflow,
    content="decoding dwarf section line at offset 6: underflow",
  )

  // P0-4 #4: DWARF 5 empty-format line header (dir_fmt=0, dir_count=0x100000) must fail
  let empty_fmt_line : Bytes = b"\x20\x00\x00\x00\x05\x00\x08\x00\x18\x00\x00\x00\x01\x01\x01\xfb\x0e\x0d\x00\x01\x01\x01\x01\x00\x00\x00\x01\x00\x00\x01\x00\x80\x80\x40\x00\x00"
  let d_ef = @dwarf.Data::new(abbrev~, info~, line=empty_fmt_line)
  let cu_ef = match d_ef.reader().next() {
    Some(e) => e
    None => abort("missing cu")
  }
  let e_ef = try {
    ignore(d_ef.line_reader(cu_ef))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(
    e_ef,
    content="decoding dwarf section line at offset 0: directory count exceeds section size",
  )

  // P0-6: DWARF 5 CU using DW_FORM_strx1 on CU DIE itself with DW_AT_str_offsets_base = 8
  // Abbrev 1: DW_TAG_compile_unit (0x11), children=0
  //   DW_AT_name (0x03) DW_FORM_strx1 (0x25)
  //   DW_AT_str_offsets_base (0x72) DW_FORM_sec_offset (0x17)
  let d5_abbrev : Bytes = b"\x01\x11\x00\x03\x25\x72\x17\x00\x00\x00"
  // DWARF 5 CU header: unit_len=14, vers=5, utype=1(compile), asize=8, abbrev_off=0 (4B) -> header after len = 8B
  // Body: abbrev=1 (1B), name_idx=0 (1B), str_offsets_base=8 (4B) -> total = 14B (0x0e)
  let d5_info : Bytes = b"\x0e\x00\x00\x00\x05\x00\x01\x08\x00\x00\x00\x00\x01\x00\x08\x00\x00\x00"
  // .debug_str_offsets: 8-byte header (garbage 0xFFs) + entry 0 = offset 0 (4B LE)
  let d5_stroff : Bytes = b"\xff\xff\xff\xff\xff\xff\xff\xff\x00\x00\x00\x00"
  let d5_str : Bytes = b"hello_d5.c\x00"
  let d5 = @dwarf.Data::new(abbrev=d5_abbrev, info=d5_info, str=d5_str)
  d5.add_section(".debug_str_offsets", d5_stroff)
  let cu5 = match d5.reader().next() {
    Some(e) => e
    None => abort("missing DWARF5 CU")
  }
  @test.assert_eq(cu5.val(@dwarf.ATTR_NAME), Some(Str("hello_d5.c")))

  // P0-5: negative DW_AT_str_offsets_base (-8 via DW_FORM_sdata) must NOT underflow-bypass bounds check
  let d5_bad_abbrev : Bytes = b"\x01\x11\x00\x03\x25\x72\x0d\x00\x00\x00"
  // SLEB128(-8) = 0x78 (1 byte) -> unit_len = 8 + 3 = 11 (0x0b)
  let d5_bad_info : Bytes = b"\x0b\x00\x00\x00\x05\x00\x01\x08\x00\x00\x00\x00\x01\x02\x78"
  let d5_bad = @dwarf.Data::new(
    abbrev=d5_bad_abbrev,
    info=d5_bad_info,
    str=d5_str,
  )
  d5_bad.add_section(".debug_str_offsets", d5_stroff)
  let e_bad_base = try {
    ignore(d5_bad.reader().next())
    ""
  } catch {
    err => err.to_string()
  }
  inspect(
    e_bad_base,
    content="decoding dwarf section str_offsets at offset 0: DW_FORM_strx offset out of range",
  )

  // P2-3: non-zero segment_selector_size and opcode_base == 0 rejected
  let bad_seg_line : Bytes = b"\x10\x00\x00\x00\x05\x00\x08\x02\x08\x00\x00\x00\x01\x01\x01\xfb\x0e\x01\x00\x00"
  let d_seg = @dwarf.Data::new(abbrev~, info~, line=bad_seg_line)
  let cu_seg = match d_seg.reader().next() {
    Some(e) => e
    None => abort("missing cu")
  }
  let e_seg = try {
    ignore(d_seg.line_reader(cu_seg))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(
    e_seg,
    content="decoding dwarf section line at offset 0: non-zero segment_selector_size not supported",
  )

  // P0-A: zero-attribute Abbrev entries must be charged against MAX_ABBREV_FIELDS_TOTAL
  // 2000 0-attr abbrev entries (5 bytes each: id=1..127, tag=0x11, children=0, attr=0, form=0) + 0x00
  // with 300 units at distinct offsets -> 300 * 1850 = 555,000 > 524,288 -> rejected cleanly!
  let n_abbrevs = 2000
  let abbrev_bomb = FixedArray::make(n_abbrevs * 5 + 1, b'\x00')
  for i = 0; i < n_abbrevs; i = i + 1 {
    let p = i * 5
    abbrev_bomb[p] = (i % 120 + 1).to_byte()
    abbrev_bomb[p + 1] = b'\x11'
    abbrev_bomb[p + 2] = b'\x00'
    abbrev_bomb[p + 3] = b'\x00'
    abbrev_bomb[p + 4] = b'\x00'
  }
  let n_units = 350
  let info_bomb = FixedArray::make(n_units * 11, b'\x00')
  for i = 0; i < n_units; i = i + 1 {
    let p = i * 11
    info_bomb[p] = b'\x07' // unit_len = 7
    info_bomb[p + 4] = b'\x04' // vers = 4
    let aoff = i * 5
    info_bomb[p + 6] = (aoff & 0xFF).to_byte()
    info_bomb[p + 7] = ((aoff >> 8) & 0xFF).to_byte()
    info_bomb[p + 10] = b'\x08' // asize = 8
  }
  let e_ab = try {
    ignore(
      @dwarf.Data::new(
        abbrev=Bytes::from_array(abbrev_bomb),
        info=Bytes::from_array(info_bomb),
      ),
    )
    ""
  } catch {
    err => err.to_string()
  }
  assert_true(e_ab.contains("abbreviation table exceeds maximum entry budget"))

  // P1-B: DWARF 5 read_lnct with unknown LNCT + FORM_LINE_STRP must NOT decode/amplify uncharged strings
  // 16 KiB string in .debug_line_str, dir_fmt = [(0x99, FORM_LINE_STRP)], dir_count = 10 -> succeeds without charging or failing,
  // and if LNCT_PATH + FORM_LINE_STRP repeats 1100 times (> 16 MiB), it triggers the string budget cleanly!
  let big_lstr = FixedArray::make(16385, b'A')
  big_lstr[16384] = b'\x00'
  // DWARF 5 line header with dir_fmt = [(LNCT_PATH=1, FORM_LINE_STRP=0x1f), (LNCT_PATH=1, FORM_STRING=0x08)],
  // dir_count = 1100 (ULEB128: 0xCC 0x08), each entry = [off=0 (4B LE), "" (1B \0)] = 5 bytes -> 5500 bytes
  let dir_cnt = 1100
  let hdr_prefix : Bytes = b"\x01\x01\x01\xfb\x0e\x0d\x00\x01\x01\x01\x01\x00\x00\x00\x01\x00\x00\x01\x02\x01\x1f\x01\x08\xcc\x08"
  let hdr_len = hdr_prefix.length() + dir_cnt * 5 + 2
  let unit_len = 2 + 1 + 1 + 4 + hdr_len
  let line_bomb = FixedArray::make(4 + unit_len, b'\x00')
  line_bomb[0] = (unit_len & 0xFF).to_byte()
  line_bomb[1] = ((unit_len >> 8) & 0xFF).to_byte()
  line_bomb[4] = b'\x05' // vers = 5
  line_bomb[6] = b'\x08' // addrsize = 8
  line_bomb[8] = (hdr_len & 0xFF).to_byte()
  line_bomb[9] = ((hdr_len >> 8) & 0xFF).to_byte()
  for i = 0; i < hdr_prefix.length(); i = i + 1 {
    line_bomb[12 + i] = hdr_prefix[i]
  }
  let d_lnct = @dwarf.Data::new(
    abbrev~,
    info~,
    line=Bytes::from_array(line_bomb),
  )
  d_lnct.add_section(".debug_line_str", Bytes::from_array(big_lstr))
  let cu_lnct = match d_lnct.reader().next() {
    Some(e) => e
    None => abort("missing cu")
  }
  let e_lnct = try {
    ignore(d_lnct.line_reader(cu_lnct))
    ""
  } catch {
    err => err.to_string()
  }
  assert_true(e_lnct.contains("line table string memory limit exceeded"))

  // path_join ".." collapse regression: 16 KiB dir + 1100 ".." file entries must still hit string budget
  // DWARF 4 line header with include_dir = "/" + "A"*16384, and 1100 files ("..\0", dir=1, mtime=0, len=0) = 6B each
  let dir_len = 16385 // "/" + 16384 'A's
  let n_dots = 1100
  let d4_hdr_len = 6 + 12 + (dir_len + 1) + 1 + n_dots * 6 + 1
  let d4_unit_len = 2 + 4 + d4_hdr_len
  let dot_line = FixedArray::make(4 + d4_unit_len, b'\x00')
  dot_line[0] = (d4_unit_len & 0xFF).to_byte()
  dot_line[1] = ((d4_unit_len >> 8) & 0xFF).to_byte()
  dot_line[2] = ((d4_unit_len >> 16) & 0xFF).to_byte()
  dot_line[4] = b'\x04' // vers = 4
  dot_line[6] = (d4_hdr_len & 0xFF).to_byte()
  dot_line[7] = ((d4_hdr_len >> 8) & 0xFF).to_byte()
  dot_line[8] = ((d4_hdr_len >> 16) & 0xFF).to_byte()
  let d4_fixed : Bytes = b"\x01\x01\x01\xfb\x0e\x0d\x00\x01\x01\x01\x01\x00\x00\x00\x01\x00\x00\x01"
  for i = 0; i < d4_fixed.length(); i = i + 1 {
    dot_line[10 + i] = d4_fixed[i]
  }
  let mut lp = 10 + d4_fixed.length()
  dot_line[lp] = b'/'
  for i = 1; i < dir_len; i = i + 1 {
    dot_line[lp + i] = b'A'
  }
  lp += dir_len + 2 // dir NUL + include_dirs terminator NUL
  for _i = 0; _i < n_dots; _i = _i + 1 {
    dot_line[lp] = b'.'
    dot_line[lp + 1] = b'.'
    dot_line[lp + 2] = b'\x00'
    dot_line[lp + 3] = b'\x01' // dir index 1
    dot_line[lp + 4] = b'\x00'
    dot_line[lp + 5] = b'\x00'
    lp += 6
  }
  let d_dot = @dwarf.Data::new(abbrev~, info~, line=Bytes::from_array(dot_line))
  let cu_dot = match d_dot.reader().next() {
    Some(e) => e
    None => abort("missing cu")
  }
  let e_dot = try {
    ignore(d_dot.line_reader(cu_dot))
    ""
  } catch {
    err => err.to_string()
  }
  assert_true(e_dot.contains("line table string memory limit exceeded"))
}

///|
test "DWARF regression: Opus P0-1 strp cache, P0-2 600-CU C++, P1-6 sticky error" {
  // Opus P0-1: 400 DIEs all pointing DW_FORM_strp at offset 0 of a 64 KiB string
  // must resolve cleanly via str_cache without quadratic re-decoding.
  let big_str = FixedArray::make(65537, b'S')
  big_str[65536] = b'\x00'
  // Abbrev 1: TAG_COMPILE_UNIT (0x11), children=0, ATTR_NAME(0x03) FORM_STRP(0x0E)
  let abbrev : Bytes = b"\x01\x11\x00\x03\x0E\x00\x00\x00"
  let n_dies = 400
  let body_len = 7 + n_dies * 5
  let info = FixedArray::make(4 + body_len, b'\x00')
  info[0] = (body_len & 0xFF).to_byte()
  info[1] = ((body_len >> 8) & 0xFF).to_byte()
  info[4] = b'\x04' // vers = 4
  info[10] = b'\x08' // asize = 8
  for i = 0; i < n_dies; i = i + 1 {
    info[11 + i * 5] = b'\x01'
  }
  let d = @dwarf.Data::new(
    abbrev~,
    info=Bytes::from_array(info),
    str=Bytes::from_array(big_str),
  )
  let r = d.reader()
  let mut count = 0
  while r.next() is Some(e) {
    assert_true(e.val(@dwarf.ATTR_NAME) is Some(Str(_)))
    count += 1
  }
  inspect(count, content="400")

  // Single string > 1 MiB in .debug_str is rejected cleanly
  let huge_str = FixedArray::make(1048578, b'X')
  huge_str[1048577] = b'\x00'
  let d_huge = @dwarf.Data::new(
    abbrev~,
    info=Bytes::from_array(info),
    str=Bytes::from_array(huge_str),
  )
  let e_huge = try {
    ignore(d_huge.reader().next())
    ""
  } catch {
    err => err.to_string()
  }
  assert_true(e_huge.contains("string attribute exceeds maximum length"))

  // Opus P0-2: 600 independent CUs (each with its own 100-entry × 10-attr abbrev table = 600,000 fields)
  // must succeed because the abbrev field budget scales with abbrev.length().
  let cu_count = 600
  let abbrev_per_cu = 100
  let attrs_per_abbrev = 10
  let cu_ab_len = abbrev_per_cu * (3 + attrs_per_abbrev * 2 + 2) + 1
  let big_ab = FixedArray::make(cu_count * cu_ab_len, b'\x00')
  let big_info = FixedArray::make(cu_count * 11, b'\x00')
  for cu = 0; cu < cu_count; cu = cu + 1 {
    let ab_base = cu * cu_ab_len
    for a = 0; a < abbrev_per_cu; a = a + 1 {
      let p = ab_base + a * 25
      big_ab[p] = (a + 1).to_byte()
      big_ab[p + 1] = b'\x11'
      big_ab[p + 2] = b'\x00'
      for k = 0; k < attrs_per_abbrev; k = k + 1 {
        big_ab[p + 3 + k * 2] = b'\x03'
        big_ab[p + 4 + k * 2] = b'\x19' // FORM_FLAG_PRESENT
      }
    }
    let ip = cu * 11
    big_info[ip] = b'\x07' // unit_len = 7
    big_info[ip + 4] = b'\x04' // vers = 4
    big_info[ip + 6] = (ab_base & 0xFF).to_byte()
    big_info[ip + 7] = ((ab_base >> 8) & 0xFF).to_byte()
    big_info[ip + 8] = ((ab_base >> 16) & 0xFF).to_byte()
    big_info[ip + 9] = ((ab_base >> 24) & 0xFF).to_byte()
    big_info[ip + 10] = b'\x08' // asize = 8
  }
  let d_cpp = @dwarf.Data::new(
    abbrev=Bytes::from_array(big_ab),
    info=Bytes::from_array(big_info),
  )
  inspect(d_cpp.unit_count(), content="600")

  // Opus P1-6: Reader errors must be sticky until seek()
  let bad_info : Bytes = b"\x08\x00\x00\x00\x04\x00\x00\x00\x00\x00\x08\x63"
  let d_bad = @dwarf.Data::new(abbrev~, info=bad_info)
  let rb = d_bad.reader()
  let e1 = try {
    ignore(rb.next())
    ""
  } catch {
    err => err.to_string()
  }
  let e2 = try {
    ignore(rb.next())
    ""
  } catch {
    err => err.to_string()
  }
  assert_true(e1.contains("unknown abbreviation table index"))
  @test.assert_eq(e1, e2)

  // Sticky error in seek_pc on corrupt unit: Decode error persists on next()
  let r_sp = d_bad.reader()
  let sp_e1 = try {
    ignore(r_sp.seek_pc(0x100UL))
    ""
  } catch {
    err => err.to_string()
  }
  let sp_e2 = try {
    ignore(r_sp.next())
    ""
  } catch {
    err => err.to_string()
  }
  assert_true(sp_e1.contains("unknown abbreviation table index"))
  @test.assert_eq(sp_e1, sp_e2)

  // Shared ranges_cache + bounding box: 2000 CUs pointing DW_AT_ranges = 0 at a 1024-entry .debug_ranges
  // must NOT duplicate arrays or blow memory on seek_pc!
  // Abbrev 1: TAG_COMPILE_UNIT (0x11), children=0, ATTR_RANGES (0x55) FORM_SEC_OFFSET (0x17)
  let ab_rng : Bytes = b"\x01\x11\x00\x55\x17\x00\x00\x00"
  let n_rng_cus = 2000
  // Each DWARF4 CU: 4B unit_len (12) + 2B vers (4) + 4B abbrev_off (0) + 1B asize (8) + 1B abbrev_id (1) + 4B ranges_off (0) = 16B
  let rng_info = FixedArray::make(n_rng_cus * 16, b'\x00')
  for i = 0; i < n_rng_cus; i = i + 1 {
    let p = i * 16
    rng_info[p] = b'\x0C'
    rng_info[p + 4] = b'\x04'
    rng_info[p + 10] = b'\x08'
    rng_info[p + 11] = b'\x01'
  }
  // 1024 range pairs [0x1000+2i, 0x1001+2i) + (0, 0) terminator (16B each)
  let rng_sec = FixedArray::make(1025 * 16, b'\x00')
  for i = 0; i < 1024; i = i + 1 {
    let lo = 0x1000 + i * 2
    let hi = lo + 1
    let p = i * 16
    rng_sec[p] = (lo & 0xFF).to_byte()
    rng_sec[p + 1] = ((lo >> 8) & 0xFF).to_byte()
    rng_sec[p + 8] = (hi & 0xFF).to_byte()
    rng_sec[p + 9] = ((hi >> 8) & 0xFF).to_byte()
  }
  let d_rng = @dwarf.Data::new(
    abbrev=ab_rng,
    info=Bytes::from_array(rng_info),
    ranges=Bytes::from_array(rng_sec),
  )
  let e_miss = try {
    ignore(d_rng.reader().seek_pc(0x9999UL))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(e_miss, content="dwarf: unknown PC")

  // O(1) skip_children on LAST CU: trailing corrupt child bytes inside last CU are never decoded
  // Abbrev 1: TAG_COMPILE_UNIT (0x11), children=1, no attrs
  let ab_skip : Bytes = b"\x01\x11\x01\x00\x00\x00"
  // CU with unit_len=9 (7B header + 1B abbrev_id=1 + 1B invalid abbrev_id=99)
  let info_skip : Bytes = b"\x09\x00\x00\x00\x04\x00\x00\x00\x00\x00\x08\x01\x63"
  let d_skip = @dwarf.Data::new(abbrev=ab_skip, info=info_skip)
  let r_skip = d_skip.reader()
  let cu_skip = match r_skip.next() {
    Some(e) => e
    None => abort("missing cu")
  }
  @test.assert_eq(cu_skip.tag, @dwarf.TAG_COMPILE_UNIT)
  r_skip.skip_children()
  // Jumped straight to EOF without decoding byte 0x63
  @test.assert_eq(r_skip.next(), None)

  // Base-address selection records (low == max_addr) must be charged against decoded_range_entries!
  // 200 CUs at staggered offsets into a 16 KiB .debug_ranges full of base-address records (8B each on 32-bit -> 2048 records)
  // -> 200 * ~1948 = ~389k > MIN_TOTAL_RANGE_ENTRIES (131k + 4k) -> rejected cleanly!
  let n_base_recs = 2000
  let base_rng = FixedArray::make((n_base_recs + 1) * 8, b'\x00')
  for i = 0; i < n_base_recs; i = i + 1 {
    let p = i * 8
    base_rng[p] = b'\xFF'
    base_rng[p + 1] = b'\xFF'
    base_rng[p + 2] = b'\xFF'
    base_rng[p + 3] = b'\xFF'
  }
  let n_base_cus = 150
  let base_info = FixedArray::make(n_base_cus * 16, b'\x00')
  for i = 0; i < n_base_cus; i = i + 1 {
    let p = i * 16
    base_info[p] = b'\x0C'
    base_info[p + 4] = b'\x04'
    base_info[p + 10] = b'\x04' // asize = 4
    base_info[p + 11] = b'\x01'
    let roff = i * 8
    base_info[p + 12] = (roff & 0xFF).to_byte()
    base_info[p + 13] = ((roff >> 8) & 0xFF).to_byte()
  }
  let d_base = @dwarf.Data::new(
    abbrev=ab_rng,
    info=Bytes::from_array(base_info),
    ranges=Bytes::from_array(base_rng),
  )
  let e_base = try {
    ignore(d_base.reader().seek_pc(0x100UL))
    ""
  } catch {
    err => err.to_string()
  }
  assert_true(e_base.contains("range list entries exceed maximum budget"))

  // Binary search on wide [0x1000, 0xFFFF_FFFF_FFFF_FFFE) cached range list with gap at 0x5000
  let wide_rng = FixedArray::make(3 * 16, b'\x00')
  // Pair 0: [0x1000, 0x2000)
  wide_rng[1] = b'\x10'
  wide_rng[9] = b'\x20'
  // Pair 1: [0x8000, 0x9000)
  wide_rng[16 + 1] = b'\x80'
  wide_rng[16 + 9] = b'\x90'
  let wide_info : Bytes = b"\x0C\x00\x00\x00\x04\x00\x00\x00\x00\x00\x08\x01\x00\x00\x00\x00"
  let d_wide = @dwarf.Data::new(
    abbrev=ab_rng,
    info=wide_info,
    ranges=Bytes::from_array(wide_rng),
  )
  @test.assert_eq(
    d_wide.reader().seek_pc(0x1500UL).tag,
    @dwarf.TAG_COMPILE_UNIT,
  )
  @test.assert_eq(
    d_wide.reader().seek_pc(0x8500UL).tag,
    @dwarf.TAG_COMPILE_UNIT,
  )
  let e_gap = try {
    ignore(d_wide.reader().seek_pc(0x5000UL))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(e_gap, content="dwarf: unknown PC")

  // Data::contains_pc is zero-copy O(log K) across repeated cache hits, while Data::ranges
  // enforces the materialized-entry budget (MAX_TOTAL_RANGE_ENTRIES) across repeated cache hits.
  let cu_rng = match d_rng.reader().next() {
    Some(e) => e
    None => abort("missing cu")
  }
  for _i = 0; _i < 1000; _i = _i + 1 {
    @test.assert_eq(d_rng.contains_pc(cu_rng, 0x1000UL), true)
    @test.assert_eq(d_rng.contains_pc(cu_rng, 0x9999UL), false)
  }
  let mut mat_err = ""
  for _i = 0; _i < 600; _i = _i + 1 {
    ignore(d_rng.ranges(cu_rng)) catch {
      err => {
        mat_err = err.to_string()
        break
      }
    }
  }
  assert_true(
    mat_err.contains("materialized range entries exceed maximum budget"),
  )

  // Sticky error on skip_children() called directly after a failed next()
  let e_skip_sticky = try {
    rb.skip_children()
    ""
  } catch {
    err => err.to_string()
  }
  @test.assert_eq(e_skip_sticky, e1)
}
