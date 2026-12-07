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
test "parse_pc_token and split_pc_tokens edge cases" {
  @test.assert_eq(parse_pc_token("0x0"), Some(0UL))
  @test.assert_eq(
    parse_pc_token("0x1234_5678_9abc_def0"),
    Some(0x1234_5678_9abc_def0UL),
  )
  @test.assert_eq(parse_pc_token("dead_beef"), Some(0xdead_beefUL))
  // Reject underscore-only tokens and >16 hex digits
  @test.assert_eq(parse_pc_token("_"), None)
  @test.assert_eq(parse_pc_token("0x___"), None)
  @test.assert_eq(parse_pc_token("0x1_0000_0000_0000_0000"), None)
  @test.assert_eq(parse_pc_token("nothex"), None)

  let sb = StringBuilder()
  for i = 0; i < 100; i = i + 1 {
    sb.write_string("0x10 ")
  }
  let (toks, trunc) = split_pc_tokens(sb.to_string())
  @test.assert_eq(toks.length(), MAX_PC_TOKENS)
  @test.assert_eq(trunc, true)
}

///|
test "truncate_ui_str enforces length and global budget" {
  let b : Ref[Int32] = { val: 600, }
  let long_s = String::make(700, 'A')
  let t1 = truncate_ui_str(long_s, b)
  @test.assert_eq(t1.length(), MAX_UI_STR_LEN + 1)
  let t2 = truncate_ui_str("hello world", b)
  @test.assert_eq(t2, "hello world")
  // Exhaust remaining budget
  let _ = truncate_ui_str(String::make(200, 'B'), b)
  @test.assert_eq(b.val, 0)
  @test.assert_eq(truncate_ui_str("after", b), "…")
}

///|
test "find_nearest_symbol prefers containing ranges and higher priority" {
  let cands : Array[CandidateSym] = [
    { name: "local_lbl", addr: 0x100UL, size: 0UL, priority: 1, },
    { name: "my_func", addr: 0x100UL, size: 0x40UL, priority: 7, },
    { name: "other_fn", addr: 0x120UL, size: 0x10UL, priority: 7, },
  ]
  @test.assert_eq(find_nearest_symbol(cands, 0x100UL), Some(("my_func", 0UL)))
  @test.assert_eq(
    find_nearest_symbol(cands, 0x110UL),
    Some(("my_func", 0x10UL)),
  )
  @test.assert_eq(
    find_nearest_symbol(cands, 0x124UL),
    Some(("other_fn", 0x4UL)),
  )
}

///|
test "coff_machine_bits and macho_sym_kind" {
  @test.assert_eq(coff_machine_bits(@pe.IMAGE_FILE_MACHINE_AMD64), 64)
  @test.assert_eq(coff_machine_bits(@pe.IMAGE_FILE_MACHINE_ARM64), 64)
  @test.assert_eq(coff_machine_bits(@pe.IMAGE_FILE_MACHINE_I386), 32)
  @test.assert_eq(coff_machine_bits(@pe.IMAGE_FILE_MACHINE_RISCV128), 128)
  @test.assert_eq(macho_sym_kind(b'\x24'), "STAB")
  @test.assert_eq(macho_sym_kind(b'\x01'), "UNDEF EXT")
  @test.assert_eq(macho_sym_kind(b'\x0F'), "EXT")
  @test.assert_eq(macho_sym_kind(b'\x0E'), "LOCAL")
}

///|
test "DWARF demo regressions: DW_AT_abstract_origin, unterminated CU depth reset, and DIE cap" {
  // 1. DW_TAG_inlined_subroutine resolving function name via DW_AT_abstract_origin
  // Abbrev 1: TAG_COMPILE_UNIT (0x11), children=1, low_pc(0x11)=FORM_ADDR(0x01), high_pc(0x12)=FORM_ADDR(0x01)
  // Abbrev 2: TAG_SUBPROGRAM (0x2E), children=0, name(0x03)=FORM_STRING(0x08)
  // Abbrev 3: TAG_INLINED_SUBROUTINE (0x1D), children=0, abstract_origin(0x31)=FORM_REF4(0x13), low_pc(0x11)=FORM_ADDR(0x01), high_pc(0x12)=FORM_ADDR(0x01)
  let abbrev : Bytes = b"\x01\x11\x01\x11\x01\x12\x01\x00\x00\x02\x2E\x00\x03\x08\x00\x00\x03\x1D\x00\x31\x13\x11\x01\x12\x01\x00\x00\x00"
  // CU header: 4B len + 2B vers(4) + 4B abbrev(0) + 1B asize(4) = 11B
  // DIE 1 (CU) at offset 11: id=1 (1B) + low=0x1000 (4B) + high=0x1040 (4B) = 9B (ends at 20)
  // DIE 2 (subprogram) at offset 20: id=2 (1B) + "inlined_fn\0" (11B) = 12B (ends at 32)
  // DIE 3 (inlined_subroutine) at offset 32: id=3 (1B) + ref4=20 (4B) + low=0x1010 (4B) + high=0x1020 (4B) = 13B (ends at 45)
  // Null terminator at offset 45: 0x00 (1B) -> total = 46B, unit_len = 42
  let info = FixedArray::make(46, b'\x00')
  info[0] = b'\x2A' // unit_len = 42
  info[4] = b'\x04' // vers = 4
  info[10] = b'\x04' // asize = 4
  info[11] = b'\x01'
  info[12] = b'\x00'
  info[13] = b'\x10' // low_pc = 0x1000
  info[16] = b'\x40'
  info[17] = b'\x10' // high_pc = 0x1040
  info[20] = b'\x02'
  let fn_bytes : Bytes = b"inlined_fn\x00"
  for i = 0; i < fn_bytes.length(); i = i + 1 {
    info[21 + i] = fn_bytes[i]
  }
  info[32] = b'\x03'
  info[33] = b'\x14' // ref4 = 20 (offset of DIE 2 relative to CU base 0)
  info[37] = b'\x10'
  info[38] = b'\x10' // low_pc = 0x1010
  info[41] = b'\x20'
  info[42] = b'\x10' // high_pc = 0x1020
  let d = @dwarf.Data::new(abbrev~, info=Bytes::from_array(info))
  let cu = d.reader().seek_pc(0x1014UL)
  @test.assert_eq(find_dwarf_function(d, cu, 0x1014UL), "inlined_fn")

  // 2. Unterminated CU 0 (children=1, missing trailing 0x00) followed by CU 1 must reset CU 1 depth to 0
  let ab_unterm : Bytes = b"\x01\x11\x01\x00\x00\x00"
  // Two CUs back-to-back, each 12B: unit_len=8, vers=4, abbrev=0, asize=4, id=1 (no null child terminator!)
  let info_unterm : Bytes = b"\x08\x00\x00\x00\x04\x00\x00\x00\x00\x00\x04\x01\x08\x00\x00\x00\x04\x00\x00\x00\x00\x00\x04\x01"
  let d_unterm = @dwarf.Data::new(abbrev=ab_unterm, info=info_unterm)
  let budget : Ref[Int32] = { val: MAX_UI_JSON_STR_BYTES, }
  let j = build_dwarf_json(Ok(d_unterm), budget)
  match j {
    Object(m) =>
      match m.get("dies") {
        Some(Array([Object(d0), Object(d1)])) => {
          @test.assert_eq(d0.get("depth"), Some(Json::number(0.0)))
          @test.assert_eq(d1.get("depth"), Some(Json::number(0.0)))
        }
        _ => fail("expected 2 CU DIEs")
      }
    _ => fail("expected dwarf JSON object")
  }

  // 3. Non-unit DIE with children past MAX_UI_DIES must respect MAX_UI_DIE_SCANS without unbounded skip
  // Abbrev 1: TAG_COMPILE_UNIT (0x11), children=1, no attrs
  // Abbrev 2: TAG_SUBPROGRAM (0x2E), children=1, no attrs
  // Abbrev 3: TAG_VARIABLE (0x34), children=0, no attrs
  let ab_cap : Bytes = b"\x01\x11\x01\x00\x00\x02\x2E\x01\x00\x00\x03\x34\x00\x00\x00\x00"
  // CU + 500 subprograms each containing 1 variable -> 1500 DIEs (> MAX_UI_DIES=400)
  let n_subs = 500
  let cap_body = 7 + 1 + n_subs * 3 + 1
  let info_cap = FixedArray::make(4 + cap_body, b'\x00')
  info_cap[0] = (cap_body & 0xFF).to_byte()
  info_cap[1] = ((cap_body >> 8) & 0xFF).to_byte()
  info_cap[4] = b'\x04'
  info_cap[10] = b'\x04'
  info_cap[11] = b'\x01' // CU
  for i = 0; i < n_subs; i = i + 1 {
    let p = 12 + i * 3
    info_cap[p] = b'\x02' // subprogram (children=1)
    info_cap[p + 1] = b'\x03' // variable (children=0)
    info_cap[p + 2] = b'\x00' // end subprogram children
  }
  let d_cap = @dwarf.Data::new(abbrev=ab_cap, info=Bytes::from_array(info_cap))
  let budget2 : Ref[Int32] = { val: MAX_UI_JSON_STR_BYTES, }
  let j_cap = build_dwarf_json(Ok(d_cap), budget2)
  match j_cap {
    Object(m) => {
      @test.assert_eq(m.get("dies_truncated"), Some(Json::boolean(true)))
      match m.get("dies") {
        Some(Array(ds)) => @test.assert_eq(ds.length(), MAX_UI_DIES)
        _ => fail("expected dies array")
      }
    }
    _ => fail("expected dwarf JSON object")
  }
}
