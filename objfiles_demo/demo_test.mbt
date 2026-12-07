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
test "inspect_binary rejects unknown bytes cleanly" {
  let out = @objfiles_demo.inspect_binary(b"not-a-binary")
  let parsed = @json.parse(out)
  match parsed {
    Object(m) => {
      @test.assert_eq(m.get("ok"), Some(Json::boolean(false)))
      assert_true(m.get("error") is Some(String(_)))
    }
    _ => fail("expected JSON object")
  }
}

///|
test "symbolize_pc and inspect_fat_slice handle unknown bytes cleanly" {
  let out = @objfiles_demo.symbolize_pc(b"not-a-binary", "0x10 dead_beef", 0)
  let parsed = @json.parse(out)
  match parsed {
    Object(m) => @test.assert_eq(m.get("ok"), Some(Json::boolean(false)))
    _ => fail("expected JSON object")
  }
  let out2 = @objfiles_demo.inspect_fat_slice(b"not-a-binary", 1)
  let parsed2 = @json.parse(out2)
  match parsed2 {
    Object(m) => @test.assert_eq(m.get("ok"), Some(Json::boolean(false)))
    _ => fail("expected JSON object")
  }
}

///|
test "64-bit AMD64 COFF object reports 64 bits and skips FILE in symbolize_pc" {
  // Minimal valid AMD64 COFF .obj: 20B header + 40B .text section + 36B symtab (2 symbols: FILE + real_fn) + 4B strtab
  let buf = FixedArray::make(20 + 40 + 36 + 4, b'\x00')
  // Machine = IMAGE_FILE_MACHINE_AMD64 (0x8664)
  buf[0] = b'\x64'
  buf[1] = b'\x86'
  // NumberOfSections = 1
  buf[2] = b'\x01'
  // PointerToSymbolTable = 60
  buf[8] = b'\x3C'
  // NumberOfSymbols = 2
  buf[12] = b'\x02'
  // Section 0: ".text" at offset 60, size 0
  buf[20] = b'.'
  buf[21] = b't'
  buf[22] = b'e'
  buf[23] = b'x'
  buf[24] = b't'
  // Symbol 0 at 60: ".file", value=0, section=-2, storage_class=0x67 (FILE)
  buf[60] = b'.'
  buf[61] = b'f'
  buf[62] = b'i'
  buf[63] = b'l'
  buf[64] = b'e'
  buf[72] = b'\xFE'
  buf[73] = b'\xFF'
  buf[76] = b'\x67'
  // Symbol 1 at 78: "real_fn", value=0, section=1, storage_class=2 (EXTERNAL)
  buf[78] = b'r'
  buf[79] = b'e'
  buf[80] = b'a'
  buf[81] = b'l'
  buf[82] = b'_'
  buf[83] = b'f'
  buf[84] = b'n'
  buf[90] = b'\x01'
  buf[94] = b'\x02'
  // String table size = 4 at offset 96
  buf[96] = b'\x04'
  let raw = Bytes::from_array(buf)
  let rep = @json.parse(@objfiles_demo.inspect_binary(raw))
  match rep {
    Object(m) => {
      @test.assert_eq(m.get("ok"), Some(Json::boolean(true)))
      @test.assert_eq(m.get("format"), Some(Json::string("PE/COFF")))
      match m.get("header") {
        Some(Object(h)) =>
          @test.assert_eq(h.get("bits"), Some(Json::number(64.0)))
        _ => fail("expected header object")
      }
    }
    _ => fail("expected report object")
  }
  let sym = @json.parse(@objfiles_demo.symbolize_pc(raw, "0x8", 0))
  match sym {
    Object(m) =>
      match m.get("results") {
        Some(Array([Object(r0)])) =>
          @test.assert_eq(
            r0.get("nearest_symbol"),
            Some(Json::string("real_fn")),
          )
        _ => fail("expected single result")
      }
    _ => fail("expected symbolize object")
  }
}
