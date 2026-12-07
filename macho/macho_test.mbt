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
test "Mach-O Go 1.26.5 parity: 32-bit obj, 64-bit obj, and Fat binary" {
  let f32 = @macho.parse(fixture_macho_386_obj())
  @test.assert_eq(f32.header.magic, @macho.MAGIC_32)
  @test.assert_eq(f32.header.cpu, @macho.CPU_386)
  @test.assert_eq(f32.header.file_type, @macho.TYPE_OBJ)
  inspect(f32.sections.length(), content="2")
  @test.assert_eq(f32.imported_symbols(), ["_printf"])

  let f64 = @macho.parse(fixture_macho_amd64_obj())
  @test.assert_eq(f64.header.magic, @macho.MAGIC_64)
  @test.assert_eq(f64.header.cpu, @macho.CPU_AMD64)
  inspect(f64.sections.length(), content="4")
  let mut relocs = 0
  for s in f64.sections {
    relocs += s.relocs.length()
  }
  inspect(relocs, content="3")
  @test.assert_eq(f64.imported_symbols(), ["_printf"])

  let fat = @macho.parse_fat(fixture_macho_fat_compact())
  @test.assert_eq(fat.magic, @macho.MAGIC_FAT)
  inspect(fat.arches.length(), content="2")
  @test.assert_eq(fat.arches[0].cpu, @macho.CPU_386)
  @test.assert_eq(fat.arches[1].cpu, @macho.CPU_AMD64)
  @test.assert_eq(fat.arches[1].file.imported_symbols(), ["_printf"])
}

///|
test "Mach-O Go 1.26.5 parity: exec with LC_RPATH, LC_LOAD_DYLIB, LC_DYSYMTAB" {
  let f = @macho.parse(fixture_macho_amd64_rpath())
  @test.assert_eq(f.header.file_type, @macho.TYPE_EXEC)
  inspect(f.sections.length(), content="7")
  @test.assert_eq(f.rpaths, ["/my/rpath"])
  @test.assert_eq(f.imported_libraries(), ["/usr/lib/libSystem.B.dylib"])
  @test.assert_eq(f.imported_symbols(), ["_printf", "dyld_stub_binder"])
}

///|
test "Mach-O Go 1.26.5 parity: DWARF debug info and LineReader" {
  let f = @macho.parse(fixture_macho_amd64_debug())
  inspect(f.sections.length(), content="15")
  let d = f.dwarf()
  let r = d.reader()
  let cu = match r.next() {
    Some(e) => e
    None => abort("missing CU")
  }
  @test.assert_eq(cu.val(@dwarf.ATTR_NAME), Some(Str("hello.c")))
  @test.assert_eq(d.ranges(cu), [(0x100000F6AUL, 0x100000F81UL)])
  let lr = match d.line_reader(cu) {
    Some(lr) => lr
    None => abort("missing LineReader")
  }
  let row0 = match lr.next() {
    Some(e) => e
    None => abort("missing row0")
  }
  inspect(row0.address, content="4294971242")
  inspect(row0.line, content="3")
  @test.assert_eq(
    row0.file,
    Some({
      name: "/home/rsc/go/src/pkg/debug/macho/testdata/hello.c",
      mtime: 0UL,
      length: 0UL,
    }),
  )
  let found = lr.seek_pc(0x100000F7AUL)
  inspect(found.line, content="5")
}

///|
test "Mach-O adversarial: parse_fat on thin binary raises NotFat, bad magic rejected" {
  let e1 = try {
    ignore(@macho.parse_fat(fixture_macho_amd64_obj()))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(e1, content="macho: not a fat Mach-O file")

  let e2 = try {
    ignore(
      @macho.parse(
        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
      ),
    )
    ""
  } catch {
    err => err.to_string()
  }
  inspect(e2, content="macho: invalid magic number")

  // P2-9: 4-byte thin Mach-O magic passed to parse_fat must raise NotFat
  let e_thin4 = try {
    ignore(@macho.parse_fat(b"\xcf\xfa\xed\xfe"))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(e_thin4, content="macho: not a fat Mach-O file")

  // P0-2: duplicate LC_SYMTAB rejected cleanly
  // Minimal 64-bit LE Mach-O with ncmd=2, cmdsz=48: two empty LC_SYMTAB (cmd=2, size=24)
  let dup_symtab : Bytes = b"\xcf\xfa\xed\xfe\x07\x00\x00\x01\x03\x00\x00\x00\x02\x00\x00\x00\x02\x00\x00\x00\x30\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x18\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x18\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
  let e_dup = try {
    ignore(@macho.parse(dup_symtab))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(e_dup, content="macho: duplicate LC_SYMTAB command")

  // P1-9: empty LC_SYMTAB (nsyms=0, strsize=0) with offset past EOF parses cleanly
  let empty_symtab : Bytes = b"\xcf\xfa\xed\xfe\x07\x00\x00\x01\x03\x00\x00\x00\x02\x00\x00\x00\x01\x00\x00\x00\x18\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x18\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x20\x00\x00\x00\x00\x00\x00"
  let f_empty = @macho.parse(empty_symtab)
  @test.assert_eq(f_empty.imported_symbols(), [])

  // P0-4 #6: overlapping FatArch slices rejected cleanly
  let fat_base = fixture_macho_fat_compact()
  let fat_overlap = FixedArray::make(fat_base.length(), b'\x00')
  for i = 0; i < fat_base.length(); i = i + 1 {
    fat_overlap[i] = fat_base[i]
  }
  // Point arch[1].offset (byte 28+8=36) to arch[0].offset (byte 8+8=16)
  for k = 0; k < 4; k = k + 1 {
    fat_overlap[36 + k] = fat_overlap[16 + k]
  }
  let e_ov = try {
    ignore(@macho.parse_fat(Bytes::from_array(fat_overlap)))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(e_ov, content="macho: overlapping architecture slices in fat file")
}
