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
test "objfile auto-detects ELF, Mach-O thin, Mach-O fat, PE exec, and COFF obj" {
  let o_elf = @objfile.parse(fixture_elf64_x86_64_d4())
  @test.assert_eq(o_elf.format(), Elf)
  inspect(o_elf.sections().length(), content="16")
  inspect(o_elf.symbols().length(), content="7")
  inspect(o_elf.dwarf().unit_count(), content="1")

  let o_macho = @objfile.parse(fixture_macho_amd64_obj())
  @test.assert_eq(o_macho.format(), MachO)
  inspect(o_macho.sections().length(), content="4")
  inspect(o_macho.symbols().length(), content="2")

  let o_fat = @objfile.parse(fixture_macho_fat_compact())
  @test.assert_eq(o_fat.format(), MachOFat)
  inspect(o_fat.sections().length(), content="2")
  inspect(o_fat.symbols().length(), content="2")

  let o_pe = @objfile.parse(fixture_pe_386_exec())
  @test.assert_eq(o_pe.format(), Pe)
  inspect(o_pe.sections().length(), content="8")
  inspect(o_pe.symbols().length(), content="0")

  let o_coff = @objfile.parse(fixture_pe_amd64_obj())
  @test.assert_eq(o_coff.format(), Pe)
  inspect(o_coff.sections().length(), content="6")
  inspect(o_coff.symbols().length(), content="10")

  let unknown = try {
    ignore(@objfile.parse(b"hello world"))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(unknown, content="objfile: unrecognized binary format")

  // P2-10: non-COFF bytes starting with 0x4C 0x01 ("L\x01") must return UnknownFormat
  let fake_coff = try {
    ignore(@objfile.parse(b"L\x01not a valid coff object file!!"))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(fake_coff, content="objfile: unrecognized binary format")

  // Java .class file shares 0xCAFEBABE magic with Mach-O Fat -> must return UnknownFormat
  let java_class = try {
    ignore(@objfile.parse(b"\xCA\xFE\xBA\xBE\x00\x00\x00\x41\x00\x01"))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(java_class, content="objfile: unrecognized binary format")
}
