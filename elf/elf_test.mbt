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
test "ELF Go 1.26.5 parity: ELF32 i386 DWARF v4 relocatable object" {
  let f = @elf.parse(fixture_elf32_i386_d4())
  @test.assert_eq(f.header.elf_class, Elf32)
  @test.assert_eq(f.header.data_order, LittleEndian)
  inspect(f.header.machine, content="3")
  inspect(f.header.elf_type, content="1")
  inspect(f.sections.length(), content="16")
  let syms = f.symbols()
  inspect(syms.length(), content="8")
  let mut found_main = false
  for s in syms {
    if s.name == "main" {
      inspect(s.value, content="32")
      found_main = true
    }
  }
  assert_true(found_main)
  let d = f.dwarf()
  let r = d.reader()
  let cu = match r.next() {
    Some(e) => e
    None => abort("missing CU")
  }
  @test.assert_eq(cu.val(@dwarf.ATTR_NAME), Some(Str("sample.c")))
  @test.assert_eq(d.ranges(cu), [(0UL, 84UL)])
  let lr = match d.line_reader(cu) {
    Some(lr) => lr
    None => abort("missing LineReader")
  }
  let row0 = match lr.next() {
    Some(e) => e
    None => abort("missing row0")
  }
  inspect(row0.address, content="0")
  inspect(row0.line, content="1")
  @test.assert_eq(
    row0.file,
    Some({ name: "/src/sample.c", mtime: 0UL, length: 0UL, }),
  )
}

///|
test "ELF Go 1.26.5 parity: ELF64 x86_64 DWARF v4, SHF_COMPRESSED zlib, and DWARF v5" {
  let fixtures : FixedArray[(String, Bytes)] = [
    ("d4", fixture_elf64_x86_64_d4()),
    ("gz", fixture_elf64_x86_64_gz()),
    ("d5", fixture_elf64_x86_64_d5()),
  ]
  for pair in fixtures {
    let f = @elf.parse(pair.1)
    @test.assert_eq(f.header.elf_class, Elf64)
    @test.assert_eq(f.header.machine, @elf.EM_X86_64)
    let d = f.dwarf()
    let r = d.reader()
    let cu = match r.next() {
      Some(e) => e
      None => abort("missing CU")
    }
    @test.assert_eq(cu.val(@dwarf.ATTR_NAME), Some(Str("sample.c")))
    @test.assert_eq(d.ranges(cu), [(0UL, 68UL)])
    let subs : Array[(String, Array[(UInt64, UInt64)])] = []
    while true {
      match r.next() {
        None => break
        Some(e) =>
          if e.tag == @dwarf.TAG_SUBPROGRAM {
            match e.val(@dwarf.ATTR_NAME) {
              Some(Str(name)) => subs.push((name, d.ranges(e)))
              _ => ()
            }
          }
      }
    }
    @test.assert_eq(subs, [
      ("add_nums", [(0UL, 24UL)]),
      ("main", [(32UL, 68UL)]),
    ])
    let lr = match d.line_reader(cu) {
      Some(lr) => lr
      None => abort("missing LineReader")
    }
    let row0 = match lr.next() {
      Some(e) => e
      None => abort("missing row0")
    }
    @test.assert_eq(row0.address, 0UL)
    @test.assert_eq(row0.line, 1)
    let row1 = match lr.next() {
      Some(e) => e
      None => abort("missing row1")
    }
    @test.assert_eq(row1.address, 10UL)
    @test.assert_eq(row1.line, 2)
  }
}

///|
test "ELF Go 1.26.5 parity: ELF64 AArch64 DWARF v5 with relocations" {
  let f = @elf.parse(fixture_elf64_arm64_d5())
  @test.assert_eq(f.header.elf_class, Elf64)
  @test.assert_eq(f.header.machine, @elf.EM_AARCH64)
  inspect(f.sections.length(), content="21")
  let d = f.dwarf()
  let r = d.reader()
  let cu = match r.next() {
    Some(e) => e
    None => abort("missing CU")
  }
  @test.assert_eq(cu.val(@dwarf.ATTR_NAME), Some(Str("sample.c")))
  @test.assert_eq(d.ranges(cu), [(0UL, 80UL)])
  let lr = match d.line_reader(cu) {
    Some(lr) => lr
    None => abort("missing LineReader")
  }
  let row1 = {
    ignore(lr.next())
    match lr.next() {
      Some(e) => e
      None => abort("missing row1")
    }
  }
  inspect(row1.address, content="12")
  inspect(row1.line, content="2")
}

///|
test "ELF adversarial: bad magic, truncated header, invalid shnum" {
  let e1 = try {
    ignore(@elf.parse(b"NOT_AN_ELF_FILE!"))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(e1, content="elf: bad magic number")

  // Valid ELF64 magic/class/data/version, truncated before 64 bytes
  let e2 = try {
    ignore(
      @elf.parse(b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
    )
    ""
  } catch {
    err => err.to_string()
  }
  inspect(e2, content="elf: ELF64 header truncated")

  // P0-3: 128-byte ELF64 with e_shnum=0 and section[0].sh_size=0x7FFFFFFF must fail BEFORE allocating
  let oom_elf = FixedArray::make(128, b'\x00')
  oom_elf[0] = b'\x7F'
  oom_elf[1] = b'E'
  oom_elf[2] = b'L'
  oom_elf[3] = b'F'
  oom_elf[4] = b'\x02' // ELFCLASS64
  oom_elf[5] = b'\x01' // ELFDATA2LSB
  oom_elf[6] = b'\x01' // EV_CURRENT
  oom_elf[20] = b'\x01' // e_version = 1
  oom_elf[40] = b'\x40' // e_shoff = 64
  oom_elf[58] = b'\x40' // e_shentsize = 64
  // section[0] at offset 64: sh_type=0 (SHT_NULL), sh_size (at 64+32=96) = 0x7FFFFFFF
  oom_elf[96] = b'\xFF'
  oom_elf[97] = b'\xFF'
  oom_elf[98] = b'\xFF'
  oom_elf[99] = b'\x7F'
  let e3 = try {
    ignore(@elf.parse(Bytes::from_array(oom_elf)))
    ""
  } catch {
    err => err.to_string()
  }
  inspect(e3, content="elf: section headers truncated")

  // P1-3: SHF_COMPRESSED zlib section with trailing alignment padding bytes succeeds
  let gz_base = fixture_elf64_x86_64_gz()
  let gz_file = @elf.parse(gz_base)
  let info_sec = match gz_file.section(".debug_info") {
    Some(s) => s
    None => abort("missing compressed .debug_info")
  }
  let orig_info = info_sec.data()
  assert_true(orig_info.length() > 0)
  // Append 8 zero padding bytes and increase .debug_info's sh_size by 8
  let padded = FixedArray::make(gz_base.length() + 8, b'\x00')
  for i = 0; i < gz_base.length(); i = i + 1 {
    padded[i] = gz_base[i]
  }
  // Find .debug_info section header and patch its file_size (+8) & offset (to end of original file)
  // Actually simpler: copy .debug_info raw bytes to end with +8 trailing zeros!
  let shoff = gz_base[40].to_int() |
    (gz_base[41].to_int() << 8) |
    (gz_base[42].to_int() << 16) |
    (gz_base[43].to_int() << 24)
  let mut info_idx = -1
  for i = 0; i < gz_file.sections.length(); i = i + 1 {
    if gz_file.sections[i].name == ".debug_info" {
      info_idx = i
      break
    }
  }
  assert_true(info_idx > 0)
  let sec_hdr = shoff + info_idx * 64
  let new_buf = FixedArray::make(
    gz_base.length() + info_sec.file_size.to_int() + 8,
    b'\x00',
  )
  for i = 0; i < gz_base.length(); i = i + 1 {
    new_buf[i] = gz_base[i]
  }
  let new_off = gz_base.length()
  let old_off = info_sec.offset.to_int()
  let old_fsz = info_sec.file_size.to_int()
  for i = 0; i < old_fsz; i = i + 1 {
    new_buf[new_off + i] = gz_base[old_off + i]
  }
  let new_fsz = old_fsz + 8
  // Patch sh_offset (sec_hdr + 24) and sh_size (sec_hdr + 32)
  for k = 0; k < 4; k = k + 1 {
    new_buf[sec_hdr + 24 + k] = ((new_off >> (k * 8)) & 0xFF).to_byte()
    new_buf[sec_hdr + 32 + k] = ((new_fsz >> (k * 8)) & 0xFF).to_byte()
  }
  let gz_padded = @elf.parse(Bytes::from_array(new_buf))
  let padded_info = match gz_padded.section(".debug_info") {
    Some(s) => s.data()
    None => abort("missing padded .debug_info")
  }
  @test.assert_eq(padded_info, orig_info)

  // P1-6: SHF_COMPRESSED | SHF_ALLOC must be rejected
  new_buf[sec_hdr + 8] = (new_buf[sec_hdr + 8].to_int() | 0x02).to_byte() // set SHF_ALLOC
  let gz_alloc = @elf.parse(Bytes::from_array(new_buf))
  let e_alloc = match gz_alloc.section(".debug_info") {
    Some(s) =>
      try {
        ignore(s.data())
        ""
      } catch {
        err => err.to_string()
      }
    None => "missing"
  }
  inspect(
    e_alloc,
    content="elf: SHF_COMPRESSED applies only to non-allocable sections",
  )

  // P1-A: NUL-free .strtab must NOT cause O(N^2) scanning in symbols()
  let d4_base = fixture_elf64_x86_64_d4()
  let d4_parsed = @elf.parse(d4_base)
  let strtab_sec = match d4_parsed.section(".strtab") {
    Some(s) => s
    None => abort("missing .strtab")
  }
  let nulfree = FixedArray::make(d4_base.length(), b'\x00')
  for i = 0; i < d4_base.length(); i = i + 1 {
    nulfree[i] = d4_base[i]
  }
  let st_off = strtab_sec.offset.to_int()
  let st_len = strtab_sec.file_size.to_int()
  for i = 0; i < st_len; i = i + 1 {
    nulfree[st_off + i] = b'X'
  }
  // Clear e_shstrndx so section-name resolution doesn't reject the NUL-free merged strtab.
  nulfree[62] = b'\x00'
  nulfree[63] = b'\x00'
  let f_nf = @elf.parse(Bytes::from_array(nulfree))
  let syms_nf = f_nf.symbols()
  inspect(syms_nf.length(), content="7")
  inspect(syms_nf[0].name, content="")

  // Opus P0-3: tiny SHF_COMPRESSED section claiming 128 MiB must fail deflate ratio check without allocating
  let gz_base = fixture_elf64_x86_64_gz()
  let gz_parsed = @elf.parse(gz_base)
  let di_sec = match gz_parsed.section(".debug_info") {
    Some(s) => s
    None => abort("missing .debug_info")
  }
  let ratio_bomb = FixedArray::make(gz_base.length(), b'\x00')
  for i = 0; i < gz_base.length(); i = i + 1 {
    ratio_bomb[i] = gz_base[i]
  }
  // ELF64 Chdr at di_sec.offset: ch_type(4B), ch_reserved(4B), ch_size(8B) -> set ch_size = 0x08000000 (128 MiB)
  let ch_off = di_sec.offset.to_int()
  ratio_bomb[ch_off + 8] = b'\x00'
  ratio_bomb[ch_off + 9] = b'\x00'
  ratio_bomb[ch_off + 10] = b'\x00'
  ratio_bomb[ch_off + 11] = b'\x08'
  let f_ratio = @elf.parse(Bytes::from_array(ratio_bomb))
  let e_ratio = try {
    ignore(f_ratio.section(".debug_info").unwrap().data())
    ""
  } catch {
    err => err.to_string()
  }
  inspect(
    e_ratio,
    content="elf: compressed ELF section size exceeds maximum deflate ratio",
  )

  // Opus P1-3: ELFCOMPRESS_ZSTD (ch_type = 2) yields a clear unsupported error
  let zstd_raw = FixedArray::make(gz_base.length(), b'\x00')
  for i = 0; i < gz_base.length(); i = i + 1 {
    zstd_raw[i] = gz_base[i]
  }
  zstd_raw[ch_off] = b'\x02'
  let f_zstd = @elf.parse(Bytes::from_array(zstd_raw))
  let e_zstd = try {
    ignore(f_zstd.section(".debug_info").unwrap().data())
    ""
  } catch {
    err => err.to_string()
  }
  inspect(
    e_zstd,
    content="elf: zstd compressed ELF section (ELFCOMPRESS_ZSTD) is not supported",
  )

  // Opus P1-9: zero-size SHT_NOBITS section data() returns empty Bytes (Go parity)
  let nobits_raw = FixedArray::make(d4_base.length(), b'\x00')
  for i = 0; i < d4_base.length(); i = i + 1 {
    nobits_raw[i] = d4_base[i]
  }
  // ELF64 e_shoff at byte 40 (little-endian), shdr size = 64; mutate section 1 (.text) to SHT_NOBITS + size 0
  let mut shoff = 0
  for k = 0; k < 4; k = k + 1 {
    shoff = shoff | (nobits_raw[40 + k].to_int() << (k * 8))
  }
  let mut text_idx = -1
  for i = 0; i < d4_parsed.sections.length(); i = i + 1 {
    if d4_parsed.sections[i].name == ".text" {
      text_idx = i
      break
    }
  }
  assert_true(text_idx > 0)
  let s1_off = shoff + text_idx * 64
  nobits_raw[s1_off + 4] = b'\x08' // sh_type = SHT_NOBITS
  nobits_raw[s1_off + 5] = b'\x00'
  nobits_raw[s1_off + 6] = b'\x00'
  nobits_raw[s1_off + 7] = b'\x00'
  for k = 0; k < 8; k = k + 1 {
    nobits_raw[s1_off + 32 + k] = b'\x00' // sh_size = 0
  }
  let f_nb = @elf.parse(Bytes::from_array(nobits_raw))
  let nb_sec = f_nb.sections[text_idx]
  @test.assert_eq(nb_sec.sec_type, @elf.SHT_NOBITS)
  @test.assert_eq(nb_sec.size, 0UL)
  @test.assert_eq(nb_sec.data(), b"")
}
