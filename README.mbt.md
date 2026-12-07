# `bobzhang/objfile`

Pure MoonBit port of Go 1.26.5's object-file and debug packages (`debug/dwarf`, `debug/elf`, `debug/macho`, `debug/pe`), with minimal public APIs (zero custom public traits), strict warning hygiene, and full cross-target support (`wasm-gc`, `wasm`, `js`, `native`).

## Live Demo

Try the interactive browser binary inspector & DWARF `addr2line` symbolizer (compiled from [`objfiles_demo/`](objfiles_demo/) via MoonBit's JS backend — 100% client-side):

- **Live Showcase:** <https://bobzhang.github.io/objfile/>

## Packages

| Package | Description |
| --- | --- |
| `bobzhang/objfile` | Auto-detecting `parse(BytesView)` returning `Elf \| MachO \| MachOFat \| Pe`, plus format-neutral `sections()`, `symbols()`, and `dwarf()` |
| `bobzhang/objfile/dwarf` | DWARF v2–v5 parser: compilation units, DIE `Reader` (`next`, `seek`, `skip_children`, `seek_pc`), PC ranges (`.debug_ranges` & DWARF 5 `.debug_rnglists`), and `LineReader` (`next`, `seek_pc`, `files`) |
| `bobzhang/objfile/elf` | ELF32/ELF64 reader (LE/BE): headers, program segments, sections (with `SHF_COMPRESSED` zlib decompression), extended section numbering, static/dynamic symbols, `DT_NEEDED`/`DT_SONAME`/`DT_RPATH`/`DT_RUNPATH`, and `.dwarf()` with relocation application |
| `bobzhang/objfile/macho` | Mach-O 32/64 (LE/BE) and Universal/Fat binary reader: headers, segments, sections, relocations, `LC_SYMTAB`/`LC_DYSYMTAB`, `LC_LOAD_DYLIB`, `LC_RPATH`, imported symbols/libraries, and `.dwarf()` |
| `bobzhang/objfile/pe` | PE32, PE32+, and COFF `.obj` reader: DOS/COFF/Optional headers, sections (with COFF long names & relocations), COFF symbols, import directory (`imported_symbols`), and `.dwarf()` |

## License

Apache-2.0. See [NOTICE](NOTICE) for Go standard library BSD-3-Clause attribution.
