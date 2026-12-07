# objfiles_demo

Interactive browser-based binary inspector and DWARF `addr2line` symbolizer powered by [`bobzhang/objfile`](https://github.com/bobzhang/objfile) compiled to JavaScript via MoonBit's JS backend.

## Features

- **100% client-side**: drop any ELF, Mach-O, Universal/Fat Mach-O, or PE/COFF binary right into the browser — nothing leaves your machine.
- **Format-neutral overview & section size map**: visual breakdown of sections and binary layout.
- **Symbol table & bloat view**: searchable, sortable symbols with one-click jump into `addr2line`.
- **Dynamic dependencies (`ldd` / `otool -L` / `dumpbin /imports`)**: imported shared libraries, DLLs, dylibs, Mach-O `@rpath`s, and imported symbols.
- **DWARF v2–v5 explorer & live `addr2line`**: compile units, source files, DIE tree viewer, automatic `SHF_COMPRESSED` / `.zdebug_*` decompression, and PC-to-source-line symbolication.

## Local Development

```sh
./objfiles_demo/build.sh _site
python3 -m http.server -d _site 8080
```
