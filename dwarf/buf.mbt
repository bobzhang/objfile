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
/// Errors raised while decoding DWARF debug sections.
#derive(Eq, @debug.Debug)
pub(all) suberror DwarfError {
  Decode(String, UInt64, String)
  UnknownPC
}

///|
pub impl Show for DwarfError with fn output(self, logger) {
  match self {
    Decode(section, off, msg) =>
      logger.write_string(
        "decoding dwarf section \{section} at offset \{off}: \{msg}",
      )
    UnknownPC => logger.write_string("dwarf: unknown PC")
  }
}

///|
priv struct UnitFormat {
  vers : Int32
  is64 : Bool
  known64 : Bool
  asize : Int32
}

///|
let unknown_format : UnitFormat = {
  vers: 0,
  is64: false,
  known64: false,
  asize: 0,
}

///|
priv struct Buf {
  big_endian : Bool
  format : UnitFormat
  name : String
  mut off : UInt64
  data : BytesView
  mut pos : Int32
  end : Int32
}

///|
fn Buf::new(
  big_endian : Bool,
  format : UnitFormat,
  name : String,
  off : UInt64,
  data : BytesView,
) -> Buf {
  { big_endian, format, name, off, data, pos: 0, end: data.length(), }
}

///|
fn Buf::remaining(self : Buf) -> Int32 {
  self.end - self.pos
}

///|
fn Buf::err(self : Buf, msg : String) -> DwarfError {
  Decode(self.name, self.off, msg)
}

///|
fn Buf::uint8(self : Buf) -> Byte raise DwarfError {
  if self.pos >= self.end {
    raise self.err("underflow")
  }
  let v = self.data[self.pos]
  self.pos += 1
  self.off += 1UL
  v
}

///|
fn Buf::bytes_view(self : Buf, n : Int32) -> BytesView raise DwarfError {
  if n < 0 || n > self.end - self.pos {
    raise self.err("underflow")
  }
  let slice = self.data[self.pos:self.pos + n]
  self.pos += n
  self.off += n.to_uint64()
  slice
}

///|
fn Buf::bytes_copy(self : Buf, n : Int32) -> Bytes raise DwarfError {
  self.bytes_view(n).to_owned()
}

///|
fn Buf::skip(self : Buf, n : Int32) -> Unit raise DwarfError {
  if n < 0 || n > self.end - self.pos {
    raise self.err("underflow")
  }
  self.pos += n
  self.off += n.to_uint64()
}

///|
fn Buf::skip_u64(self : Buf, n : UInt64) -> Unit raise DwarfError {
  let rem = (self.end - self.pos).to_uint64()
  if n > rem {
    raise self.err("underflow")
  }
  let ni = n.to_int()
  self.pos += ni
  self.off += n
}

///|
fn Buf::string(self : Buf) -> String raise DwarfError {
  let start = self.pos
  let mut i = start
  while i < self.end && self.data[i] != b'\x00' {
    i += 1
  }
  if i >= self.end {
    raise self.err("underflow")
  }
  let s = @utf8.decode_lossy(self.data[start:i])
  let consumed = i - start + 1
  self.pos = i + 1
  self.off += consumed.to_uint64()
  s
}

///|
fn Buf::skip_string(self : Buf) -> Unit raise DwarfError {
  let start = self.pos
  let mut i = start
  while i < self.end && self.data[i] != b'\x00' {
    i += 1
  }
  if i >= self.end {
    raise self.err("underflow")
  }
  let consumed = i - start + 1
  self.pos = i + 1
  self.off += consumed.to_uint64()
}

///|
fn Buf::uint16(self : Buf) -> UInt32 raise DwarfError {
  let s = self.bytes_view(2)
  if self.big_endian {
    (s[0].to_uint() << 8) | s[1].to_uint()
  } else {
    s[0].to_uint() | (s[1].to_uint() << 8)
  }
}

///|
fn Buf::uint24(self : Buf) -> UInt32 raise DwarfError {
  let s = self.bytes_view(3)
  if self.big_endian {
    (s[0].to_uint() << 16) | (s[1].to_uint() << 8) | s[2].to_uint()
  } else {
    s[0].to_uint() | (s[1].to_uint() << 8) | (s[2].to_uint() << 16)
  }
}

///|
fn Buf::uint32(self : Buf) -> UInt32 raise DwarfError {
  let s = self.bytes_view(4)
  if self.big_endian {
    (s[0].to_uint() << 24) |
    (s[1].to_uint() << 16) |
    (s[2].to_uint() << 8) |
    s[3].to_uint()
  } else {
    s[0].to_uint() |
    (s[1].to_uint() << 8) |
    (s[2].to_uint() << 16) |
    (s[3].to_uint() << 24)
  }
}

///|
fn Buf::uint64(self : Buf) -> UInt64 raise DwarfError {
  let s = self.bytes_view(8)
  if self.big_endian {
    (s[0].to_uint64() << 56) |
    (s[1].to_uint64() << 48) |
    (s[2].to_uint64() << 40) |
    (s[3].to_uint64() << 32) |
    (s[4].to_uint64() << 24) |
    (s[5].to_uint64() << 16) |
    (s[6].to_uint64() << 8) |
    s[7].to_uint64()
  } else {
    s[0].to_uint64() |
    (s[1].to_uint64() << 8) |
    (s[2].to_uint64() << 16) |
    (s[3].to_uint64() << 24) |
    (s[4].to_uint64() << 32) |
    (s[5].to_uint64() << 40) |
    (s[6].to_uint64() << 48) |
    (s[7].to_uint64() << 56)
  }
}

///|
fn Buf::uleb128(self : Buf) -> UInt64 raise DwarfError {
  let mut c = 0UL
  let mut bits = 0
  let mut i = self.pos
  while i < self.end {
    let b = self.data[i].to_uint()
    if bits == 63 && b > 1U {
      raise self.err("varint overflow")
    }
    if bits >= 64 {
      raise self.err("varint overflow")
    }
    c = c | ((b & 0x7FU).to_uint64() << bits)
    bits += 7
    i += 1
    if (b & 0x80U) == 0U {
      let consumed = i - self.pos
      self.pos = i
      self.off += consumed.to_uint64()
      return c
    }
  }
  raise self.err("underflow")
}

///|
fn Buf::sleb128(self : Buf) -> Int64 raise DwarfError {
  let mut c = 0UL
  let mut bits = 0
  let mut i = self.pos
  while i < self.end {
    let b = self.data[i].to_uint()
    if bits == 63 && b != 0U && b != 0x7FU {
      raise self.err("varint overflow")
    }
    if bits >= 64 {
      raise self.err("varint overflow")
    }
    c = c | ((b & 0x7FU).to_uint64() << bits)
    bits += 7
    i += 1
    if (b & 0x80U) == 0U {
      let consumed = i - self.pos
      self.pos = i
      self.off += consumed.to_uint64()
      let mut x = c.reinterpret_as_int64()
      if bits > 0 && bits < 64 && (c & (1UL << (bits - 1))) != 0UL {
        x = x | (-1L << bits)
      }
      return x
    }
  }
  raise self.err("underflow")
}

///|
fn Buf::addr(self : Buf) -> UInt64 raise DwarfError {
  match self.format.asize {
    1 => self.uint8().to_uint64()
    2 => self.uint16().to_uint64()
    4 => self.uint32().to_uint64()
    8 => self.uint64()
    _ => raise self.err("unknown address size")
  }
}

///|
fn Buf::unit_length(self : Buf) -> (UInt64, Bool) raise DwarfError {
  let len32 = self.uint32()
  if len32 == 0xFFFF_FFFFU {
    let len64 = self.uint64()
    (len64, true)
  } else if len32 >= 0xFFFF_FFF0U {
    raise self.err("unit length has reserved value")
  } else {
    (len32.to_uint64(), false)
  }
}
