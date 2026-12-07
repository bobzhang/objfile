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
