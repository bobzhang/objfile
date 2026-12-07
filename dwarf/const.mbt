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

// Common DWARF tag constants (DWARF v2–v5).

///|
/// `DW_TAG_array_type`.
pub const TAG_ARRAY_TYPE : UInt32 = 0x01U

///|
/// `DW_TAG_class_type`.
pub const TAG_CLASS_TYPE : UInt32 = 0x02U

///|
/// `DW_TAG_entry_point`.
pub const TAG_ENTRY_POINT : UInt32 = 0x03U

///|
/// `DW_TAG_enumeration_type`.
pub const TAG_ENUMERATION_TYPE : UInt32 = 0x04U

///|
/// `DW_TAG_formal_parameter`.
pub const TAG_FORMAL_PARAMETER : UInt32 = 0x05U

///|
/// `DW_TAG_lexical_block`.
pub const TAG_LEXICAL_BLOCK : UInt32 = 0x0BU

///|
/// `DW_TAG_member`.
pub const TAG_MEMBER : UInt32 = 0x0DU

///|
/// `DW_TAG_pointer_type`.
pub const TAG_POINTER_TYPE : UInt32 = 0x0FU

///|
/// `DW_TAG_reference_type`.
pub const TAG_REFERENCE_TYPE : UInt32 = 0x10U

///|
/// `DW_TAG_compile_unit`.
pub const TAG_COMPILE_UNIT : UInt32 = 0x11U

///|
/// `DW_TAG_structure_type`.
pub const TAG_STRUCT_TYPE : UInt32 = 0x13U

///|
/// `DW_TAG_subroutine_type`.
pub const TAG_SUBROUTINE_TYPE : UInt32 = 0x15U

///|
/// `DW_TAG_typedef`.
pub const TAG_TYPEDEF : UInt32 = 0x16U

///|
/// `DW_TAG_union_type`.
pub const TAG_UNION_TYPE : UInt32 = 0x17U

///|
/// `DW_TAG_inlined_subroutine`.
pub const TAG_INLINED_SUBROUTINE : UInt32 = 0x1DU

///|
/// `DW_TAG_subrange_type`.
pub const TAG_SUBRANGE_TYPE : UInt32 = 0x21U

///|
/// `DW_TAG_base_type`.
pub const TAG_BASE_TYPE : UInt32 = 0x24U

///|
/// `DW_TAG_const_type`.
pub const TAG_CONST_TYPE : UInt32 = 0x26U

///|
/// `DW_TAG_enumerator`.
pub const TAG_ENUMERATOR : UInt32 = 0x28U

///|
/// `DW_TAG_subprogram`.
pub const TAG_SUBPROGRAM : UInt32 = 0x2EU

///|
/// `DW_TAG_variable`.
pub const TAG_VARIABLE : UInt32 = 0x34U

///|
/// `DW_TAG_volatile_type`.
pub const TAG_VOLATILE_TYPE : UInt32 = 0x35U

///|
/// `DW_TAG_namespace`.
pub const TAG_NAMESPACE : UInt32 = 0x39U

///|
/// `DW_TAG_partial_unit`.
pub const TAG_PARTIAL_UNIT : UInt32 = 0x3CU

///|
/// `DW_TAG_type_unit`.
pub const TAG_TYPE_UNIT : UInt32 = 0x41U

///|
/// `DW_TAG_skeleton_unit`.
pub const TAG_SKELETON_UNIT : UInt32 = 0x4AU

// Common DWARF attribute constants (DWARF v2–v5).

///|
/// `DW_AT_sibling`.
pub const ATTR_SIBLING : UInt32 = 0x01U

///|
/// `DW_AT_location`.
pub const ATTR_LOCATION : UInt32 = 0x02U

///|
/// `DW_AT_name`.
pub const ATTR_NAME : UInt32 = 0x03U

///|
/// `DW_AT_byte_size`.
pub const ATTR_BYTE_SIZE : UInt32 = 0x0BU

///|
/// `DW_AT_bit_offset`.
pub const ATTR_BIT_OFFSET : UInt32 = 0x0CU

///|
/// `DW_AT_bit_size`.
pub const ATTR_BIT_SIZE : UInt32 = 0x0DU

///|
/// `DW_AT_stmt_list`.
pub const ATTR_STMT_LIST : UInt32 = 0x10U

///|
/// `DW_AT_low_pc`.
pub const ATTR_LOW_PC : UInt32 = 0x11U

///|
/// `DW_AT_high_pc`.
pub const ATTR_HIGH_PC : UInt32 = 0x12U

///|
/// `DW_AT_language`.
pub const ATTR_LANGUAGE : UInt32 = 0x13U

///|
/// `DW_AT_comp_dir`.
pub const ATTR_COMP_DIR : UInt32 = 0x1BU

///|
/// `DW_AT_const_value`.
pub const ATTR_CONST_VALUE : UInt32 = 0x1CU

///|
/// `DW_AT_inline`.
pub const ATTR_INLINE : UInt32 = 0x20U

///|
/// `DW_AT_producer`.
pub const ATTR_PRODUCER : UInt32 = 0x25U

///|
/// `DW_AT_abstract_origin`.
pub const ATTR_ABSTRACT_ORIGIN : UInt32 = 0x31U

///|
/// `DW_AT_data_member_location`.
pub const ATTR_DATA_MEMBER_LOC : UInt32 = 0x38U

///|
/// `DW_AT_decl_column`.
pub const ATTR_DECL_COLUMN : UInt32 = 0x39U

///|
/// `DW_AT_decl_file`.
pub const ATTR_DECL_FILE : UInt32 = 0x3AU

///|
/// `DW_AT_decl_line`.
pub const ATTR_DECL_LINE : UInt32 = 0x3BU

///|
/// `DW_AT_declaration`.
pub const ATTR_DECLARATION : UInt32 = 0x3CU

///|
/// `DW_AT_encoding`.
pub const ATTR_ENCODING : UInt32 = 0x3EU

///|
/// `DW_AT_external`.
pub const ATTR_EXTERNAL : UInt32 = 0x3FU

///|
/// `DW_AT_frame_base`.
pub const ATTR_FRAME_BASE : UInt32 = 0x40U

///|
/// `DW_AT_specification`.
pub const ATTR_SPECIFICATION : UInt32 = 0x47U

///|
/// `DW_AT_type`.
pub const ATTR_TYPE : UInt32 = 0x49U

///|
/// `DW_AT_entry_pc`.
pub const ATTR_ENTRY_PC : UInt32 = 0x52U

///|
/// `DW_AT_ranges`.
pub const ATTR_RANGES : UInt32 = 0x55U

///|
/// `DW_AT_call_file`.
pub const ATTR_CALL_FILE : UInt32 = 0x58U

///|
/// `DW_AT_call_line`.
pub const ATTR_CALL_LINE : UInt32 = 0x59U

///|
/// `DW_AT_linkage_name`.
pub const ATTR_LINKAGE_NAME : UInt32 = 0x6EU

///|
/// `DW_AT_str_offsets_base`.
pub const ATTR_STR_OFFSETS_BASE : UInt32 = 0x72U

///|
/// `DW_AT_addr_base`.
pub const ATTR_ADDR_BASE : UInt32 = 0x73U

///|
/// `DW_AT_rnglists_base`.
pub const ATTR_RNGLISTS_BASE : UInt32 = 0x74U

///|
/// `DW_AT_loclists_base`.
pub const ATTR_LOCLISTS_BASE : UInt32 = 0x8CU

// Internal attribute codes needed for class disambiguation.

///|
const ATTR_STRING_LENGTH : UInt32 = 0x19U

///|
const ATTR_LOWER_BOUND : UInt32 = 0x22U

///|
const ATTR_RETURN_ADDR : UInt32 = 0x2AU

///|
const ATTR_START_SCOPE : UInt32 = 0x2CU

///|
const ATTR_STRIDE_SIZE : UInt32 = 0x2EU

///|
const ATTR_UPPER_BOUND : UInt32 = 0x2FU

///|
const ATTR_COUNT : UInt32 = 0x37U

///|
const ATTR_MACRO_INFO : UInt32 = 0x43U

///|
const ATTR_SEGMENT : UInt32 = 0x46U

///|
const ATTR_STATIC_LINK : UInt32 = 0x48U

///|
const ATTR_USE_LOCATION : UInt32 = 0x4AU

///|
const ATTR_VTABLE_ELEM_LOC : UInt32 = 0x4DU

///|
const ATTR_ALLOCATED : UInt32 = 0x4EU

///|
const ATTR_ASSOCIATED : UInt32 = 0x4FU

///|
const ATTR_DATA_LOCATION : UInt32 = 0x50U

///|
const ATTR_STRIDE : UInt32 = 0x51U

// DWARF attribute encoding forms (DW_FORM_*).

///|
const FORM_ADDR : UInt32 = 0x01U

///|
const FORM_BLOCK2 : UInt32 = 0x03U

///|
const FORM_BLOCK4 : UInt32 = 0x04U

///|
const FORM_DATA2 : UInt32 = 0x05U

///|
const FORM_DATA4 : UInt32 = 0x06U

///|
const FORM_DATA8 : UInt32 = 0x07U

///|
const FORM_STRING : UInt32 = 0x08U

///|
const FORM_BLOCK : UInt32 = 0x09U

///|
const FORM_BLOCK1 : UInt32 = 0x0AU

///|
const FORM_DATA1 : UInt32 = 0x0BU

///|
const FORM_FLAG : UInt32 = 0x0CU

///|
const FORM_SDATA : UInt32 = 0x0DU

///|
const FORM_STRP : UInt32 = 0x0EU

///|
const FORM_UDATA : UInt32 = 0x0FU

///|
const FORM_REF_ADDR : UInt32 = 0x10U

///|
const FORM_REF1 : UInt32 = 0x11U

///|
const FORM_REF2 : UInt32 = 0x12U

///|
const FORM_REF4 : UInt32 = 0x13U

///|
const FORM_REF8 : UInt32 = 0x14U

///|
const FORM_REF_UDATA : UInt32 = 0x15U

///|
const FORM_INDIRECT : UInt32 = 0x16U

///|
const FORM_SEC_OFFSET : UInt32 = 0x17U

///|
const FORM_EXPRLOC : UInt32 = 0x18U

///|
const FORM_FLAG_PRESENT : UInt32 = 0x19U

///|
const FORM_STRX : UInt32 = 0x1AU

///|
const FORM_ADDRX : UInt32 = 0x1BU

///|
const FORM_REF_SUP4 : UInt32 = 0x1CU

///|
const FORM_STRP_SUP : UInt32 = 0x1DU

///|
const FORM_DATA16 : UInt32 = 0x1EU

///|
const FORM_LINE_STRP : UInt32 = 0x1FU

///|
const FORM_REF_SIG8 : UInt32 = 0x20U

///|
const FORM_IMPLICIT_CONST : UInt32 = 0x21U

///|
const FORM_LOCLISTX : UInt32 = 0x22U

///|
const FORM_RNGLISTX : UInt32 = 0x23U

///|
const FORM_REF_SUP8 : UInt32 = 0x24U

///|
const FORM_STRX1 : UInt32 = 0x25U

///|
const FORM_STRX2 : UInt32 = 0x26U

///|
const FORM_STRX3 : UInt32 = 0x27U

///|
const FORM_STRX4 : UInt32 = 0x28U

///|
const FORM_ADDRX1 : UInt32 = 0x29U

///|
const FORM_ADDRX2 : UInt32 = 0x2AU

///|
const FORM_ADDRX3 : UInt32 = 0x2BU

///|
const FORM_ADDRX4 : UInt32 = 0x2CU

///|
const FORM_GNU_REF_ALT : UInt32 = 0x1F20U

///|
const FORM_GNU_STRP_ALT : UInt32 = 0x1F21U

// DWARF 5 unit header unit types (DW_UT_*).

///|
const UT_TYPE : Byte = b'\x02'

///|
const UT_SKELETON : Byte = b'\x04'

///|
const UT_SPLIT_COMPILE : Byte = b'\x05'

///|
const UT_SPLIT_TYPE : Byte = b'\x06'

// DWARF 5 rnglists entry opcodes (DW_RLE_*).

///|
const RLE_END_OF_LIST : Byte = b'\x00'

///|
const RLE_BASE_ADDRESSX : Byte = b'\x01'

///|
const RLE_STARTX_ENDX : Byte = b'\x02'

///|
const RLE_STARTX_LENGTH : Byte = b'\x03'

///|
const RLE_OFFSET_PAIR : Byte = b'\x04'

///|
const RLE_BASE_ADDRESS : Byte = b'\x05'

///|
const RLE_START_END : Byte = b'\x06'

///|
const RLE_START_LENGTH : Byte = b'\x07'

// Line number program opcodes (DW_LNS_*, DW_LNE_*, DW_LNCT_*).

///|
const LNS_COPY : Int32 = 1

///|
const LNS_ADVANCE_PC : Int32 = 2

///|
const LNS_ADVANCE_LINE : Int32 = 3

///|
const LNS_SET_FILE : Int32 = 4

///|
const LNS_SET_COLUMN : Int32 = 5

///|
const LNS_NEGATE_STMT : Int32 = 6

///|
const LNS_SET_BASIC_BLOCK : Int32 = 7

///|
const LNS_CONST_ADD_PC : Int32 = 8

///|
const LNS_FIXED_ADVANCE_PC : Int32 = 9

///|
const LNS_SET_PROLOGUE_END : Int32 = 10

///|
const LNS_SET_EPILOGUE_BEGIN : Int32 = 11

///|
const LNS_SET_ISA : Int32 = 12

///|
const LNE_END_SEQUENCE : Byte = b'\x01'

///|
const LNE_SET_ADDRESS : Byte = b'\x02'

///|
const LNE_DEFINE_FILE : Byte = b'\x03'

///|
const LNE_SET_DISCRIMINATOR : Byte = b'\x04'

///|
const LNCT_PATH : UInt32 = 0x01U

///|
const LNCT_DIRECTORY_INDEX : UInt32 = 0x02U

///|
const LNCT_TIMESTAMP : UInt32 = 0x03U

///|
const LNCT_SIZE : UInt32 = 0x04U

///|
const LNCT_MD5 : UInt32 = 0x05U

///|
/// Return a human-readable name for a DWARF tag code.
pub fn tag_name(tag : UInt32) -> String {
  match tag {
    TAG_ARRAY_TYPE => "ArrayType"
    TAG_CLASS_TYPE => "ClassType"
    TAG_ENTRY_POINT => "EntryPoint"
    TAG_ENUMERATION_TYPE => "EnumerationType"
    TAG_FORMAL_PARAMETER => "FormalParameter"
    TAG_LEXICAL_BLOCK => "LexDwarfBlock"
    TAG_MEMBER => "Member"
    TAG_POINTER_TYPE => "PointerType"
    TAG_REFERENCE_TYPE => "ReferenceType"
    TAG_COMPILE_UNIT => "CompileUnit"
    TAG_STRUCT_TYPE => "StructType"
    TAG_SUBROUTINE_TYPE => "SubroutineType"
    TAG_TYPEDEF => "Typedef"
    TAG_UNION_TYPE => "UnionType"
    TAG_INLINED_SUBROUTINE => "InlinedSubroutine"
    TAG_SUBRANGE_TYPE => "SubrangeType"
    TAG_BASE_TYPE => "BaseType"
    TAG_CONST_TYPE => "ConstType"
    TAG_ENUMERATOR => "Enumerator"
    TAG_SUBPROGRAM => "Subprogram"
    TAG_VARIABLE => "Variable"
    TAG_VOLATILE_TYPE => "VolatileType"
    TAG_NAMESPACE => "Namespace"
    TAG_PARTIAL_UNIT => "PartialUnit"
    TAG_TYPE_UNIT => "TypeUnit"
    TAG_SKELETON_UNIT => "SkeletonUnit"
    _ => "Tag(\{tag})"
  }
}

///|
/// Return a human-readable name for a DWARF attribute code.
pub fn attr_name(attr : UInt32) -> String {
  match attr {
    ATTR_SIBLING => "Sibling"
    ATTR_LOCATION => "Location"
    ATTR_NAME => "Name"
    ATTR_BYTE_SIZE => "ByteSize"
    ATTR_BIT_OFFSET => "BitOffset"
    ATTR_BIT_SIZE => "BitSize"
    ATTR_STMT_LIST => "StmtList"
    ATTR_LOW_PC => "Lowpc"
    ATTR_HIGH_PC => "Highpc"
    ATTR_LANGUAGE => "Language"
    ATTR_COMP_DIR => "CompDir"
    ATTR_CONST_VALUE => "ConstValue"
    ATTR_INLINE => "Inline"
    ATTR_PRODUCER => "Producer"
    ATTR_ABSTRACT_ORIGIN => "AbstractOrigin"
    ATTR_DATA_MEMBER_LOC => "DataMemberLoc"
    ATTR_DECL_COLUMN => "DeclColumn"
    ATTR_DECL_FILE => "DeclFile"
    ATTR_DECL_LINE => "DeclLine"
    ATTR_DECLARATION => "Declaration"
    ATTR_ENCODING => "Encoding"
    ATTR_EXTERNAL => "External"
    ATTR_FRAME_BASE => "FrameBase"
    ATTR_SPECIFICATION => "Specification"
    ATTR_TYPE => "Type"
    ATTR_ENTRY_PC => "Entrypc"
    ATTR_RANGES => "Ranges"
    ATTR_CALL_FILE => "CallFile"
    ATTR_CALL_LINE => "CallLine"
    ATTR_LINKAGE_NAME => "LinkageName"
    ATTR_STR_OFFSETS_BASE => "StrOffsetsBase"
    ATTR_ADDR_BASE => "AddrBase"
    ATTR_RNGLISTS_BASE => "RnglistsBase"
    ATTR_LOCLISTS_BASE => "LoclistsBase"
    _ => "Attr(\{attr})"
  }
}
