// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef DARWINBOOT_LOADER_INPUTS_H
#define DARWINBOOT_LOADER_INPUTS_H

// The memory of the loader's inputs.
//
// Two inputs reach the loader in memory that the firmware describes as neither free nor loader memory:
//
//  - the payload RAM disk. The first-stage boot loader places it in DRAM and names its range in the device tree
//    it hands to the firmware (/chosen linux,initrd-start and linux,initrd-end); the firmware's SEC phase keeps
//    that tree's address, the entry argument, in a GUID HOB, and a firmware block device serves the range.
//  - the boot entry's initrd: a pool buffer the boot manager filled from the payload and owns for the whole
//    Boot() call, which does not return once the kernel starts.
//
// Both are read for the last time before ExitBootServices: the RAM disk by the firmware's block device and file
// system, which end with the boot services, and the initrd by the copy into the window. XNU is told neither
// address, so nothing reads them afterwards.
//
// When the device tree carries /chosen/darwinboot-loader-inputs, two empty 32-byte records, the loader writes
// into it where each input lies, which memory type describes it and what became of it. With the excluded-range
// table (MemoryWindow.h) the whole pages of a verified input that lie inside the window then count as usable
// memory, the way an operating system returns the pages of its initrd to its page allocator. An input that is
// not verified, or that a memory type with a meaning of its own describes, stays excluded.

#include "MemoryWindow.h"

#define DARWIN_INPUT_PAYLOAD_DISK  0
#define DARWIN_INPUT_INITRD        1
#define DARWIN_INPUT_COUNT         2
#define DARWIN_INPUT_RECORD_SIZE   32

// State bits of a record.
#define DARWIN_INPUT_LOCATED   1  // the range is known
#define DARWIN_INPUT_VERIFIED  2  // the range is the input: the boot volume's block device reads from it, or the caller owns it
#define DARWIN_INPUT_INSIDE          4   // the whole range lies inside the window
#define DARWIN_INPUT_USABLE          8   // its whole pages inside the window are usable memory of XNU
#define DARWIN_INPUT_OUTSIDE_USABLE  16  // its whole pages outside the window are offered via darwinboot-memory-outside

// The type of a range that no descriptor, or more than one memory type, describes.
#define DARWIN_INPUT_TYPE_NONE  0xFFFFFFFFU

// A flattened device tree larger than this is not read.
#define DARWIN_FDT_LIMIT  0x4000000U

// In the device tree property: base, size, type, state and usable bytes, little-endian, in this order.
typedef struct {
  UINT64  Base;
  UINT64  Size;
  UINT32  Type;
  UINT32  State;
  UINT64  Usable;
} DARWIN_LOADER_INPUT;

// The first eight data bytes of the GUID extension HOB named Guid (16 bytes, as stored) in the HOB list of
// Limit bytes at Hob. FALSE when the list ends, or leaves Limit, before such a HOB.
STATIC
BOOLEAN
DarwinHobValue (CONST UINT8 *Hob, UINTN Limit, CONST UINT8 *Guid, UINT64 *Value)
{
  UINTN   Offset;
  UINT16  Type;
  UINT16  Length;

  for (Offset = 0; (Offset <= Limit) && (Limit - Offset >= 8); Offset += Length) {
    Type = ReadUnaligned16 ((CONST UINT16 *)(Hob + Offset));
    Length = ReadUnaligned16 ((CONST UINT16 *)(Hob + Offset + 2));
    if ((Type == 0xFFFF) || (Length < 8) || (Length > Limit - Offset)) { return FALSE; }
    if ((Type == 4) && (Length >= 32) && (CompareMem (Hob + Offset + 8, Guid, 16) == 0)) {
      *Value = ReadUnaligned64 ((CONST UINT64 *)(Hob + Offset + 24));
      return TRUE;
    }
  }
  return FALSE;
}

// The bytes of a HOB list, from the end address its first HOB (the hand-off information table) records. Zero
// when the list does not begin with that table or the address does not follow it within Limit bytes.
STATIC
UINTN
DarwinHobListSize (CONST UINT8 *Hob, UINT64 Address, UINT64 Limit)
{
  UINT64  End;

  if ((ReadUnaligned16 ((CONST UINT16 *)Hob) != 1) || (ReadUnaligned16 ((CONST UINT16 *)(Hob + 2)) < 56)) { return 0; }
  End = ReadUnaligned64 ((CONST UINT64 *)(Hob + 48));
  if ((End < Address) || (End - Address < 56) || (End - Address > Limit - 8)) { return 0; }
  return (UINTN)(End - Address + 8);
}

STATIC
UINT32
DarwinBe32 (CONST UINT8 *Bytes)
{
  return ((UINT32)Bytes[0] << 24) | ((UINT32)Bytes[1] << 16) | ((UINT32)Bytes[2] << 8) | Bytes[3];
}

// TRUE when the string of the strings block that starts at Name is Wanted, terminator included.
STATIC
BOOLEAN
DarwinFdtName (CONST UINT8 *Strings, UINT32 Size, UINT32 Name, CONST CHAR8 *Wanted, UINTN WantedSize)
{
  return (Name < Size) && (WantedSize <= Size - Name) && (CompareMem (Strings + Name, Wanted, WantedSize) == 0);
}

// The range the flattened device tree at Fdt gives for the initrd: /chosen linux,initrd-start and
// linux,initrd-end, each one 32-bit or 64-bit big-endian cell value. Every offset is checked against the sizes
// in the tree's header, and nothing beyond the header's total size is read. FALSE for anything but a version 17
// tree that holds both properties once, with the end behind the start.
STATIC
BOOLEAN
DarwinFdtInitrd (CONST UINT8 *Fdt, UINT64 *Start, UINT64 *End)
{
  UINT32       Total;
  UINT32       StructOffset;
  UINT32       StructSize;
  UINT32       StringsOffset;
  UINT32       StringsSize;
  UINT32       Offset;
  UINT32       Token;
  UINT32       Length;
  UINT32       Name;
  UINT32       Depth;
  UINT64       Value;
  BOOLEAN      Chosen;
  BOOLEAN      HasStart;
  BOOLEAN      HasEnd;
  BOOLEAN      IsStart;
  BOOLEAN      IsEnd;
  CONST UINT8  *Struct;

  if (DarwinBe32 (Fdt) != 0xD00DFEED) { return FALSE; }
  Total = DarwinBe32 (Fdt + 4);
  StructOffset = DarwinBe32 (Fdt + 8);
  StringsOffset = DarwinBe32 (Fdt + 12);
  StringsSize = DarwinBe32 (Fdt + 32);
  StructSize = DarwinBe32 (Fdt + 36);
  if ((Total < 40) || (Total > DARWIN_FDT_LIMIT) || (DarwinBe32 (Fdt + 20) < 17) || (DarwinBe32 (Fdt + 24) > 17) ||
      (StructOffset < 40) || (StructOffset & 3) || (StructOffset > Total) || (StructSize > Total - StructOffset) ||
      (StringsOffset < 40) || (StringsOffset > Total) || (StringsSize > Total - StringsOffset)) { return FALSE; }
  Struct = Fdt + StructOffset;
  Depth = 0;
  Chosen = FALSE;
  HasStart = FALSE;
  HasEnd = FALSE;
  for (Offset = 0; StructSize - Offset >= 4; ) {
    Token = DarwinBe32 (Struct + Offset);
    Offset += 4;
    if (Token == 4) { continue; }
    if (Token == 1) {
      // A node: its name, terminated and padded to four bytes. /chosen is a child of the root.
      Name = Offset;
      while ((Offset < StructSize) && (Struct[Offset] != 0)) { Offset++; }
      if (Offset >= StructSize) { return FALSE; }
      Depth++;
      if ((Depth == 2) && (Offset - Name == 6) && (CompareMem (Struct + Name, "chosen", 6) == 0)) {
        if (Chosen || HasStart || HasEnd) { return FALSE; }
        Chosen = TRUE;
      }
      Offset = (Offset + 4) & ~3U;
      if (Offset > StructSize) { return FALSE; }
      continue;
    }
    if (Token == 2) {
      if (Depth == 0) { return FALSE; }
      if ((Depth == 2) && Chosen) { break; }
      Depth--;
      if (Depth == 0) { break; }
      continue;
    }
    if (Token != 3) { break; }
    if ((Depth == 0) || (StructSize - Offset < 8)) { return FALSE; }
    Length = DarwinBe32 (Struct + Offset);
    Name = DarwinBe32 (Struct + Offset + 4);
    Offset += 8;
    if ((Length > StructSize - Offset) || (((Length + 3) & ~3U) > StructSize - Offset)) { return FALSE; }
    if (Chosen && (Depth == 2)) {
      IsStart = DarwinFdtName (Fdt + StringsOffset, StringsSize, Name, "linux,initrd-start", sizeof ("linux,initrd-start"));
      IsEnd = DarwinFdtName (Fdt + StringsOffset, StringsSize, Name, "linux,initrd-end", sizeof ("linux,initrd-end"));
      if (IsStart || IsEnd) {
        if (((Length != 4) && (Length != 8)) || (IsStart ? HasStart : HasEnd)) { return FALSE; }
        Value = DarwinBe32 (Struct + Offset);
        if (Length == 8) { Value = (Value << 32) | DarwinBe32 (Struct + Offset + 4); }
        if (IsStart) { *Start = Value; HasStart = TRUE; } else { *End = Value; HasEnd = TRUE; }
      }
    }
    Offset += (Length + 3) & ~3U;
  }
  return HasStart && HasEnd && (*End > *Start);
}

// The memory type of [Start, End) when descriptors of one type cover all of it, else DARWIN_INPUT_TYPE_NONE.
STATIC
UINT32
DarwinRangeType (CONST VOID *Map, UINTN MapSize, UINTN Stride, UINT64 Start, UINT64 End)
{
  CONST EFI_MEMORY_DESCRIPTOR  *Descriptor;
  UINTN                        Offset;
  UINT64                       Cursor;
  UINT64                       Limit;
  UINT32                       Type;
  BOOLEAN                      Found;

  Type = DARWIN_INPUT_TYPE_NONE;
  if (Start >= End) { return Type; }
  for (Cursor = Start; Cursor < End; Cursor = Limit) {
    Found = FALSE;
    Limit = Cursor;
    for (Offset = 0; Offset + Stride <= MapSize; Offset += Stride) {
      Descriptor = (CONST EFI_MEMORY_DESCRIPTOR *)((CONST UINT8 *)Map + Offset);
      if ((Descriptor->NumberOfPages == 0) ||
          (Descriptor->NumberOfPages > (MAX_UINT64 - Descriptor->PhysicalStart) / EFI_PAGE_SIZE) ||
          (Descriptor->PhysicalStart > Cursor) ||
          (Descriptor->PhysicalStart + Descriptor->NumberOfPages * EFI_PAGE_SIZE <= Cursor)) { continue; }
      if ((Cursor != Start) && (Descriptor->Type != Type)) { return DARWIN_INPUT_TYPE_NONE; }
      Type = Descriptor->Type;
      Limit = Descriptor->PhysicalStart + Descriptor->NumberOfPages * EFI_PAGE_SIZE;
      Found = TRUE;
      break;
    }
    if (!Found) { return DARWIN_INPUT_TYPE_NONE; }
  }
  return Type;
}

// Memory types whose pages a verified input may hand to XNU: the types that are usable anyway, the pool and
// page allocations of the boot services, and memory the platform reserved for what the first-stage loader
// placed there. Every other type has a meaning of its own (runtime services, ACPI, device or unusable memory).
STATIC
BOOLEAN
DarwinInputTypeReleasable (UINT32 Type)
{
  return DarwinMemoryUsable (Type) || (Type == EfiBootServicesData) || (Type == EfiReservedMemoryType);
}

// Adds to the loader's copy of the memory map, which holds Capacity bytes, a descriptor that describes the
// page range [Start, End) as Type. The firmware's own descriptor of the range stays; the window and outside
// helpers read usable/free memory from any descriptor that covers an address. FALSE when the copy has no room.
STATIC
BOOLEAN
DarwinMapAddType (VOID *Map, UINTN *MapSize, UINTN Capacity, UINTN Stride, UINT32 Type, UINT64 Start, UINT64 End)
{
  EFI_MEMORY_DESCRIPTOR  *Descriptor;

  if ((Stride < sizeof (EFI_MEMORY_DESCRIPTOR)) || (*MapSize > Capacity) || (Capacity - *MapSize < Stride) ||
      (Start >= End) || ((Start | End) & (EFI_PAGE_SIZE - 1))) { return FALSE; }
  Descriptor = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)Map + *MapSize);
  ZeroMem (Descriptor, Stride);
  Descriptor->Type = Type;
  Descriptor->PhysicalStart = Start;
  Descriptor->NumberOfPages = (End - Start) / EFI_PAGE_SIZE;
  *MapSize += Stride;
  return TRUE;
}

STATIC
BOOLEAN
DarwinMapAddUsable (VOID *Map, UINTN *MapSize, UINTN Capacity, UINTN Stride, UINT64 Start, UINT64 End)
{
  return DarwinMapAddType (Map, MapSize, Capacity, Stride, EfiLoaderData, Start, End);
}

// TRUE when Token appears as a whitespace-delimited argument in CommandLine (e.g. "payload-disk-outside=0").
STATIC
BOOLEAN
DarwinBootArgDisabled (CONST CHAR8 *CommandLine, CONST CHAR8 *Token)
{
  UINTN  TokenLen;
  UINTN  Pos;
  UINTN  Match;

  if ((CommandLine == NULL) || (Token == NULL) || (Token[0] == 0)) { return FALSE; }
  TokenLen = 0;
  while (Token[TokenLen] != 0) { TokenLen++; }
  Pos = 0;
  while (CommandLine[Pos] != 0) {
    while ((CommandLine[Pos] == ' ') || (CommandLine[Pos] == '	')) { Pos++; }
    if (CommandLine[Pos] == 0) { break; }
    Match = 0;
    while ((Match < TokenLen) && (CommandLine[Pos + Match] == Token[Match])) { Match++; }
    if ((Match == TokenLen) && ((CommandLine[Pos + Match] == 0) || (CommandLine[Pos + Match] == ' ') || (CommandLine[Pos + Match] == '	'))) {
      return TRUE;
    }
    while ((CommandLine[Pos] != 0) && (CommandLine[Pos] != ' ') && (CommandLine[Pos] != '	')) { Pos++; }
  }
  return FALSE;
}

// Completes the records from a memory map as the firmware returned it: the type of each located input and
// whether it lies inside the window [Base, Base + Size). With Release, the whole pages of a verified input of a
// releasable type that lie inside the window become usable memory in the loader's copy of the map, so the
// excluded-range table written from the copy leaves them out. A range the copy has no room for stays excluded.
STATIC
VOID
DarwinDescribeInputs (
  VOID                 *Map,
  UINTN                *MapSize,
  UINTN                Capacity,
  UINTN                Stride,
  UINT64               Base,
  UINT64               Size,
  BOOLEAN              Release,
  DARWIN_LOADER_INPUT  *Inputs
  )
{
  UINTN   Index;
  UINT64  First;
  UINT64  Last;

  // Types first, from the firmware's descriptors alone.
  for (Index = 0; Index < DARWIN_INPUT_COUNT; Index++) {
    Inputs[Index].State &= DARWIN_INPUT_LOCATED | DARWIN_INPUT_VERIFIED;
    Inputs[Index].Usable = 0;
    Inputs[Index].Type = DARWIN_INPUT_TYPE_NONE;
    if (!(Inputs[Index].State & DARWIN_INPUT_LOCATED) || (Inputs[Index].Size == 0) ||
        (Inputs[Index].Size > MAX_UINT64 - Inputs[Index].Base)) {
      Inputs[Index].State = 0;
      continue;
    }
    Inputs[Index].Type = DarwinRangeType (Map, *MapSize, Stride, Inputs[Index].Base, Inputs[Index].Base + Inputs[Index].Size);
    if ((Inputs[Index].Base >= Base) && (Inputs[Index].Base - Base <= Size) &&
        (Inputs[Index].Size <= Size - (Inputs[Index].Base - Base))) {
      Inputs[Index].State |= DARWIN_INPUT_INSIDE;
    }
  }
  for (Index = 0; Release && (Index < DARWIN_INPUT_COUNT); Index++) {
    if (!(Inputs[Index].State & DARWIN_INPUT_VERIFIED) || !DarwinInputTypeReleasable (Inputs[Index].Type) ||
        (Inputs[Index].Base > MAX_UINT64 - (EFI_PAGE_SIZE - 1))) { continue; }
    First = (Inputs[Index].Base + EFI_PAGE_SIZE - 1) & ~(UINT64)(EFI_PAGE_SIZE - 1);
    Last = (Inputs[Index].Base + Inputs[Index].Size) & ~(UINT64)(EFI_PAGE_SIZE - 1);
    if (First < Base) { First = Base; }
    if (Last > Base + Size) { Last = Base + Size; }
    if ((First >= Last) ||
        (!DarwinMemoryUsable (Inputs[Index].Type) && !DarwinMapAddUsable (Map, MapSize, Capacity, Stride, First, Last))) { continue; }
    Inputs[Index].Usable = Last - First;
    Inputs[Index].State |= DARWIN_INPUT_USABLE;
  }
}

// Offers the verified payload RAM disk's whole pages outside the window [Base, Base + Size) to DarwinOutsideRanges
// by appending EfiConventionalMemory descriptors to the loader's copy of the memory map. Must run after
// DarwinDescribeInputs (so Inputs[DARWIN_INPUT_PAYLOAD_DISK].Type reflects the unmodified firmware map) and before
// DarwinOutsideRanges / DarwinWriteInputs.
//
// Safety: only DARWIN_INPUT_PAYLOAD_DISK (verified against BlockIo before ExitBootServices and never read by XNU)
// is eligible -- never DARWIN_INPUT_INITRD (BootServicesData pool). Every appended range is strictly outside
// [Base, Base + Size), so DescribeWindow is unaffected; XNU still probes each adopted page via ml_memory_probe().
STATIC
BOOLEAN
DarwinReleaseOutsidePayload (
  VOID                 *Map,
  UINTN                *MapSize,
  UINTN                Capacity,
  UINTN                Stride,
  UINT64               Base,
  UINT64               Size,
  DARWIN_LOADER_INPUT  *Inputs
  )
{
  DARWIN_LOADER_INPUT  *Input;
  UINT64               First;
  UINT64               Last;
  UINT64               Limit;
  UINT64               PieceBase[2];
  UINT64               PieceEnd[2];
  UINTN                PieceCount;
  UINTN                Index;
  UINT64               AddedBytes;

  Input = &Inputs[DARWIN_INPUT_PAYLOAD_DISK];
  if (((Input->State & (DARWIN_INPUT_LOCATED | DARWIN_INPUT_VERIFIED)) != (DARWIN_INPUT_LOCATED | DARWIN_INPUT_VERIFIED)) ||
      (Input->Size == 0) || (Input->Size > MAX_UINT64 - Input->Base) ||
      !DarwinInputTypeReleasable (Input->Type) || (Input->Base > MAX_UINT64 - (EFI_PAGE_SIZE - 1))) {
    return FALSE;
  }
  First = (Input->Base + EFI_PAGE_SIZE - 1) & ~(UINT64)(EFI_PAGE_SIZE - 1);
  Last = (Input->Base + Input->Size) & ~(UINT64)(EFI_PAGE_SIZE - 1);
  if (First >= Last) { return FALSE; }
  Limit = (Size <= MAX_UINT64 - Base) ? (Base + Size) : MAX_UINT64;

  PieceCount = 0;
  // Piece below the window: [First, min(Last, align_down(Base, 4K))).
  {
    UINT64  BelowEnd = (Last < Base) ? Last : (Base & ~(UINT64)(EFI_PAGE_SIZE - 1));
    if (First < BelowEnd) {
      PieceBase[PieceCount] = First;
      PieceEnd[PieceCount] = BelowEnd;
      PieceCount++;
    }
  }
  // Piece above the window: [max(First, align_up(Limit, 4K)), Last).
  if (Limit <= MAX_UINT64 - (EFI_PAGE_SIZE - 1)) {
    UINT64  AboveBase = (Limit + EFI_PAGE_SIZE - 1) & ~(UINT64)(EFI_PAGE_SIZE - 1);
    if (First > AboveBase) { AboveBase = First; }
    if (AboveBase < Last) {
      PieceBase[PieceCount] = AboveBase;
      PieceEnd[PieceCount] = Last;
      PieceCount++;
    }
  }
  if (PieceCount == 0) { return FALSE; }

  // Atomic capacity check before mutating Map when synthetic EfiConventionalMemory descriptors are required.
  if (Input->Type != EfiConventionalMemory) {
    if ((Stride < sizeof (EFI_MEMORY_DESCRIPTOR)) || (*MapSize > Capacity) || ((Capacity - *MapSize) / Stride < PieceCount)) {
      return FALSE;
    }
    for (Index = 0; Index < PieceCount; Index++) {
      if (!DarwinMapAddType (Map, MapSize, Capacity, Stride, EfiConventionalMemory, PieceBase[Index], PieceEnd[Index])) {
        return FALSE;
      }
    }
  }
  AddedBytes = 0;
  for (Index = 0; Index < PieceCount; Index++) {
    AddedBytes += PieceEnd[Index] - PieceBase[Index];
  }
  Input->Usable += AddedBytes;
  Input->State |= DARWIN_INPUT_OUTSIDE_USABLE;
  return TRUE;
}

// Writes the records into the device tree property, which is not necessarily aligned.
STATIC
VOID
DarwinWriteInputs (UINT8 *Table, CONST DARWIN_LOADER_INPUT *Inputs)
{
  UINTN  Index;

  for (Index = 0; Index < DARWIN_INPUT_COUNT; Index++, Table += DARWIN_INPUT_RECORD_SIZE) {
    WriteUnaligned64 ((UINT64 *)Table, Inputs[Index].Base);
    WriteUnaligned64 ((UINT64 *)(Table + 8), Inputs[Index].Size);
    WriteUnaligned32 ((UINT32 *)(Table + 16), Inputs[Index].Type);
    WriteUnaligned32 ((UINT32 *)(Table + 20), Inputs[Index].State);
    WriteUnaligned64 ((UINT64 *)(Table + 24), Inputs[Index].Usable);
  }
}


STATIC
UINT32
DarwinLe32 (CONST UINT8 *Bytes)
{
  return (UINT32)Bytes[0] | ((UINT32)Bytes[1] << 8) | ((UINT32)Bytes[2] << 16) | ((UINT32)Bytes[3] << 24);
}

// Packed FAT ("UNXNFAT1", UniXNURamDiskDxe uefi-chunks) header and chunk table parsing.
#define DARWIN_PACKED_FAT_HEADER  24U
#define DARWIN_PACKED_FAT_CHUNK   (1024U * 1024U)
#define DARWIN_PACKED_FAT_LIMIT   (1024ULL * 1024ULL * 1024ULL)

STATIC
BOOLEAN
DarwinPackedFatGeometry (
  CONST UINT8  *Base,
  UINT64       RawSize,
  UINT64       *LogicalBytes,
  UINT32       *ChunkCount
  )
{
  UINT64  Logical;
  UINT32  ChunkSize;
  UINT32  Count;

  if ((Base == NULL) || (RawSize < DARWIN_PACKED_FAT_HEADER) || (CompareMem (Base, "UNXNFAT1", 8) != 0)) {
    return FALSE;
  }
  Logical = ReadUnaligned64 ((CONST UINT64 *)(Base + 8));
  ChunkSize = DarwinLe32 (Base + 16);
  Count = DarwinLe32 (Base + 20);
  if ((ChunkSize != DARWIN_PACKED_FAT_CHUNK) || (Logical == 0) || (Logical > DARWIN_PACKED_FAT_LIMIT) ||
      ((Logical % 512) != 0) ||
      (Count != (UINT32)((Logical + DARWIN_PACKED_FAT_CHUNK - 1) / DARWIN_PACKED_FAT_CHUNK)) ||
      ((UINT64)DARWIN_PACKED_FAT_HEADER + (UINT64)Count * 8 > RawSize)) {
    return FALSE;
  }
  {
    UINT64  TableEnd = (UINT64)DARWIN_PACKED_FAT_HEADER + (UINT64)Count * 8;
    UINT64  PrevEnd = TableEnd;
    UINT32  Idx;

    for (Idx = 0; Idx < Count; Idx++) {
      UINT32  Off = DarwinLe32 (Base + DARWIN_PACKED_FAT_HEADER + (UINTN)Idx * 8);
      UINT32  Len = DarwinLe32 (Base + DARWIN_PACKED_FAT_HEADER + (UINTN)Idx * 8 + 4);
      if (((UINT64)Off < PrevEnd) || (Len < 8) || ((UINT64)Off > RawSize) || ((UINT64)Len > RawSize - (UINT64)Off)) {
        return FALSE;
      }
      PrevEnd = (UINT64)Off + (UINT64)Len;
    }
  }
  *LogicalBytes = Logical;
  *ChunkCount = Count;
  return TRUE;
}

STATIC
BOOLEAN
DarwinPackedFatChunk (
  CONST UINT8  *Base,
  UINT64       RawSize,
  UINT32       ChunkCount,
  UINT32       Index,
  UINT32       *Offset,
  UINT32       *Length
  )
{
  UINT32  Off;
  UINT32  Len;

  if ((Base == NULL) || (Index >= ChunkCount)) { return FALSE; }
  Off = DarwinLe32 (Base + DARWIN_PACKED_FAT_HEADER + (UINTN)Index * 8);
  Len = DarwinLe32 (Base + DARWIN_PACKED_FAT_HEADER + (UINTN)Index * 8 + 4);
  if ((Off < DARWIN_PACKED_FAT_HEADER + ChunkCount * 8) || (Len < 8) || ((UINT64)Off + Len > RawSize)) {
    return FALSE;
  }
  *Offset = Off;
  *Length = Len;
  return TRUE;
}

// Appends synthetic EfiConventionalMemory descriptor(s) for the parts of [First, Last) (already page-aligned)
// that lie strictly outside [Base, Base + Size). Returns the number of bytes added.
STATIC
UINT64
DarwinAddOutsideConventional (
  VOID    *Map,
  UINTN   *MapSize,
  UINTN   Capacity,
  UINTN   Stride,
  UINT64  Base,
  UINT64  Size,
  UINT64  First,
  UINT64  Last
  )
{
  UINT64  Limit;
  UINT64  PieceBase[2];
  UINT64  PieceEnd[2];
  UINTN   PieceCount;
  UINTN   Index;
  UINT64  Added;

  if ((First >= Last) || ((First | Last) & (EFI_PAGE_SIZE - 1))) { return 0; }
  Limit = (Size <= MAX_UINT64 - Base) ? (Base + Size) : MAX_UINT64;
  PieceCount = 0;
  {
    UINT64  BelowEnd = (Last < Base) ? Last : (Base & ~(UINT64)(EFI_PAGE_SIZE - 1));
    if (First < BelowEnd) {
      PieceBase[PieceCount] = First;
      PieceEnd[PieceCount] = BelowEnd;
      PieceCount++;
    }
  }
  if (Limit <= MAX_UINT64 - (EFI_PAGE_SIZE - 1)) {
    UINT64  AboveBase = (Limit + EFI_PAGE_SIZE - 1) & ~(UINT64)(EFI_PAGE_SIZE - 1);
    if (First > AboveBase) { AboveBase = First; }
    if (AboveBase < Last) {
      PieceBase[PieceCount] = AboveBase;
      PieceEnd[PieceCount] = Last;
      PieceCount++;
    }
  }
  if ((PieceCount == 0) || (Stride < sizeof (EFI_MEMORY_DESCRIPTOR)) ||
      (*MapSize > Capacity) || ((Capacity - *MapSize) / Stride < PieceCount)) {
    return 0;
  }
  Added = 0;
  for (Index = 0; Index < PieceCount; Index++) {
    if (!DarwinMapAddType (Map, MapSize, Capacity, Stride, EfiConventionalMemory, PieceBase[Index], PieceEnd[Index])) {
      return 0;
    }
    Added += PieceEnd[Index] - PieceBase[Index];
  }
  return Added;
}

STATIC
BOOLEAN
DarwinNodeNameMatch (CONST UINT8 *Name, UINTN NameLen, CONST CHAR8 *Wanted)
{
  UINTN  Index;

  for (Index = 0; Wanted[Index] != 0; Index++) {
    if ((Index >= NameLen) || (Name[Index] != (UINT8)Wanted[Index])) { return FALSE; }
  }
  return Index == NameLen;
}

STATIC
BOOLEAN
DarwinStringEquals (CONST UINT8 *Bytes, UINT32 Length, CONST CHAR8 *Wanted)
{
  UINTN  Index;

  for (Index = 0; Wanted[Index] != 0; Index++) {
    if ((Index >= Length) || (Bytes[Index] != (UINT8)Wanted[Index])) { return FALSE; }
  }
  return (Index < Length) && (Bytes[Index] == 0);
}

STATIC
UINT64
DarwinBe64 (CONST UINT8 *Bytes)
{
  return ((UINT64)DarwinBe32 (Bytes) << 32) | (UINT64)DarwinBe32 (Bytes + 4);
}

STATIC
BOOLEAN
DarwinFdtCollectMemReserve (
  CONST UINT8        *Fdt,
  UINT32             Total,
  DARWIN_PHYS_RANGE  *Out,
  UINTN              *OutCount,
  UINTN              MaxOut
  )
{
  UINT32  RsvOff;

  RsvOff = DarwinBe32 (Fdt + 16);
  if ((RsvOff < 40) || (RsvOff & 7) || (RsvOff > Total)) { return FALSE; }
  while (Total - RsvOff >= 16) {
    UINT64  Base = DarwinBe64 (Fdt + RsvOff);
    UINT64  Size = DarwinBe64 (Fdt + RsvOff + 8);
    RsvOff += 16;
    if ((Base == 0) && (Size == 0)) { return TRUE; }
    if (Size == 0) { continue; }
    if (*OutCount >= MaxOut) { return FALSE; }
    Out[*OutCount].Base = Base;
    Out[*OutCount].Size = Size;
    (*OutCount)++;
  }
  return FALSE;
}

STATIC
BOOLEAN
DarwinSubtractReservedList (
  CONST DARWIN_PHYS_RANGE  *In,
  UINTN                    InCount,
  CONST DARWIN_PHYS_RANGE  *Exclude,
  UINTN                    ExcludeCount,
  DARWIN_PHYS_RANGE        *Out,
  UINTN                    *OutCount,
  UINTN                    MaxOut
  )
{
  DARWIN_PHYS_RANGE  WorkA[32];
  DARWIN_PHYS_RANGE  WorkB[32];
  UINTN              WorkCount;
  UINTN              I;
  UINTN              J;
  UINTN              K;

  if (InCount > (sizeof (WorkA) / sizeof ((WorkA)[0]))) { return FALSE; }
  WorkCount = 0;
  for (I = 0; I < InCount; I++) {
    UINT64  A = In[I].Base;
    UINT64  B;
    if ((In[I].Size == 0) || (In[I].Size > MAX_UINT64 - A)) { continue; }
    B = (A + In[I].Size) & ~(UINT64)(EFI_PAGE_SIZE - 1);
    A = (A + EFI_PAGE_SIZE - 1) & ~(UINT64)(EFI_PAGE_SIZE - 1);
    if (A >= B) { continue; }
    WorkA[WorkCount].Base = A;
    WorkA[WorkCount].Size = B - A;
    WorkCount++;
  }
  for (J = 0; J < ExcludeCount; J++) {
    UINT64  ExBase = Exclude[J].Base;
    UINT64  ExSize = Exclude[J].Size;
    UINT64  ExEnd;
    UINTN   NextCount = 0;

    if (ExSize == 0) { continue; }
    ExEnd = (ExSize <= MAX_UINT64 - ExBase) ? (ExBase + ExSize) : MAX_UINT64;
    ExBase &= ~(UINT64)(EFI_PAGE_SIZE - 1);
    ExEnd = (ExEnd <= MAX_UINT64 - (EFI_PAGE_SIZE - 1)) ? ((ExEnd + EFI_PAGE_SIZE - 1) & ~(UINT64)(EFI_PAGE_SIZE - 1)) : MAX_UINT64;
    for (K = 0; K < WorkCount; K++) {
      UINT64  A = WorkA[K].Base;
      UINT64  B = A + WorkA[K].Size;
      if ((ExEnd <= A) || (ExBase >= B)) {
        if (NextCount >= (sizeof (WorkB) / sizeof ((WorkB)[0]))) { return FALSE; }
        WorkB[NextCount++] = WorkA[K];
      } else {
        if (A < ExBase) {
          if (NextCount >= (sizeof (WorkB) / sizeof ((WorkB)[0]))) { return FALSE; }
          WorkB[NextCount].Base = A;
          WorkB[NextCount].Size = ExBase - A;
          NextCount++;
        }
        if (ExEnd < B) {
          if (NextCount >= (sizeof (WorkB) / sizeof ((WorkB)[0]))) { return FALSE; }
          WorkB[NextCount].Base = ExEnd;
          WorkB[NextCount].Size = B - ExEnd;
          NextCount++;
        }
      }
    }
    WorkCount = NextCount;
    for (K = 0; K < WorkCount; K++) { WorkA[K] = WorkB[K]; }
  }
  if (WorkCount > MaxOut) { return FALSE; }
  for (K = 0; K < WorkCount; K++) { Out[K] = WorkA[K]; }
  *OutCount = WorkCount;
  return TRUE;
}

// Reclaims the unused tail of the EfiReservedMemoryType descriptor holding the GOP framebuffer, strictly bounded
// by the FDT /reserved-memory splash node containing [VideoBase, VideoBase + VideoBytes), keeping at least
// max(VideoBytes, 24 MiB) reserved for boot console/fallback/panic screen, and subtracting all other FDT
// /reserved-memory nodes (including multi-tuple reg) and /memreserve/ entries. Fails closed (returns 0).
STATIC
UINT64
DarwinReleaseOutsideSplashTail (
  VOID         *Map,
  UINTN        *MapSize,
  UINTN        Capacity,
  UINTN        Stride,
  UINT64       Base,
  UINT64       Size,
  CONST UINT8  *Fdt,
  UINT64       VideoBase,
  UINT64       VideoBytes,
  UINT64       GuardAlign
  )
{
  CONST EFI_MEMORY_DESCRIPTOR  *Descriptor;
  UINTN                        Offset;
  UINT64                       DescStart;
  UINT64                       DescEnd;
  UINT64                       FbEnd;
  UINT64                       GuardBytes;
  UINT64                       TailStart;
  UINT64                       SplashBase;
  UINT64                       SplashEnd;
  BOOLEAN                      FoundSplash;
  DARWIN_PHYS_RANGE            Other[128];
  UINTN                        OtherCount;
  DARWIN_PHYS_RANGE            Cand;
  DARWIN_PHYS_RANGE            Clean[16];
  UINTN                        CleanCount;
  UINT64                       TotalAdded;
  UINTN                        Idx;

  if ((Fdt == NULL) || (VideoBase == 0) || (VideoBytes == 0) || (VideoBytes > MAX_UINT64 - VideoBase) ||
      (GuardAlign < EFI_PAGE_SIZE) || ((GuardAlign & (GuardAlign - 1)) != 0) ||
      (DarwinBe32 (Fdt) != 0xD00DFEED)) {
    return 0;
  }
  FbEnd = VideoBase + VideoBytes;
  GuardBytes = (VideoBytes > (24ULL * 1024ULL * 1024ULL)) ? VideoBytes : (24ULL * 1024ULL * 1024ULL);
  if ((GuardBytes > MAX_UINT64 - VideoBase) || (VideoBase + GuardBytes > MAX_UINT64 - (GuardAlign - 1))) { return 0; }
  TailStart = (VideoBase + GuardBytes + GuardAlign - 1) & ~(GuardAlign - 1);

  {
    UINT32             Total = DarwinBe32 (Fdt + 4);
    UINT32             StructOffset = DarwinBe32 (Fdt + 8);
    UINT32             StringsOffset = DarwinBe32 (Fdt + 12);
    UINT32             StringsSize = DarwinBe32 (Fdt + 32);
    UINT32             StructSize = DarwinBe32 (Fdt + 36);
    CONST UINT8        *Struct;
    UINT32             FOff = 0;
    UINT32             Depth = 0;
    BOOLEAN            InReserved = FALSE;
    BOOLEAN            NameLooksSplash = FALSE;
    BOOLEAN            LabelLooksSplash = FALSE;
    BOOLEAN            SawEnd = FALSE;
    DARWIN_PHYS_RANGE  NodeRegs[16];
    UINTN              NodeRegCount = 0;

    if ((Total < 40) || (Total > DARWIN_FDT_LIMIT) || (DarwinBe32 (Fdt + 20) < 17) || (DarwinBe32 (Fdt + 24) > 17) ||
        (StructOffset < 40) || (StructOffset & 3) || (StructOffset > Total) || (StructSize > Total - StructOffset) ||
        (StringsOffset < 40) || (StringsOffset > Total) || (StringsSize > Total - StringsOffset)) {
      return 0;
    }
    OtherCount = 0;
    if (!DarwinFdtCollectMemReserve (Fdt, Total, Other, &OtherCount, (sizeof (Other) / sizeof ((Other)[0])))) { return 0; }
    Struct = Fdt + StructOffset;
    FoundSplash = FALSE;
    SplashBase = 0;
    SplashEnd = 0;
    while (StructSize - FOff >= 4) {
      UINT32  Token = DarwinBe32 (Struct + FOff);
      FOff += 4;
      if (Token == 4) { continue; }
      if (Token == 1) {
        UINT32  Name = FOff;
        UINTN   NLen;
        while ((FOff < StructSize) && (Struct[FOff] != 0)) { FOff++; }
        if (FOff >= StructSize) { return 0; }
        Depth++;
        if ((Depth == 2) && DarwinNodeNameMatch (Struct + Name, FOff - Name, "reserved-memory")) {
          InReserved = TRUE;
        } else if (InReserved && (Depth == 3)) {
          NLen = 0;
          while ((Name + NLen < FOff) && (Struct[Name + NLen] != '@')) { NLen++; }
          NameLooksSplash = DarwinNodeNameMatch (Struct + Name, NLen, "splash_region") ||
                            DarwinNodeNameMatch (Struct + Name, NLen, "cont_splash_region") ||
                            DarwinNodeNameMatch (Struct + Name, NLen, "framebuffer");
          LabelLooksSplash = FALSE;
          NodeRegCount = 0;
        }
        if ((FOff + 4U < FOff) || (((FOff + 4U) & ~3U) > StructSize)) { return 0; }
        FOff = (FOff + 4U) & ~3U;
      } else if (Token == 2) {
        if (InReserved && (Depth == 3)) {
          UINTN  R;
          for (R = 0; R < NodeRegCount; R++) {
            UINT64  RBase = NodeRegs[R].Base;
            UINT64  RSize = NodeRegs[R].Size;
            UINT64  REnd;
            if (RSize == 0) { continue; }
            if (RSize > MAX_UINT64 - RBase) { return 0; }
            REnd = RBase + RSize;
            if (!FoundSplash && (NameLooksSplash || LabelLooksSplash) && (RBase <= VideoBase) && (FbEnd <= REnd)) {
              FoundSplash = TRUE;
              SplashBase = RBase;
              SplashEnd = REnd;
            } else {
              if (OtherCount >= (sizeof (Other) / sizeof ((Other)[0]))) { return 0; }
              Other[OtherCount].Base = RBase;
              Other[OtherCount].Size = RSize;
              OtherCount++;
            }
          }
        }
        if (InReserved && (Depth == 2)) { InReserved = FALSE; }
        if (Depth == 0) { return 0; }
        Depth--;
      } else if (Token == 3) {
        UINT32  Len;
        UINT32  PName;
        UINT32  Aligned;
        if (StructSize - FOff < 8) { return 0; }
        Len = DarwinBe32 (Struct + FOff);
        PName = DarwinBe32 (Struct + FOff + 4);
        FOff += 8;
        if ((Len > StructSize - FOff) || (PName >= StringsSize) || (Len + 3U < Len)) { return 0; }
        Aligned = (Len + 3U) & ~3U;
        if (Aligned > StructSize - FOff) { return 0; }
        if (InReserved && (Depth == 3)) {
          if (DarwinFdtName (Fdt + StringsOffset, StringsSize, PName, "reg", sizeof ("reg"))) {
            UINT32  T;
            if ((Len == 0) || ((Len % 16) != 0)) { return 0; }
            for (T = 0; T < Len; T += 16) {
              if (NodeRegCount >= (sizeof (NodeRegs) / sizeof ((NodeRegs)[0]))) { return 0; }
              NodeRegs[NodeRegCount].Base = DarwinBe64 (Struct + FOff + T);
              NodeRegs[NodeRegCount].Size = DarwinBe64 (Struct + FOff + T + 8);
              NodeRegCount++;
            }
          } else if (DarwinFdtName (Fdt + StringsOffset, StringsSize, PName, "label", sizeof ("label")) &&
                     DarwinStringEquals (Struct + FOff, Len, "cont_splash_region")) {
            LabelLooksSplash = TRUE;
          }
        }
        FOff += Aligned;
      } else if (Token == 9) {
        SawEnd = TRUE;
        break;
      } else {
        return 0;
      }
    }
    if (!SawEnd || (Depth != 0) || !FoundSplash || (SplashBase > VideoBase) || (TailStart >= SplashEnd)) { return 0; }
  }

  for (Offset = 0; Offset + Stride <= *MapSize; Offset += Stride) {
    Descriptor = (CONST EFI_MEMORY_DESCRIPTOR *)((CONST UINT8 *)Map + Offset);
    if ((Descriptor->Type != EfiReservedMemoryType) || (Descriptor->NumberOfPages == 0) ||
        (Descriptor->NumberOfPages > (MAX_UINT64 - Descriptor->PhysicalStart) / EFI_PAGE_SIZE)) {
      continue;
    }
    DescStart = Descriptor->PhysicalStart;
    DescEnd = DescStart + Descriptor->NumberOfPages * EFI_PAGE_SIZE;
    if ((DescStart <= VideoBase) && (FbEnd <= DescEnd)) {
      UINT64  BoundEnd = (DescEnd < SplashEnd) ? DescEnd : SplashEnd;
      BoundEnd &= ~(UINT64)(EFI_PAGE_SIZE - 1);
      if (TailStart >= BoundEnd) { return 0; }
      Cand.Base = TailStart;
      Cand.Size = BoundEnd - TailStart;
      if (!DarwinSubtractReservedList (&Cand, 1, Other, OtherCount, Clean, &CleanCount, (sizeof (Clean) / sizeof ((Clean)[0])))) {
        return 0;
      }
      TotalAdded = 0;
      for (Idx = 0; Idx < CleanCount; Idx++) {
        TotalAdded += DarwinAddOutsideConventional (Map, MapSize, Capacity, Stride, Base, Size,
                                                    Clean[Idx].Base, Clean[Idx].Base + Clean[Idx].Size);
      }
      return TotalAdded;
    }
  }
  return 0;
}

// Reads up to MaxRanges unused non-macOS PIL carveouts from /reserved-memory of a version 17 FDT,
// strictly subtracting every other /reserved-memory node (including multi-tuple reg) and every /memreserve/ entry.
// Fails closed (returns 0) on malformed/truncated FDT, missing FDT_END, or table capacity overflow.
STATIC
UINTN
DarwinFdtUnusedPil (CONST UINT8 *Fdt, DARWIN_PHYS_RANGE *Ranges, UINTN MaxRanges)
{
  UINT32             Total;
  UINT32             StructOffset;
  UINT32             StructSize;
  UINT32             StringsOffset;
  UINT32             StringsSize;
  UINT32             Offset;
  UINT32             Token;
  UINT32             Length;
  UINT32             Name;
  UINT32             Depth;
  BOOLEAN            InReserved;
  BOOLEAN            SawEnd;
  UINT32             NodeKind;
  BOOLEAN            NodeDisabled;
  BOOLEAN            MpssDisabled;
  BOOLEAN            NodeIsMpss;
  DARWIN_PHYS_RANGE  NodeRegs[16];
  UINTN              NodeRegCount;
  UINTN              CandCount;
  UINTN              ModemCount;
  UINTN              OtherCount;
  DARWIN_PHYS_RANGE  Cand[16];
  DARWIN_PHYS_RANGE  Modem[8];
  DARWIN_PHYS_RANGE  Other[128];
  UINTN              OutCount;
  UINTN              I;
  CONST UINT8        *Struct;

  if ((Fdt == NULL) || (Ranges == NULL) || (MaxRanges == 0) || (DarwinBe32 (Fdt) != 0xD00DFEED)) { return 0; }
  Total = DarwinBe32 (Fdt + 4);
  StructOffset = DarwinBe32 (Fdt + 8);
  StringsOffset = DarwinBe32 (Fdt + 12);
  StringsSize = DarwinBe32 (Fdt + 32);
  StructSize = DarwinBe32 (Fdt + 36);
  if ((Total < 40) || (Total > DARWIN_FDT_LIMIT) || (DarwinBe32 (Fdt + 20) < 17) || (DarwinBe32 (Fdt + 24) > 17) ||
      (StructOffset < 40) || (StructOffset & 3) || (StructOffset > Total) || (StructSize > Total - StructOffset) ||
      (StringsOffset < 40) || (StringsOffset > Total) || (StringsSize > Total - StringsOffset)) { return 0; }
  OtherCount = 0;
  if (!DarwinFdtCollectMemReserve (Fdt, Total, Other, &OtherCount, (sizeof (Other) / sizeof ((Other)[0])))) { return 0; }
  Struct = Fdt + StructOffset;
  Depth = 0;
  InReserved = FALSE;
  SawEnd = FALSE;
  NodeKind = 0;
  NodeDisabled = FALSE;
  NodeRegCount = 0;
  MpssDisabled = FALSE;
  NodeIsMpss = FALSE;
  CandCount = 0;
  ModemCount = 0;
  for (Offset = 0; StructSize - Offset >= 4; ) {
    Token = DarwinBe32 (Struct + Offset);
    Offset += 4;
    if (Token == 4) { continue; }
    if (Token == 1) {
      Name = Offset;
      while ((Offset < StructSize) && (Struct[Offset] != 0)) { Offset++; }
      if (Offset >= StructSize) { return 0; }
      Depth++;
      if ((Depth == 2) && DarwinNodeNameMatch (Struct + Name, Offset - Name, "reserved-memory")) {
        InReserved = TRUE;
      } else if (InReserved && (Depth == 3)) {
        UINTN  NLen = 0;
        while ((Name + NLen < Offset) && (Struct[Name + NLen] != '@')) { NLen++; }
        NodeKind = 0;
        NodeDisabled = FALSE;
        NodeRegCount = 0;
        NodeIsMpss = DarwinNodeNameMatch (Struct + Name, NLen, "mpss_region");
        if (DarwinNodeNameMatch (Struct + Name, NLen, "camera_region") ||
            DarwinNodeNameMatch (Struct + Name, NLen, "cvp_region") ||
            DarwinNodeNameMatch (Struct + Name, NLen, "cdsp_region") ||
            DarwinNodeNameMatch (Struct + Name, NLen, "q6_cdsp_dtb_region")) {
          NodeKind = 1;
        } else if (DarwinNodeNameMatch (Struct + Name, NLen, "mpss_dsm_region") ||
                   DarwinNodeNameMatch (Struct + Name, NLen, "q6_mpss_dtb_region")) {
          NodeKind = 2;
        }
      }
      if ((Offset + 4U < Offset) || (((Offset + 4U) & ~3U) > StructSize)) { return 0; }
      Offset = (Offset + 4U) & ~3U;
    } else if (Token == 2) {
      if (InReserved && (Depth == 3)) {
        UINTN  R;
        if (NodeIsMpss && NodeDisabled) { MpssDisabled = TRUE; }
        for (R = 0; R < NodeRegCount; R++) {
          UINT64  RBase = NodeRegs[R].Base;
          UINT64  RSize = NodeRegs[R].Size;
          if (RSize == 0) { continue; }
          if (RSize > MAX_UINT64 - RBase) { return 0; }
          if (NodeKind == 1) {
            if (CandCount >= (sizeof (Cand) / sizeof ((Cand)[0]))) { return 0; }
            Cand[CandCount].Base = RBase;
            Cand[CandCount].Size = RSize;
            CandCount++;
          } else if (NodeKind == 2) {
            if (ModemCount >= (sizeof (Modem) / sizeof ((Modem)[0]))) { return 0; }
            Modem[ModemCount].Base = RBase;
            Modem[ModemCount].Size = RSize;
            ModemCount++;
          } else {
            if (OtherCount >= (sizeof (Other) / sizeof ((Other)[0]))) { return 0; }
            Other[OtherCount].Base = RBase;
            Other[OtherCount].Size = RSize;
            OtherCount++;
          }
        }
      }
      if (InReserved && (Depth == 2)) { InReserved = FALSE; }
      if (Depth == 0) { return 0; }
      Depth--;
    } else if (Token == 3) {
      UINT32  Aligned;
      if (StructSize - Offset < 8) { return 0; }
      Length = DarwinBe32 (Struct + Offset);
      Name = DarwinBe32 (Struct + Offset + 4);
      Offset += 8;
      if ((Length > StructSize - Offset) || (Name >= StringsSize) || (Length + 3U < Length)) { return 0; }
      Aligned = (Length + 3U) & ~3U;
      if (Aligned > StructSize - Offset) { return 0; }
      if (InReserved && (Depth == 3)) {
        if (DarwinFdtName (Fdt + StringsOffset, StringsSize, Name, "reg", sizeof ("reg"))) {
          UINT32  T;
          if ((Length == 0) || ((Length % 16) != 0)) { return 0; }
          for (T = 0; T < Length; T += 16) {
            if (NodeRegCount >= (sizeof (NodeRegs) / sizeof ((NodeRegs)[0]))) { return 0; }
            NodeRegs[NodeRegCount].Base = DarwinBe64 (Struct + Offset + T);
            NodeRegs[NodeRegCount].Size = DarwinBe64 (Struct + Offset + T + 8);
            NodeRegCount++;
          }
        } else if (DarwinFdtName (Fdt + StringsOffset, StringsSize, Name, "status", sizeof ("status")) &&
                   DarwinStringEquals (Struct + Offset, Length, "disabled")) {
          NodeDisabled = TRUE;
        }
      }
      Offset += Aligned;
    } else if (Token == 9) {
      SawEnd = TRUE;
      break;
    } else {
      return 0;
    }
  }
  if (!SawEnd || (Depth != 0)) { return 0; }
  if (MpssDisabled) {
    for (I = 0; I < ModemCount; I++) {
      if (CandCount >= (sizeof (Cand) / sizeof ((Cand)[0]))) { return 0; }
      Cand[CandCount++] = Modem[I];
    }
  } else {
    for (I = 0; I < ModemCount; I++) {
      if (OtherCount >= (sizeof (Other) / sizeof ((Other)[0]))) { return 0; }
      Other[OtherCount++] = Modem[I];
    }
  }
  OutCount = 0;
  if (!DarwinSubtractReservedList (Cand, CandCount, Other, OtherCount, Ranges, &OutCount, MaxRanges)) {
    return 0;
  }
  return OutCount;
}

STATIC
UINT64
DarwinReleaseOutsideReservedRanges (
  VOID                     *Map,
  UINTN                    *MapSize,
  UINTN                    Capacity,
  UINTN                    Stride,
  UINT64                   Base,
  UINT64                   Size,
  CONST DARWIN_PHYS_RANGE  *Ranges,
  UINTN                    Count
  )
{
  UINTN   Index;
  UINT64  First;
  UINT64  Last;
  UINT64  Total;

  Total = 0;
  for (Index = 0; Index < Count; Index++) {
    if ((Ranges[Index].Size == 0) || (Ranges[Index].Size > MAX_UINT64 - Ranges[Index].Base) ||
        (Ranges[Index].Base > MAX_UINT64 - (EFI_PAGE_SIZE - 1))) { continue; }
    First = (Ranges[Index].Base + EFI_PAGE_SIZE - 1) & ~(UINT64)(EFI_PAGE_SIZE - 1);
    Last = (Ranges[Index].Base + Ranges[Index].Size) & ~(UINT64)(EFI_PAGE_SIZE - 1);
    if ((First >= Last) || (DarwinRangeType (Map, *MapSize, Stride, First, Last) != EfiReservedMemoryType)) {
      continue;
    }
    Total += DarwinAddOutsideConventional (Map, MapSize, Capacity, Stride, Base, Size, First, Last);
  }
  return Total;
}

#endif
