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

// Reclaims the unused tail of the EfiReservedMemoryType descriptor holding the GOP framebuffer above
// ALIGN_UP(VideoBase + VideoBytes, GuardAlign). The active framebuffer [VideoBase, TailStart) stays reserved
// for boot console, blanking, fallback scanout, and panic screen.
STATIC
UINT64
DarwinReleaseOutsideSplashTail (
  VOID    *Map,
  UINTN   *MapSize,
  UINTN   Capacity,
  UINTN   Stride,
  UINT64  Base,
  UINT64  Size,
  UINT64  VideoBase,
  UINT64  VideoBytes,
  UINT64  GuardAlign
  )
{
  CONST EFI_MEMORY_DESCRIPTOR  *Descriptor;
  UINTN                        Offset;
  UINT64                       DescStart;
  UINT64                       DescEnd;
  UINT64                       FbEnd;
  UINT64                       TailStart;

  if ((VideoBase == 0) || (VideoBytes == 0) || (VideoBytes > MAX_UINT64 - VideoBase) ||
      (GuardAlign < EFI_PAGE_SIZE) || ((GuardAlign & (GuardAlign - 1)) != 0)) {
    return 0;
  }
  FbEnd = VideoBase + VideoBytes;
  if (FbEnd > MAX_UINT64 - (GuardAlign - 1)) { return 0; }
  TailStart = (FbEnd + GuardAlign - 1) & ~(GuardAlign - 1);
  for (Offset = 0; Offset + Stride <= *MapSize; Offset += Stride) {
    Descriptor = (CONST EFI_MEMORY_DESCRIPTOR *)((CONST UINT8 *)Map + Offset);
    if ((Descriptor->Type != EfiReservedMemoryType) || (Descriptor->NumberOfPages == 0) ||
        (Descriptor->NumberOfPages > (MAX_UINT64 - Descriptor->PhysicalStart) / EFI_PAGE_SIZE)) {
      continue;
    }
    DescStart = Descriptor->PhysicalStart;
    DescEnd = DescStart + Descriptor->NumberOfPages * EFI_PAGE_SIZE;
    if ((DescStart <= VideoBase) && (FbEnd <= DescEnd)) {
      if (TailStart >= DescEnd) { return 0; }
      return DarwinAddOutsideConventional (Map, MapSize, Capacity, Stride, Base, Size, TailStart, DescEnd);
    }
  }
  return 0;
}

typedef struct {
  UINT64  Base;
  UINT64  Size;
} DARWIN_PHYS_RANGE;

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

// Reads up to MaxRanges unused non-macOS PIL carveouts from /reserved-memory of a version 17 FDT.
// Never includes TZ, HYP, active ADSP, active video_region, gpu_micro_code, AOP, SMEM, hwfence, or LLCC.
// Modem carveouts (mpss_dsm_region, q6_mpss_dtb_region) are only returned when mpss_region@89800000 is disabled.
STATIC
UINTN
DarwinFdtUnusedPil (CONST UINT8 *Fdt, DARWIN_PHYS_RANGE *Ranges, UINTN MaxRanges)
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
  BOOLEAN      InReserved;
  UINT32       NodeKind;
  BOOLEAN      NodeDisabled;
  BOOLEAN      HasReg;
  UINT64       RegBase;
  UINT64       RegSize;
  BOOLEAN      MpssDisabled;
  BOOLEAN      NodeIsMpss;
  UINTN        Count;
  UINTN        ModemCount;
  DARWIN_PHYS_RANGE  Modem[4];
  CONST UINT8  *Struct;

  if ((Fdt == NULL) || (Ranges == NULL) || (MaxRanges == 0) || (DarwinBe32 (Fdt) != 0xD00DFEED)) { return 0; }
  Total = DarwinBe32 (Fdt + 4);
  StructOffset = DarwinBe32 (Fdt + 8);
  StringsOffset = DarwinBe32 (Fdt + 12);
  StringsSize = DarwinBe32 (Fdt + 32);
  StructSize = DarwinBe32 (Fdt + 36);
  if ((Total < 40) || (Total > DARWIN_FDT_LIMIT) || (DarwinBe32 (Fdt + 20) < 17) || (DarwinBe32 (Fdt + 24) > 17) ||
      (StructOffset < 40) || (StructOffset & 3) || (StructOffset > Total) || (StructSize > Total - StructOffset) ||
      (StringsOffset < 40) || (StringsOffset > Total) || (StringsSize > Total - StringsOffset)) { return 0; }
  Struct = Fdt + StructOffset;
  Depth = 0;
  InReserved = FALSE;
  NodeKind = 0;  // 0=ignore, 1=unused non-modem PIL, 2=modem PIL (requires MpssDisabled)
  NodeDisabled = FALSE;
  HasReg = FALSE;
  RegBase = 0;
  RegSize = 0;
  MpssDisabled = FALSE;
  NodeIsMpss = FALSE;
  Count = 0;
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
        UINTN  NameLen = Offset - Name;
        NodeKind = 0;
        NodeDisabled = FALSE;
        HasReg = FALSE;
        NodeIsMpss = DarwinNodeNameMatch (Struct + Name, NameLen, "mpss_region@89800000");
        if (DarwinNodeNameMatch (Struct + Name, NameLen, "camera_region@9b300000") ||
            DarwinNodeNameMatch (Struct + Name, NameLen, "cvp_region@9c200000") ||
            DarwinNodeNameMatch (Struct + Name, NameLen, "cdsp_region@9c900000") ||
            DarwinNodeNameMatch (Struct + Name, NameLen, "q6_cdsp_dtb_region@9e900000")) {
          NodeKind = 1;
        } else if (DarwinNodeNameMatch (Struct + Name, NameLen, "mpss_dsm_region@d4d00000") ||
                   DarwinNodeNameMatch (Struct + Name, NameLen, "q6_mpss_dtb_region@9b000000")) {
          NodeKind = 2;
        }
      }
      Offset = (Offset + 4) & ~3U;
      if (Offset > StructSize) { return 0; }
      continue;
    }
    if (Token == 2) {
      if (Depth == 0) { return 0; }
      if (InReserved && (Depth == 3)) {
        if (NodeIsMpss && NodeDisabled) { MpssDisabled = TRUE; }
        if (!NodeDisabled && HasReg && (RegSize != 0) && (RegSize <= MAX_UINT64 - RegBase)) {
          if ((NodeKind == 1) && (Count < MaxRanges)) {
            Ranges[Count].Base = RegBase;
            Ranges[Count].Size = RegSize;
            Count++;
          } else if ((NodeKind == 2) && (ModemCount < 4)) {
            Modem[ModemCount].Base = RegBase;
            Modem[ModemCount].Size = RegSize;
            ModemCount++;
          }
        }
        NodeKind = 0;
        NodeIsMpss = FALSE;
      } else if (InReserved && (Depth == 2)) {
        InReserved = FALSE;
      }
      Depth--;
      if (Depth == 0) { break; }
      continue;
    }
    if (Token != 3) { break; }
    if ((Depth == 0) || (StructSize - Offset < 8)) { return 0; }
    Length = DarwinBe32 (Struct + Offset);
    Name = DarwinBe32 (Struct + Offset + 4);
    Offset += 8;
    if ((Length > StructSize - Offset) || (((Length + 3) & ~3U) > StructSize - Offset)) { return 0; }
    if (InReserved && (Depth == 3) && ((NodeKind != 0) || NodeIsMpss)) {
      if (DarwinFdtName (Fdt + StringsOffset, StringsSize, Name, "status", sizeof ("status"))) {
        if ((Length == 9) && (CompareMem (Struct + Offset, "disabled", 9) == 0)) { NodeDisabled = TRUE; }
      } else if ((NodeKind != 0) && (Length == 16) &&
                 DarwinFdtName (Fdt + StringsOffset, StringsSize, Name, "reg", sizeof ("reg"))) {
        RegBase = ((UINT64)DarwinBe32 (Struct + Offset) << 32) | DarwinBe32 (Struct + Offset + 4);
        RegSize = ((UINT64)DarwinBe32 (Struct + Offset + 8) << 32) | DarwinBe32 (Struct + Offset + 12);
        HasReg = TRUE;
      }
    }
    Offset += (Length + 3) & ~3U;
  }
  if (MpssDisabled) {
    UINTN  Index;
    for (Index = 0; (Index < ModemCount) && (Count < MaxRanges); Index++) {
      Ranges[Count++] = Modem[Index];
    }
  }
  return Count;
}

// Offers verified EfiReservedMemoryType ranges outside the window to DarwinOutsideRanges by appending synthetic
// EfiConventionalMemory descriptors. Only ranges wholly covered by EfiReservedMemoryType are accepted.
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
