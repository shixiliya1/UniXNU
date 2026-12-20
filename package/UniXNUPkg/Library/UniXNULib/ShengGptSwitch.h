/** @file
  Pure C helpers for switching Qualcomm A/B GPT partition entries to Slot A.

  Supports both EDK2 UEFI compilation and standalone host unit tests
  when UNIXNU_HOST_TEST is defined.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef SHENG_GPT_SWITCH_H_
#define SHENG_GPT_SWITCH_H_

#ifdef UNIXNU_HOST_TEST
#include <stdint.h>
#include <stddef.h>
typedef uint8_t   UINT8;
typedef uint16_t  UINT16;
typedef uint32_t  UINT32;
typedef uint64_t  UINT64;
typedef uint8_t   BOOLEAN;
typedef char      CHAR8;
#ifndef VOID
#define VOID  void
#endif
#ifndef STATIC
#define STATIC  static
#endif
#ifndef CONST
#define CONST  const
#endif
#ifndef TRUE
#define TRUE  1
#define FALSE 0
#endif
#else
#include <Uefi.h>
#endif

#define SHENG_GPT_SECTOR_SIZE       4096U
#define SHENG_GPT_ENTRY_SIZE        128U
#define SHENG_GPT_HEADER_SIZE       92U
#define SHENG_GPT_MAX_ENTRIES       128U
#define SHENG_GPT_ATTR_ACTIVE_BIT   (1ULL << 50)
#define SHENG_GPT_SIGNATURE         0x5452415020494645ULL  /* "EFI PART" */

STATIC
inline
UINT16
ShengReadLe16 (
  CONST UINT8  *Ptr
  )
{
  return (UINT16)Ptr[0] | ((UINT16)Ptr[1] << 8);
}

STATIC
inline
UINT32
ShengReadLe32 (
  CONST UINT8  *Ptr
  )
{
  return (UINT32)Ptr[0] |
         ((UINT32)Ptr[1] << 8) |
         ((UINT32)Ptr[2] << 16) |
         ((UINT32)Ptr[3] << 24);
}

STATIC
inline
UINT64
ShengReadLe64 (
  CONST UINT8  *Ptr
  )
{
  return (UINT64)ShengReadLe32 (Ptr) |
         ((UINT64)ShengReadLe32 (Ptr + 4) << 32);
}

STATIC
inline
VOID
ShengWriteLe32 (
  UINT8   *Ptr,
  UINT32  Val
  )
{
  Ptr[0] = (UINT8)(Val & 0xFFU);
  Ptr[1] = (UINT8)((Val >> 8) & 0xFFU);
  Ptr[2] = (UINT8)((Val >> 16) & 0xFFU);
  Ptr[3] = (UINT8)((Val >> 24) & 0xFFU);
}

STATIC
inline
VOID
ShengWriteLe64 (
  UINT8   *Ptr,
  UINT64  Val
  )
{
  ShengWriteLe32 (Ptr, (UINT32)(Val & 0xFFFFFFFFULL));
  ShengWriteLe32 (Ptr + 4, (UINT32)(Val >> 32));
}

STATIC
inline
UINT32
ShengGptCrc32 (
  CONST UINT8  *Data,
  UINT32       Len
  )
{
  UINT32  Crc = 0xFFFFFFFFU;
  UINT32  I;
  UINT32  Bit;

  for (I = 0; I < Len; I++) {
    Crc ^= Data[I];
    for (Bit = 0; Bit < 8; Bit++) {
      if ((Crc & 1U) != 0U) {
        Crc = (Crc >> 1) ^ 0xEDB88320U;
      } else {
        Crc >>= 1;
      }
    }
  }
  return Crc ^ 0xFFFFFFFFU;
}

STATIC
inline
UINT32
ShengGptNameLen (
  CONST UINT8  *Entry
  )
{
  UINT32  Len = 0;

  while ((Len < 36U) && (ShengReadLe16 (Entry + 56U + Len * 2U) != 0U)) {
    Len++;
  }
  return Len;
}

STATIC
inline
BOOLEAN
ShengGptNameIsAscii (
  CONST UINT8  *Entry,
  CONST CHAR8  *Ascii
  )
{
  UINT32  Len = ShengGptNameLen (Entry);
  UINT32  I;

  for (I = 0; Ascii[I] != '\0'; I++) {
    if ((I >= Len) || (ShengReadLe16 (Entry + 56U + I * 2U) != (UINT16)(UINT8)Ascii[I])) {
      return FALSE;
    }
  }
  return I == Len;
}

STATIC
inline
BOOLEAN
ShengGptNameEndsWith (
  CONST UINT8  *Entry,
  CHAR8        Tag
  )
{
  UINT32  Len = ShengGptNameLen (Entry);

  return (Len >= 2U) &&
         (ShengReadLe16 (Entry + 56U + (Len - 2U) * 2U) == (UINT16)'_') &&
         (ShengReadLe16 (Entry + 56U + (Len - 1U) * 2U) == (UINT16)(UINT8)Tag);
}

STATIC
inline
BOOLEAN
ShengGptSameBaseOppositeSlot (
  CONST UINT8  *EntryA,
  CONST UINT8  *EntryB
  )
{
  UINT32  LenA = ShengGptNameLen (EntryA);
  UINT32  LenB = ShengGptNameLen (EntryB);
  UINT32  I;

  if ((LenA < 3U) || (LenA != LenB)) {
    return FALSE;
  }
  if (!ShengGptNameEndsWith (EntryA, 'a') || !ShengGptNameEndsWith (EntryB, 'b')) {
    return FALSE;
  }
  for (I = 0; I < LenA - 2U; I++) {
    if (ShengReadLe16 (EntryA + 56U + I * 2U) != ShengReadLe16 (EntryB + 56U + I * 2U)) {
      return FALSE;
    }
  }
  return TRUE;
}

STATIC
inline
BOOLEAN
ShengGptSwitchEntriesToSlotA (
  UINT8   *Entries,
  UINT32  NumEntries
  )
{
  BOOLEAN  Changed = FALSE;
  UINT32   I;
  UINT32   J;
  UINT32   K;

  /* Pass 1: On LUNs holding both *_a and *_b, swap PartitionTypeGUIDs if *_b is active and *_a is not. */
  for (I = 0; I < NumEntries; I++) {
    UINT8  *EntryA = Entries + I * SHENG_GPT_ENTRY_SIZE;
    UINT64  AttrA;

    if (!ShengGptNameEndsWith (EntryA, 'a')) {
      continue;
    }
    AttrA = ShengReadLe64 (EntryA + 48U);
    if ((AttrA & SHENG_GPT_ATTR_ACTIVE_BIT) != 0ULL) {
      continue;
    }
    for (J = 0; J < NumEntries; J++) {
      UINT8   *EntryB = Entries + J * SHENG_GPT_ENTRY_SIZE;
      UINT64  AttrB;

      if (!ShengGptSameBaseOppositeSlot (EntryA, EntryB)) {
        continue;
      }
      AttrB = ShengReadLe64 (EntryB + 48U);
      if ((AttrB & SHENG_GPT_ATTR_ACTIVE_BIT) == 0ULL) {
        break;
      }
      for (K = 0; K < 16U; K++) {
        if (EntryA[K] != EntryB[K]) {
          UINT8  Tmp = EntryA[K];
          EntryA[K] = EntryB[K];
          EntryB[K] = Tmp;
          Changed = TRUE;
        }
      }
      break;
    }
  }

  /* Pass 2: Update active/priority/tries attribute bits identically to Qualcomm ABL set_active a. */
  for (I = 0; I < NumEntries; I++) {
    UINT8   *Entry   = Entries + I * SHENG_GPT_ENTRY_SIZE;
    UINT64  OldAttr  = ShengReadLe64 (Entry + 48U);
    UINT64  NewAttr  = OldAttr;

    if (ShengGptNameIsAscii (Entry, "boot_a")) {
      NewAttr = (OldAttr & ~(0x7FULL << 48)) | (0x3FULL << 48);
    } else if (ShengGptNameIsAscii (Entry, "boot_b")) {
      NewAttr = (OldAttr & ~(0x07ULL << 48)) | (0x02ULL << 48);
    } else if (ShengGptNameEndsWith (Entry, 'a')) {
      NewAttr = OldAttr | SHENG_GPT_ATTR_ACTIVE_BIT;
    } else if (ShengGptNameEndsWith (Entry, 'b')) {
      NewAttr = OldAttr & ~SHENG_GPT_ATTR_ACTIVE_BIT;
    }

    if (NewAttr != OldAttr) {
      ShengWriteLe64 (Entry + 48U, NewAttr);
      Changed = TRUE;
    }
  }

  return Changed;
}

STATIC
inline
BOOLEAN
ShengGptValidateHeader (
  CONST UINT8  *Header,
  UINT64       ExpectedMyLba,
  UINT64       *OutAltLba,
  UINT64       *OutPartLba,
  UINT32       *OutNumEntries,
  UINT32       *OutEntriesCrc
  )
{
  UINT8   Copy[SHENG_GPT_HEADER_SIZE];
  UINT32  HeaderSize;
  UINT32  HeaderCrc;
  UINT32  CalcCrc;
  UINT32  EntrySize;
  UINT32  NumEntries;
  UINT64  MyLba;
  UINT32  I;

  if (ShengReadLe64 (Header) != SHENG_GPT_SIGNATURE) {
    return FALSE;
  }
  HeaderSize = ShengReadLe32 (Header + 12U);
  if (HeaderSize != SHENG_GPT_HEADER_SIZE) {
    return FALSE;
  }
  MyLba = ShengReadLe64 (Header + 24U);
  if (MyLba != ExpectedMyLba) {
    return FALSE;
  }
  EntrySize  = ShengReadLe32 (Header + 84U);
  NumEntries = ShengReadLe32 (Header + 80U);
  if ((EntrySize != SHENG_GPT_ENTRY_SIZE) || (NumEntries == 0U) || (NumEntries > SHENG_GPT_MAX_ENTRIES)) {
    return FALSE;
  }
  HeaderCrc = ShengReadLe32 (Header + 16U);
  for (I = 0; I < SHENG_GPT_HEADER_SIZE; I++) {
    Copy[I] = Header[I];
  }
  ShengWriteLe32 (Copy + 16U, 0U);
  CalcCrc = ShengGptCrc32 (Copy, SHENG_GPT_HEADER_SIZE);
  if (CalcCrc != HeaderCrc) {
    return FALSE;
  }
  if (OutAltLba != NULL) {
    *OutAltLba = ShengReadLe64 (Header + 32U);
  }
  if (OutPartLba != NULL) {
    *OutPartLba = ShengReadLe64 (Header + 72U);
  }
  if (OutNumEntries != NULL) {
    *OutNumEntries = NumEntries;
  }
  if (OutEntriesCrc != NULL) {
    *OutEntriesCrc = ShengReadLe32 (Header + 88U);
  }
  return TRUE;
}

STATIC
inline
VOID
ShengGptUpdateHeaderCrcs (
  UINT8        *Header,
  CONST UINT8  *Entries,
  UINT32       NumEntries
  )
{
  UINT32  EntriesCrc;
  UINT32  HeaderCrc;

  EntriesCrc = ShengGptCrc32 (Entries, NumEntries * SHENG_GPT_ENTRY_SIZE);
  ShengWriteLe32 (Header + 88U, EntriesCrc);
  ShengWriteLe32 (Header + 16U, 0U);
  HeaderCrc = ShengGptCrc32 (Header, SHENG_GPT_HEADER_SIZE);
  ShengWriteLe32 (Header + 16U, HeaderCrc);
}

STATIC
inline
BOOLEAN
ShengGptRebuildBackupHeader (
  CONST UINT8  *PriHdr,
  UINT64       AltLba,
  UINT64       PartLba,
  UINT32       NumEntries,
  UINT32       EntBlocks,
  UINT8        *BakHdr,
  UINT64       *OutBakPartLba
  )
{
  UINT64  Gap = (NumEntries == 96U) ? 6ULL : 4ULL;
  UINT64  BakPartLba;
  UINT32  I;

  if ((AltLba > Gap) &&
      (AltLba - Gap >= PartLba + EntBlocks) &&
      (AltLba - Gap + EntBlocks <= AltLba))
  {
    BakPartLba = AltLba - Gap;
  } else if ((AltLba >= EntBlocks) && (AltLba - EntBlocks >= PartLba + EntBlocks)) {
    BakPartLba = AltLba - EntBlocks;
  } else {
    return FALSE;
  }

  for (I = 0; I < SHENG_GPT_SECTOR_SIZE; I++) {
    BakHdr[I] = PriHdr[I];
  }
  ShengWriteLe64 (BakHdr + 24U, AltLba);
  ShengWriteLe64 (BakHdr + 32U, 1ULL);
  ShengWriteLe64 (BakHdr + 72U, BakPartLba);
  if (OutBakPartLba != NULL) {
    *OutBakPartLba = BakPartLba;
  }
  return TRUE;
}

#endif
