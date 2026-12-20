/** @file
  Board-specific A/B slot switching and reboot-reason helpers for Xiaomi Pad 6S Pro (sheng).

  Switches Qualcomm A/B GPT partitions to Slot A across LUNs 0, 1, 2, and 4
  (matching fastboot set_active a byte-for-byte), clears the PMIC SDAM bootloader
  reboot reason via SPMI v7, and issues PSCI SYSTEM_RESET.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "Internal.h"
#include "ShengGptSwitch.h"

#include <Protocol/BlockIo.h>

STATIC
inline
UINT32
MmioRead32 (
  IN UINT64  Addr
  )
{
  UINT32  Val = *(volatile UINT32 *)(UINTN)Addr;

  MemoryFence ();
  return Val;
}

STATIC
inline
VOID
MmioWrite32 (
  IN UINT64  Addr,
  IN UINT32  Val
  )
{
  MemoryFence ();
  *(volatile UINT32 *)(UINTN)Addr = Val;
  MemoryFence ();
}

//
// Qualcomm SM8550 SPMI v7 / PMIC SDAM reboot-reason constants (from BootResetCore.h).
//
#define SHENG_SPMI_CORE_BASE       0x0C400000ULL
#define SHENG_SPMI_CNFG_BASE       0x0C42D000ULL
#define SHENG_SPMI_OBSRVR_BASE     0x0C440000ULL
#define SHENG_SPMI_CHNLS_BASE      0x0C500000ULL
#define SHENG_SPMI_EE              0U

#define SHENG_BR_VERSION_V7_MIN    0x70000000U
#define SHENG_BR_VERSION_V8_MIN    0x80000000U
#define SHENG_BR_FEATURES          0x04U
#define SHENG_BR_FEATURES_MASK     0x7FFU
#define SHENG_BR_APID_MAP          0x2000U
#define SHENG_BR_CNFG_OWNER        0x00U
#define SHENG_BR_OBS_EE_STRIDE     0x8000U
#define SHENG_BR_OBS_APID_STRIDE   0x20U
#define SHENG_BR_CHNL_APID_STRIDE  0x1000U

#define SHENG_BR_CMD               0x00U
#define SHENG_BR_STATUS            0x08U
#define SHENG_BR_WDATA0            0x10U
#define SHENG_BR_RDATA0            0x18U
#define SHENG_BR_OP_WRITEL         0U
#define SHENG_BR_OP_READL          1U
#define SHENG_BR_STATUS_DONE       (1U << 0)
#define SHENG_BR_STATUS_ERRORS     0x0EU
#define SHENG_BR_SDAM_PPID         0x071U
#define SHENG_BR_REBOOT_CELL       0x48U
#define SHENG_BR_REBOOT_MASK       0xFEU
#define SHENG_BR_POLLS             100000U

//
// SMCCC Watchdog & PSCI IDs.
//
#define SHENG_WDT_CONTROL          0x86000005ULL
#define SHENG_WDT_DISABLE          2ULL
#define SHENG_PSCI_SYSTEM_RESET    0x84000009ULL

//
// SM8550 UFS Host Controller & APPS SMMUv2 registers (for direct fallback if BlockIo is absent/RO).
//
#define SHENG_UFS_HC_BASE          0x01D84000ULL
#define SHENG_SMMU_BASE            0x15000000ULL
#define SHENG_UFS_STREAM_ID        0x0060U
#define SHENG_UFS_FATAL_STATUS     0x00071880U
#define SHENG_UFS_DMA_PAGES        32U
#define SHENG_UFS_UCD_OFF          0x1000ULL
#define SHENG_UFS_RSP_OFF          0x1200ULL
#define SHENG_UFS_PRDT_OFF         0x1400ULL
#define SHENG_UFS_DATA_OFF         0x2000ULL
#define SHENG_UFS_DATA_MAX         (16U * SHENG_GPT_SECTOR_SIZE)

#define SHENG_LUN_MASK_SDA         (1U << 0)
#define SHENG_LUN_MASK_SDB         (1U << 1)
#define SHENG_LUN_MASK_SDC         (1U << 2)
#define SHENG_LUN_MASK_SDE         (1U << 3)
#define SHENG_LUN_MASK_ALL         0x0FU

STATIC CHAR8  mHyperOsDiag[80];

CONST CHAR8 *
UniXNUHyperOsLastDiag (
  VOID
  )
{
  return mHyperOsDiag;
}

STATIC
UINT64
ShengSmcCall (
  IN UINT64  Fid,
  IN UINT64  Arg1,
  IN UINT64  Arg2,
  IN UINT64  Arg3
  )
{
#if defined (__GNUC__) || defined (__clang__)
  register UINT64  X0 __asm__("x0") = Fid;
  register UINT64  X1 __asm__("x1") = Arg1;
  register UINT64  X2 __asm__("x2") = Arg2;
  register UINT64  X3 __asm__("x3") = Arg3;

  __asm__ volatile (
    "smc #0"
    : "+r" (X0), "+r" (X1), "+r" (X2), "+r" (X3)
    :
    : "memory", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11",
      "x12", "x13", "x14", "x15", "x16", "x17"
    );
  return X0;
#else
  (VOID)Fid;
  (VOID)Arg1;
  (VOID)Arg2;
  (VOID)Arg3;
  return (UINT64)-1;
#endif
}

STATIC
VOID
ShengCacheCivac (
  IN CONST VOID  *Start,
  IN UINTN       Length
  )
{
#if defined (__GNUC__) || defined (__clang__)
  UINTN  Addr = ((UINTN)Start) & ~(UINTN)63U;
  UINTN  End  = (UINTN)Start + Length;

  for (; Addr < End; Addr += 64U) {
    __asm__ volatile ("dc civac, %0" : : "r" (Addr) : "memory");
  }
  __asm__ volatile ("dsb sy" : : : "memory");
#else
  (VOID)Start;
  (VOID)Length;
#endif
}

STATIC
VOID
ShengCacheIvac (
  IN CONST VOID  *Start,
  IN UINTN       Length
  )
{
#if defined (__GNUC__) || defined (__clang__)
  UINTN  Addr = ((UINTN)Start) & ~(UINTN)63U;
  UINTN  End  = (UINTN)Start + Length;

  __asm__ volatile ("dsb sy" : : : "memory");
  for (; Addr < End; Addr += 64U) {
    __asm__ volatile ("dc ivac, %0" : : "r" (Addr) : "memory");
  }
  __asm__ volatile ("dsb sy" : : : "memory");
#else
  (VOID)Start;
  (VOID)Length;
#endif
}

STATIC
UINT32
ShengSpmiCmd (
  IN UINT8  Op,
  IN UINT8  ByteAddr
  )
{
  return ((UINT32)Op << 27) | ((UINT32)ByteAddr << 4);
}

STATIC
BOOLEAN
ShengSpmiWait (
  IN UINT64  ChanBase
  )
{
  UINT32  N;

  for (N = 0; N < SHENG_BR_POLLS; N++) {
    UINT32  Status = MmioRead32 (ChanBase + SHENG_BR_STATUS);
    if ((Status & SHENG_BR_STATUS_DONE) != 0U) {
      return (Status & SHENG_BR_STATUS_ERRORS) == 0U;
    }
  }
  return FALSE;
}

/**
  Clear bits 7:1 of PMIC SDAM register 0x71:0x48 (the bootloader reboot reason)
  so a subsequent PSCI SYSTEM_RESET boots normally instead of entering fastboot.
**/
VOID
ShengClearRebootReason (
  VOID
  )
{
  UINT32  Version;
  UINT32  Apids;
  INT32   Apid;
  INT32   Owner;
  UINT32  I;
  UINT64  ObsChan;
  UINT64  WrChan;
  UINT8   Before;
  UINT8   Next;
  UINT8   After;

  Version = MmioRead32 (SHENG_SPMI_CORE_BASE);
  Apids   = MmioRead32 (SHENG_SPMI_CORE_BASE + SHENG_BR_FEATURES) & SHENG_BR_FEATURES_MASK;
  if ((Version < SHENG_BR_VERSION_V7_MIN) || (Version >= SHENG_BR_VERSION_V8_MIN) ||
      (Apids == 0U) || (Apids > 1024U))
  {
    UniXNULog ("spmi: unsupported arbiter v=0x%x apids=%u", Version, Apids);
    return;
  }

  Apid  = -1;
  Owner = -1;
  for (I = 0; I < Apids; I++) {
    UINT32  Map = MmioRead32 (SHENG_SPMI_CORE_BASE + SHENG_BR_APID_MAP + 4ULL * I);
    INT32   MapOwner;

    if ((Map == 0U) || (((Map >> 8) & 0xFFFU) != SHENG_BR_SDAM_PPID)) {
      continue;
    }
    MapOwner = (INT32)(MmioRead32 (SHENG_SPMI_CNFG_BASE + SHENG_BR_CNFG_OWNER + 4ULL * I) & 7U);
    if ((Apid < 0) || (MapOwner == (INT32)SHENG_SPMI_EE)) {
      Apid  = (INT32)I;
      Owner = MapOwner;
    }
  }

  if ((Apid < 0) || (Owner != (INT32)SHENG_SPMI_EE)) {
    UniXNULog ("spmi: sdam apid=%d owner=%d unavailable", Apid, Owner);
    return;
  }

  ObsChan = SHENG_SPMI_OBSRVR_BASE +
            (UINT64)SHENG_BR_OBS_EE_STRIDE * SHENG_SPMI_EE +
            (UINT64)SHENG_BR_OBS_APID_STRIDE * (UINT32)Apid;
  WrChan  = SHENG_SPMI_CHNLS_BASE +
            (UINT64)SHENG_BR_CHNL_APID_STRIDE * (UINT32)Apid;

  MmioWrite32 (ObsChan + SHENG_BR_CMD, ShengSpmiCmd (SHENG_BR_OP_READL, SHENG_BR_REBOOT_CELL));
  if (!ShengSpmiWait (ObsChan)) {
    UniXNULog ("spmi: read1 timeout");
    return;
  }
  Before = (UINT8)MmioRead32 (ObsChan + SHENG_BR_RDATA0);
  Next   = (UINT8)(Before & ~SHENG_BR_REBOOT_MASK);

  if (Before != Next) {
    MmioWrite32 (WrChan + SHENG_BR_WDATA0, Next);
    MmioWrite32 (WrChan + SHENG_BR_CMD, ShengSpmiCmd (SHENG_BR_OP_WRITEL, SHENG_BR_REBOOT_CELL));
    if (!ShengSpmiWait (WrChan)) {
      UniXNULog ("spmi: write timeout");
      return;
    }
  }

  MmioWrite32 (ObsChan + SHENG_BR_CMD, ShengSpmiCmd (SHENG_BR_OP_READL, SHENG_BR_REBOOT_CELL));
  if (!ShengSpmiWait (ObsChan)) {
    UniXNULog ("spmi: read2 timeout");
    return;
  }
  After = (UINT8)MmioRead32 (ObsChan + SHENG_BR_RDATA0);
  UniXNULog ("spmi: sdam48 0x%02x -> 0x%02x", Before, After);
}

STATIC
UINT32
ShengIdentifyTargetLunBit (
  IN CONST UINT8  *Entries,
  IN UINT32       NumEntries
  )
{
  UINT32  I;

  for (I = 0; I < NumEntries; I++) {
    CONST UINT8  *E = Entries + I * SHENG_GPT_ENTRY_SIZE;
    if (ShengGptNameIsAscii (E, "vbmeta_system_a")) {
      return SHENG_LUN_MASK_SDA;
    }
    if (ShengGptNameIsAscii (E, "xbl_a")) {
      return SHENG_LUN_MASK_SDB;
    }
    if (ShengGptNameIsAscii (E, "xbl_b")) {
      return SHENG_LUN_MASK_SDC;
    }
    if (ShengGptNameIsAscii (E, "boot_a")) {
      return SHENG_LUN_MASK_SDE;
    }
  }
  return 0U;
}

typedef EFI_STATUS (*SHENG_SECTOR_IO)(
  IN     VOID     *Ctx,
  IN     UINT64   Lba,
  IN     UINT32   Blocks,
  IN OUT VOID     *Buffer
  );

typedef struct {
  UINT32           Bit;
  UINT64           LastBlock;
  VOID             *Ctx;
  SHENG_SECTOR_IO  Read;
  SHENG_SECTOR_IO  Write;
  EFI_STATUS       (*Flush)(IN VOID *Ctx);
} SHENG_LUN_OPS;

STATIC
EFI_STATUS
ShengProcessLun (
  IN  SHENG_LUN_OPS  *Ops,
  IN  UINT8          *WorkBuf,
  OUT UINT32         *FoundMask
  )
{
  UINT8       *PriHdr;
  UINT8       *BakHdr;
  UINT8       *Entries;
  UINT8       *BakEntries;
  EFI_STATUS  Status;
  UINT64      AltLba;
  UINT64      PartLba;
  UINT32      NumEntries;
  UINT32      PriEntCrc;
  UINT64      BakAlt;
  UINT64      BakPartLba;
  UINT32      BakNum;
  UINT32      BakEntCrc;
  UINT32      EntBlocks;
  UINT32      TargetBit;
  BOOLEAN     BakHdrOk;
  BOOLEAN     NeedResync;
  BOOLEAN     Changed;

  PriHdr     = WorkBuf;
  BakHdr     = WorkBuf + 1U * SHENG_GPT_SECTOR_SIZE;
  Entries    = WorkBuf + 2U * SHENG_GPT_SECTOR_SIZE;       /* up to 4 blocks (16 KiB) */
  BakEntries = WorkBuf + 6U * SHENG_GPT_SECTOR_SIZE;       /* up to 4 blocks (16 KiB) */
  BakAlt     = 0ULL;
  BakPartLba = 0ULL;
  BakNum     = 0U;
  BakEntCrc  = 0U;
  NeedResync = FALSE;

  Status = Ops->Read (Ops->Ctx, 1ULL, 1U, PriHdr);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (!ShengGptValidateHeader (PriHdr, 1ULL, &AltLba, &PartLba, &NumEntries, &PriEntCrc)) {
    return EFI_NOT_FOUND;
  }
  EntBlocks = (NumEntries * SHENG_GPT_ENTRY_SIZE + SHENG_GPT_SECTOR_SIZE - 1U) / SHENG_GPT_SECTOR_SIZE;
  if ((EntBlocks == 0U) || (EntBlocks > 4U) || (AltLba < PartLba + EntBlocks)) {
    return EFI_UNSUPPORTED;
  }
  if ((Ops->LastBlock != 0ULL) && (AltLba > Ops->LastBlock)) {
    return EFI_INVALID_PARAMETER;
  }

  Status = Ops->Read (Ops->Ctx, PartLba, EntBlocks, Entries);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (ShengGptCrc32 (Entries, NumEntries * SHENG_GPT_ENTRY_SIZE) != PriEntCrc) {
    UniXNULog ("gpt: primary entries crc mismatch");
    return EFI_COMPROMISED_DATA;
  }

  TargetBit = ShengIdentifyTargetLunBit (Entries, NumEntries);
  if (TargetBit == 0U) {
    return EFI_SUCCESS;
  }
  if ((*FoundMask & TargetBit) != 0U) {
    return EFI_SUCCESS;
  }

  Status = Ops->Read (Ops->Ctx, AltLba, 1U, BakHdr);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  BakHdrOk = ShengGptValidateHeader (BakHdr, AltLba, &BakAlt, &BakPartLba, &BakNum, &BakEntCrc);
  if (BakHdrOk &&
      (BakAlt == 1ULL) &&
      (BakNum == NumEntries) &&
      (BakPartLba >= PartLba + EntBlocks) &&
      (BakPartLba + EntBlocks <= AltLba))
  {
    if (BakEntCrc != PriEntCrc) {
      UniXNULog (
        "gpt: bit 0x%x backup ecrc 0x%08x != primary 0x%08x (resyncing)",
        TargetBit,
        BakEntCrc,
        PriEntCrc
        );
      NeedResync = TRUE;
    } else {
      Status = Ops->Read (Ops->Ctx, BakPartLba, EntBlocks, BakEntries);
      if (EFI_ERROR (Status) ||
          (ShengGptCrc32 (BakEntries, NumEntries * SHENG_GPT_ENTRY_SIZE) != BakEntCrc))
      {
        UniXNULog ("gpt: bit 0x%x backup entries crc mismatch (resyncing)", TargetBit);
        NeedResync = TRUE;
      }
    }
  } else {
    UniXNULog (
      "gpt: bit 0x%x rebuilding backup GPT (my=%lu alt=%lu plba=%lu nent=%u)",
      TargetBit,
      ShengReadLe64 (BakHdr + 24U),
      ShengReadLe64 (BakHdr + 32U),
      ShengReadLe64 (BakHdr + 72U),
      ShengReadLe32 (BakHdr + 80U)
      );
    if (!ShengGptRebuildBackupHeader (PriHdr, AltLba, PartLba, NumEntries, EntBlocks, BakHdr, &BakPartLba)) {
      return EFI_COMPROMISED_DATA;
    }
    NeedResync = TRUE;
  }

  Changed = ShengGptSwitchEntriesToSlotA (Entries, NumEntries);
  if (Changed || NeedResync) {
    UINT8  *Verify = WorkBuf + 10U * SHENG_GPT_SECTOR_SIZE;

    ShengGptUpdateHeaderCrcs (PriHdr, Entries, NumEntries);
    ShengGptUpdateHeaderCrcs (BakHdr, Entries, NumEntries);

    Status = Ops->Write (Ops->Ctx, BakPartLba, EntBlocks, Entries);
    if (EFI_ERROR (Status)) {
      return Status;
    }
    Status = Ops->Write (Ops->Ctx, AltLba, 1U, BakHdr);
    if (EFI_ERROR (Status)) {
      return Status;
    }
    Status = Ops->Write (Ops->Ctx, PartLba, EntBlocks, Entries);
    if (EFI_ERROR (Status)) {
      return Status;
    }
    Status = Ops->Write (Ops->Ctx, 1ULL, 1U, PriHdr);
    if (EFI_ERROR (Status)) {
      return Status;
    }
    if (Ops->Flush != NULL) {
      Status = Ops->Flush (Ops->Ctx);
      if (EFI_ERROR (Status)) {
        return Status;
      }
    }

    Status = Ops->Read (Ops->Ctx, 1ULL, 1U, Verify);
    if (EFI_ERROR (Status) ||
        (CompareMem (Verify, PriHdr, SHENG_GPT_SECTOR_SIZE) != 0))
    {
      UniXNULog ("gpt: readback header mismatch (bit 0x%x)", TargetBit);
      return EFI_DEVICE_ERROR;
    }
    Status = Ops->Read (Ops->Ctx, PartLba, EntBlocks, Verify);
    if (EFI_ERROR (Status) ||
        (CompareMem (Verify, Entries, EntBlocks * SHENG_GPT_SECTOR_SIZE) != 0))
    {
      UniXNULog ("gpt: readback entries mismatch (bit 0x%x)", TargetBit);
      return EFI_DEVICE_ERROR;
    }
    Status = Ops->Read (Ops->Ctx, AltLba, 1U, Verify);
    if (EFI_ERROR (Status) ||
        (CompareMem (Verify, BakHdr, SHENG_GPT_SECTOR_SIZE) != 0))
    {
      UniXNULog ("gpt: readback backup header mismatch (bit 0x%x)", TargetBit);
      return EFI_DEVICE_ERROR;
    }
    UniXNULog (
      "gpt: %a bit 0x%x for slot A (alt=%lu)",
      Changed ? "updated" : "resynced backup",
      TargetBit,
      AltLba
      );
  } else {
    UniXNULog ("gpt: bit 0x%x already slot A", TargetBit);
  }

  *FoundMask |= TargetBit;
  return EFI_SUCCESS;
}

// ---------------------------------------------------------------------------
// Path 1: UEFI EFI_BLOCK_IO_PROTOCOL (UFSDxe)
// ---------------------------------------------------------------------------

STATIC
EFI_STATUS
BlockIoRead (
  IN     VOID    *Ctx,
  IN     UINT64  Lba,
  IN     UINT32  Blocks,
  IN OUT VOID    *Buffer
  )
{
  EFI_BLOCK_IO_PROTOCOL  *BlkIo = (EFI_BLOCK_IO_PROTOCOL *)Ctx;

  return BlkIo->ReadBlocks (BlkIo, BlkIo->Media->MediaId, Lba, Blocks * SHENG_GPT_SECTOR_SIZE, Buffer);
}

STATIC
EFI_STATUS
BlockIoWrite (
  IN     VOID    *Ctx,
  IN     UINT64  Lba,
  IN     UINT32  Blocks,
  IN OUT VOID    *Buffer
  )
{
  EFI_BLOCK_IO_PROTOCOL  *BlkIo = (EFI_BLOCK_IO_PROTOCOL *)Ctx;

  return BlkIo->WriteBlocks (BlkIo, BlkIo->Media->MediaId, Lba, Blocks * SHENG_GPT_SECTOR_SIZE, Buffer);
}

STATIC
EFI_STATUS
BlockIoFlush (
  IN VOID  *Ctx
  )
{
  EFI_BLOCK_IO_PROTOCOL  *BlkIo = (EFI_BLOCK_IO_PROTOCOL *)Ctx;

  return BlkIo->FlushBlocks (BlkIo);
}

STATIC
EFI_STATUS
ShengSwitchViaBlockIo (
  IN  UINT8   *WorkBuf,
  OUT UINT32  *FoundMask
  )
{
  EFI_STATUS  Status;
  EFI_HANDLE  *Handles;
  UINTN       Count;
  UINTN       I;

  Handles = NULL;
  Count   = 0;
  Status  = gBS->LocateHandleBuffer (ByProtocol, &gEfiBlockIoProtocolGuid, NULL, &Count, &Handles);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  for (I = 0; I < Count; I++) {
    EFI_BLOCK_IO_PROTOCOL  *BlkIo = NULL;
    SHENG_LUN_OPS          Ops;

    Status = gBS->HandleProtocol (Handles[I], &gEfiBlockIoProtocolGuid, (VOID **)&BlkIo);
    if (EFI_ERROR (Status) || (BlkIo == NULL) || (BlkIo->Media == NULL)) {
      continue;
    }
    if (BlkIo->Media->LogicalPartition ||
        !BlkIo->Media->MediaPresent ||
        BlkIo->Media->ReadOnly ||
        (BlkIo->Media->BlockSize != SHENG_GPT_SECTOR_SIZE) ||
        (BlkIo->Media->LastBlock < 16ULL))
    {
      continue;
    }

    ZeroMem (&Ops, sizeof (Ops));
    Ops.LastBlock = BlkIo->Media->LastBlock;
    Ops.Ctx       = BlkIo;
    Ops.Read      = BlockIoRead;
    Ops.Write     = BlockIoWrite;
    Ops.Flush     = BlockIoFlush;

    Status = ShengProcessLun (&Ops, WorkBuf, FoundMask);
    if (EFI_ERROR (Status) && (Status != EFI_NOT_FOUND)) {
      UniXNULog ("gpt: BlockIo handle %u error %r", (UINT32)I, Status);
    }
  }

  if (Handles != NULL) {
    FreePool (Handles);
  }
  return (*FoundMask == SHENG_LUN_MASK_ALL) ? EFI_SUCCESS : EFI_NOT_FOUND;
}

// ---------------------------------------------------------------------------
// Path 2: Direct SM8550 UFS HC + SMMUv2 polling fallback
// ---------------------------------------------------------------------------

typedef struct {
  EFI_PHYSICAL_ADDRESS  DmaPhys;
  UINT8                 *DmaVirt;
  UINT8                 Lun;
  UINT8                 Tag;
} SHENG_UFS_CTX;

STATIC
VOID
PutBe32 (
  OUT UINT8   *Dst,
  IN  UINT32  Val
  )
{
  Dst[0] = (UINT8)(Val >> 24);
  Dst[1] = (UINT8)(Val >> 16);
  Dst[2] = (UINT8)(Val >> 8);
  Dst[3] = (UINT8)Val;
}

STATIC
UINT32
GetBe32 (
  IN CONST UINT8  *Src
  )
{
  return ((UINT32)Src[0] << 24) |
         ((UINT32)Src[1] << 16) |
         ((UINT32)Src[2] << 8) |
         (UINT32)Src[3];
}

STATIC
BOOLEAN
UfsWaitReg (
  IN UINT32  Offset,
  IN UINT32  Mask,
  IN UINT32  Value,
  IN UINT32  TimeoutMs
  )
{
  UINT32  I;

  for (I = 0; I < TimeoutMs * 100U; I++) {
    if ((MmioRead32 (SHENG_UFS_HC_BASE + Offset) & Mask) == Value) {
      return TRUE;
    }
    gBS->Stall (10);
  }
  return FALSE;
}

STATIC
UINT32
SmmuAddrBits (
  IN UINT32  Code
  )
{
  switch (Code) {
    case 0: return 32U;
    case 1: return 36U;
    case 2: return 40U;
    case 3: return 42U;
    case 4: return 44U;
    case 5: return 48U;
    default: return 0U;
  }
}

STATIC
BOOLEAN
ShengUfsBypassSmmu (
  IN UINT64  DmaPhys,
  IN UINT64  DmaBytes
  )
{
  UINT32   Idr0 = MmioRead32 (SHENG_SMMU_BASE + 0x20U);
  UINT32   Idr1 = MmioRead32 (SHENG_SMMU_BASE + 0x24U);
  UINT32   Idr2 = MmioRead32 (SHENG_SMMU_BASE + 0x28U);
  UINT32   Count = Idr0 & 255U;
  UINT32   Banks = Idr1 & 255U;
  UINT32   Pages = 1U << (((Idr1 >> 28) & 7U) + 1U);
  UINT32   Shift;
  UINT32   Attempt;

  if (((Idr0 & (1U << 30)) == 0U) || ((Idr2 & (1U << 12)) == 0U)) {
    return FALSE;
  }
  for (Shift = 0; Shift <= 8U; Shift += 4U) {
    UINT32  Bits = SmmuAddrBits ((Idr2 >> Shift) & 15U);
    if ((Bits == 0U) || (DmaPhys >= (1ULL << Bits)) || (DmaBytes > (1ULL << Bits) - DmaPhys)) {
      return FALSE;
    }
  }
  if (((Idr1 >> 31) != 0U) || (Count == 0U) || (Pages > 128U) || (Banks < 2U) || (Banks > 128U) ||
      ((Pages + Banks) * 4096U > 0xD0000U))
  {
    return FALSE;
  }
  if (Count > 128U) {
    Count = 128U;
  }

  for (Attempt = 0; (Attempt < 8U) && (Attempt < Banks - 1U); Attempt++) {
    UINT32   Bank    = Banks - 1U - Attempt;
    UINT32   Slot    = 0xFFFFFFFFU;
    BOOLEAN  Reuse   = FALSE;
    BOOLEAN  Conflict = FALSE;
    UINT32   Matches = 0;
    UINT32   I;
    UINT64   Cb;
    UINT32   Sctlr;

    for (I = 0; I < Count; I++) {
      UINT32   Smr  = MmioRead32 (SHENG_SMMU_BASE + 0x800U + 4ULL * I);
      UINT32   S2cr;
      UINT32   Mask;
      BOOLEAN  Match;
      BOOLEAN  OurBank;

      if ((Smr & 0x80000000U) == 0U) {
        if (!Reuse) {
          Slot = I;
        }
        continue;
      }
      S2cr    = MmioRead32 (SHENG_SMMU_BASE + 0xC00U + 4ULL * I);
      Mask    = (Smr >> 16) & 0x7FFFU;
      Match   = (((Smr ^ SHENG_UFS_STREAM_ID) & 0xFFFFU & ~Mask) == 0U);
      OurBank = ((((S2cr >> 16) & 3U) == 0U) && ((S2cr & 255U) == Bank));
      if (Match) {
        Matches++;
        if ((Matches > 1U) || (Mask != 0U) || !OurBank) {
          Conflict = TRUE;
          break;
        }
        Reuse = TRUE;
        Slot  = I;
      } else if (OurBank) {
        Conflict = TRUE;
        break;
      }
    }
    if (Conflict || (Slot == 0xFFFFFFFFU)) {
      continue;
    }

    Cb    = SHENG_SMMU_BASE + ((UINT64)Pages + Bank) * 4096ULL;
    Sctlr = MmioRead32 (Cb);
    if ((Sctlr & 1U) != 0U) {
      continue;
    }
    if (Reuse && ((Sctlr != 0U) ||
                  (MmioRead32 (SHENG_SMMU_BASE + 0x1000U + 4ULL * Bank) != 0x10000U) ||
                  ((MmioRead32 (SHENG_SMMU_BASE + 0x1800U + 4ULL * Bank) & ~1U) != 0U)))
    {
      continue;
    }

    if (!Reuse) {
      MmioWrite32 (Cb, 0U);
    }
    MmioWrite32 (SHENG_SMMU_BASE + 0x1800U + 4ULL * Bank, 1U);
    if (!Reuse) {
      MmioWrite32 (SHENG_SMMU_BASE + 0x1000U + 4ULL * Bank, 0x10000U);
      MmioWrite32 (SHENG_SMMU_BASE + 0xC00U + 4ULL * Slot, Bank);
      MmioWrite32 (SHENG_SMMU_BASE + 0x800U + 4ULL * Slot, 0x80000000U | SHENG_UFS_STREAM_ID);
    }
    MemoryFence ();
    return (MmioRead32 (SHENG_SMMU_BASE + 0x800U + 4ULL * Slot) == (0x80000000U | SHENG_UFS_STREAM_ID)) &&
           (MmioRead32 (SHENG_SMMU_BASE + 0xC00U + 4ULL * Slot) == Bank) &&
           (MmioRead32 (Cb) == 0U);
  }
  return FALSE;
}

STATIC
EFI_STATUS
UfsSubmitSlot0 (
  IN SHENG_UFS_CTX  *Ctx,
  IN UINT32         Direction,
  IN UINT32         DataBytes,
  IN UINT32         TimeoutMs
  )
{
  UINT32  *Utrd = (UINT32 *)Ctx->DmaVirt;
  UINT64  UcdPa = Ctx->DmaPhys + SHENG_UFS_UCD_OFF;
  UINT64  DatPa = Ctx->DmaPhys + SHENG_UFS_DATA_OFF;
  UINT32  *Prdt = (UINT32 *)(Ctx->DmaVirt + SHENG_UFS_PRDT_OFF);
  UINT32  I;
  UINT32  Ocs;
  BOOLEAN Completed;

  if (((MmioRead32 (SHENG_UFS_HC_BASE + 0x58U) & 1U) != 0U) ||
      ((MmioRead32 (SHENG_UFS_HC_BASE + 0x20U) & SHENG_UFS_FATAL_STATUS) != 0U))
  {
    return EFI_DEVICE_ERROR;
  }

  for (I = 0; I < 8U; I++) {
    Utrd[I] = 0U;
  }
  Utrd[0] = 0x10000000U | (Direction << 25);
  Utrd[2] = 0x0FU;
  Utrd[4] = (UINT32)UcdPa;
  Utrd[5] = (UINT32)(UcdPa >> 32);
  Utrd[6] = (512U >> 2) | ((0x200U >> 2) << 16);
  Utrd[7] = (DataBytes != 0U ? 1U : 0U) | ((0x400U >> 2) << 16);

  if (DataBytes != 0U) {
    Prdt[0] = (UINT32)DatPa;
    Prdt[1] = (UINT32)(DatPa >> 32);
    Prdt[2] = 0U;
    Prdt[3] = DataBytes - 1U;
    ShengCacheCivac (Ctx->DmaVirt + SHENG_UFS_DATA_OFF, DataBytes);
  }
  ShengCacheCivac (Ctx->DmaVirt + SHENG_UFS_UCD_OFF, 0x410U);
  ShengCacheCivac (Ctx->DmaVirt, 32U);

  MmioWrite32 (SHENG_UFS_HC_BASE + 0x20U, 1U);
  MemoryFence ();
  MmioWrite32 (SHENG_UFS_HC_BASE + 0x58U, 1U);
  MemoryFence ();

  Ocs       = 0x0FU;
  Completed = FALSE;
  for (I = 0; I < TimeoutMs * 100U; I++) {
    if ((MmioRead32 (SHENG_UFS_HC_BASE + 0x20U) & SHENG_UFS_FATAL_STATUS) != 0U) {
      return EFI_DEVICE_ERROR;
    }
    if ((MmioRead32 (SHENG_UFS_HC_BASE + 0x58U) & 1U) == 0U) {
      ShengCacheIvac (Ctx->DmaVirt, 64U);
      Ocs = Utrd[2] & 0xFFU;
      if (Ocs != 0x0FU) {
        Completed = TRUE;
        break;
      }
    }
    gBS->Stall (10);
  }
  if (!Completed) {
    return EFI_TIMEOUT;
  }
  if (Ocs != 0U) {
    return EFI_DEVICE_ERROR;
  }
  ShengCacheIvac (Ctx->DmaVirt + SHENG_UFS_RSP_OFF, 512U);
  if ((DataBytes != 0U) && (Direction == 2U)) {
    ShengCacheIvac (Ctx->DmaVirt + SHENG_UFS_DATA_OFF, DataBytes);
  }
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
UfsNop (
  IN SHENG_UFS_CTX  *Ctx
  )
{
  UINT8       *Ucd = Ctx->DmaVirt + SHENG_UFS_UCD_OFF;
  UINT8       *Rsp = Ctx->DmaVirt + SHENG_UFS_RSP_OFF;
  EFI_STATUS  Status;

  ZeroMem (Ucd, 0x410U);
  Ucd[3] = 1U;
  Status = UfsSubmitSlot0 (Ctx, 0U, 0U, 200U);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if ((Rsp[0] != 0x20U) || (Rsp[3] != 1U) || (Rsp[6] != 0U) || (Rsp[7] != 0U)) {
    return EFI_DEVICE_ERROR;
  }
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
UfsQueryReadAttr (
  IN  SHENG_UFS_CTX  *Ctx,
  IN  UINT8          Idn,
  OUT UINT32         *Val
  )
{
  UINT8       *Ucd = Ctx->DmaVirt + SHENG_UFS_UCD_OFF;
  UINT8       *Rsp = Ctx->DmaVirt + SHENG_UFS_RSP_OFF;
  EFI_STATUS  Status;

  ZeroMem (Ucd, 0x410U);
  Ucd[0]  = 0x16U;
  Ucd[3]  = 1U;
  Ucd[5]  = 0x01U;
  Ucd[12] = 0x03U;
  Ucd[13] = Idn;
  Status  = UfsSubmitSlot0 (Ctx, 0U, 0U, 200U);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if ((Rsp[0] != 0x36U) || (Rsp[6] != 0U)) {
    return EFI_DEVICE_ERROR;
  }
  *Val = GetBe32 (Rsp + 20);
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
UfsQueryWriteAttr (
  IN SHENG_UFS_CTX  *Ctx,
  IN UINT8          Idn,
  IN UINT32         Val
  )
{
  UINT8       *Ucd = Ctx->DmaVirt + SHENG_UFS_UCD_OFF;
  UINT8       *Rsp = Ctx->DmaVirt + SHENG_UFS_RSP_OFF;
  EFI_STATUS  Status;

  ZeroMem (Ucd, 0x410U);
  Ucd[0]  = 0x16U;
  Ucd[3]  = 1U;
  Ucd[5]  = 0x81U;  /* Standard Write Request */
  Ucd[12] = 0x04U;  /* Write Attribute */
  Ucd[13] = Idn;
  PutBe32 (Ucd + 20, Val);
  Status  = UfsSubmitSlot0 (Ctx, 0U, 0U, 500U);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if ((Rsp[0] != 0x36U) || (Rsp[6] != 0U)) {
    return EFI_DEVICE_ERROR;
  }
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
UfsScsiCmd (
  IN SHENG_UFS_CTX  *Ctx,
  IN UINT8          Lun,
  IN CONST UINT8    *Cdb,
  IN UINT32         CdbLen,
  IN UINT32         Direction,
  IN UINT32         DataBytes,
  IN UINT32         TimeoutMs
  )
{
  UINT8       *Ucd = Ctx->DmaVirt + SHENG_UFS_UCD_OFF;
  UINT8       *Rsp = Ctx->DmaVirt + SHENG_UFS_RSP_OFF;
  EFI_STATUS  Status;

  ZeroMem (Ucd, 0x410U);
  Ucd[0] = 0x01U;
  Ucd[1] = (Direction == 2U) ? 0x40U : ((Direction == 1U) ? 0x20U : 0x00U);
  Ucd[2] = Lun;
  Ucd[3] = 0U;
  PutBe32 (Ucd + 12, DataBytes);
  CopyMem (Ucd + 16, Cdb, CdbLen);

  Status = UfsSubmitSlot0 (Ctx, Direction, DataBytes, TimeoutMs);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if ((Rsp[0] != 0x21U) || (Rsp[2] != Lun) || (Rsp[6] != 0U) || (Rsp[7] != 0U)) {
    return EFI_DEVICE_ERROR;
  }
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
UfsLunRead (
  IN     VOID    *CtxPtr,
  IN     UINT64  Lba,
  IN     UINT32  Blocks,
  IN OUT VOID    *Buffer
  )
{
  SHENG_UFS_CTX  *Ctx = (SHENG_UFS_CTX *)CtxPtr;
  UINT32         Bytes;
  UINT8          Cdb[10];
  EFI_STATUS     Status;

  Bytes = Blocks * SHENG_GPT_SECTOR_SIZE;
  if ((Blocks == 0U) || (Bytes > SHENG_UFS_DATA_MAX) || (Lba > 0xFFFFFFFFULL)) {
    return EFI_INVALID_PARAMETER;
  }
  ZeroMem (Cdb, sizeof (Cdb));
  Cdb[0] = 0x28U;  /* READ(10) */
  PutBe32 (Cdb + 2, (UINT32)Lba);
  Cdb[7] = (UINT8)(Blocks >> 8);
  Cdb[8] = (UINT8)(Blocks & 0xFFU);

  Status = UfsScsiCmd (Ctx, Ctx->Lun, Cdb, sizeof (Cdb), 2U, Bytes, 2000U);
  if (!EFI_ERROR (Status)) {
    CopyMem (Buffer, Ctx->DmaVirt + SHENG_UFS_DATA_OFF, Bytes);
  }
  return Status;
}

STATIC
EFI_STATUS
UfsLunWrite (
  IN     VOID    *CtxPtr,
  IN     UINT64  Lba,
  IN     UINT32  Blocks,
  IN OUT VOID    *Buffer
  )
{
  SHENG_UFS_CTX  *Ctx = (SHENG_UFS_CTX *)CtxPtr;
  UINT32         Bytes;
  UINT8          Cdb[10];

  Bytes = Blocks * SHENG_GPT_SECTOR_SIZE;
  if ((Blocks == 0U) || (Bytes > SHENG_UFS_DATA_MAX) || (Lba > 0xFFFFFFFFULL)) {
    return EFI_INVALID_PARAMETER;
  }
  CopyMem (Ctx->DmaVirt + SHENG_UFS_DATA_OFF, Buffer, Bytes);
  ZeroMem (Cdb, sizeof (Cdb));
  Cdb[0] = 0x2AU;  /* WRITE(10) */
  Cdb[1] = 0x08U;  /* FUA */
  PutBe32 (Cdb + 2, (UINT32)Lba);
  Cdb[7] = (UINT8)(Blocks >> 8);
  Cdb[8] = (UINT8)(Blocks & 0xFFU);

  return UfsScsiCmd (Ctx, Ctx->Lun, Cdb, sizeof (Cdb), 1U, Bytes, 5000U);
}

STATIC
EFI_STATUS
UfsLunFlush (
  IN VOID  *CtxPtr
  )
{
  SHENG_UFS_CTX  *Ctx = (SHENG_UFS_CTX *)CtxPtr;
  UINT8          Cdb[10];

  ZeroMem (Cdb, sizeof (Cdb));
  Cdb[0] = 0x35U;  /* SYNCHRONIZE CACHE(10) */
  return UfsScsiCmd (Ctx, Ctx->Lun, Cdb, sizeof (Cdb), 0U, 0U, 5000U);
}

STATIC
EFI_STATUS
ShengSwitchViaRawUfs (
  IN     UINT8   *WorkBuf,
  IN OUT UINT32  *FoundMask
  )
{
  STATIC CONST UINT8    TargetLuns[4] = { 0U, 1U, 2U, 4U };
  EFI_PHYSICAL_ADDRESS  DmaPhys;
  EFI_STATUS            Status;
  SHENG_UFS_CTX         Ctx;
  UINT32                Power;
  UINT32                I;
  UINT32                Hce;
  UINT32                Hcs;
  UINT32                Db;
  UINT32                IsVal;
  BOOLEAN               QueueStarted;

  QueueStarted = FALSE;
  DmaPhys      = 0xFFFFFFFFULL;
  Status       = gBS->AllocatePages (AllocateMaxAddress, EfiBootServicesData, SHENG_UFS_DMA_PAGES, &DmaPhys);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  ZeroMem ((VOID *)(UINTN)DmaPhys, SHENG_UFS_DMA_PAGES * EFI_PAGE_SIZE);
  ShengCacheCivac ((VOID *)(UINTN)DmaPhys, SHENG_UFS_DMA_PAGES * EFI_PAGE_SIZE);

  Hce   = MmioRead32 (SHENG_UFS_HC_BASE + 0x34U);
  Hcs   = MmioRead32 (SHENG_UFS_HC_BASE + 0x30U);
  Db    = MmioRead32 (SHENG_UFS_HC_BASE + 0x58U) | MmioRead32 (SHENG_UFS_HC_BASE + 0x78U);
  IsVal = MmioRead32 (SHENG_UFS_HC_BASE + 0x20U);
  if (((Hce & 1U) == 0U) ||
      ((Hcs & 0x0FU) != 0x0FU) ||
      (Db != 0U) ||
      ((IsVal & SHENG_UFS_FATAL_STATUS) != 0U))
  {
    AsciiSPrint (mHyperOsDiag, sizeof (mHyperOsDiag), "pre hce=%x hcs=%x db=%x is=%x", Hce, Hcs, Db, IsVal);
    Status = EFI_NOT_READY;
    goto Done;
  }

  MmioWrite32 (SHENG_UFS_HC_BASE + 0x24U, 0U);
  MmioWrite32 (SHENG_UFS_HC_BASE + 0x60U, 0U);
  if (!UfsWaitReg (0x60U, 1U, 0U, 100U)) {
    AsciiSPrint (mHyperOsDiag, sizeof (mHyperOsDiag), "stop rsr=%x", MmioRead32 (SHENG_UFS_HC_BASE + 0x60U));
    Status = EFI_TIMEOUT;
    goto Done;
  }

  if (!ShengUfsBypassSmmu ((UINT64)DmaPhys, (UINT64)SHENG_UFS_DMA_PAGES * EFI_PAGE_SIZE)) {
    AsciiSPrint (
      mHyperOsDiag,
      sizeof (mHyperOsDiag),
      "smmu id0=%x id1=%x",
      MmioRead32 (SHENG_SMMU_BASE + 0x20U),
      MmioRead32 (SHENG_SMMU_BASE + 0x24U)
      );
    Status = EFI_DEVICE_ERROR;
    goto Done;
  }

  MmioWrite32 (SHENG_UFS_HC_BASE + 0x50U, (UINT32)DmaPhys);
  MmioWrite32 (SHENG_UFS_HC_BASE + 0x54U, (UINT32)(DmaPhys >> 32));
  MmioWrite32 (SHENG_UFS_HC_BASE + 0x20U, MmioRead32 (SHENG_UFS_HC_BASE + 0x20U));
  QueueStarted = TRUE;
  MmioWrite32 (SHENG_UFS_HC_BASE + 0x60U, 1U);
  if (!UfsWaitReg (0x60U, 1U, 1U, 100U) || !UfsWaitReg (0x30U, 3U, 3U, 100U)) {
    AsciiSPrint (
      mHyperOsDiag,
      sizeof (mHyperOsDiag),
      "start rsr=%x hcs=%x",
      MmioRead32 (SHENG_UFS_HC_BASE + 0x60U),
      MmioRead32 (SHENG_UFS_HC_BASE + 0x30U)
      );
    Status = EFI_TIMEOUT;
    goto Done;
  }

  ZeroMem (&Ctx, sizeof (Ctx));
  Ctx.DmaPhys = DmaPhys;
  Ctx.DmaVirt = (UINT8 *)(UINTN)DmaPhys;

  Status = UfsNop (&Ctx);
  if (EFI_ERROR (Status)) {
    UINT32  *Utrd = (UINT32 *)Ctx.DmaVirt;
    UINT8   *Rsp  = Ctx.DmaVirt + SHENG_UFS_RSP_OFF;
    AsciiSPrint (
      mHyperOsDiag,
      sizeof (mHyperOsDiag),
      "nop st=%r ocs=%x r=%02x%02x",
      Status,
      Utrd[2] & 0xFFU,
      Rsp[0],
      Rsp[6]
      );
    goto Done;
  }

  Power  = 0U;
  Status = UfsQueryReadAttr (&Ctx, 0x02U, &Power);
  if (!EFI_ERROR (Status) && ((Power & 0xFFU) != 0x11U)) {
    UINT8  Ssu[6] = { 0x1BU, 0U, 0U, 0U, 0x10U, 0U };
    Status = UfsScsiCmd (&Ctx, 0xD0U, Ssu, sizeof (Ssu), 0U, 0U, 500U);
    if (EFI_ERROR (Status)) {
      AsciiSPrint (mHyperOsDiag, sizeof (mHyperOsDiag), "wake pwr=%x st=%r", Power, Status);
      goto Done;
    }
    gBS->Stall (50000);
  }

  for (I = 0; I < ARRAY_SIZE (TargetLuns); I++) {
    UINT8          Tur[6] = { 0U, 0U, 0U, 0U, 0U, 0U };
    UINT32         Attempt;
    SHENG_LUN_OPS  Ops;

    Ctx.Lun = TargetLuns[I];
    Status  = EFI_NOT_READY;
    for (Attempt = 0; Attempt < 20U; Attempt++) {
      Status = UfsScsiCmd (&Ctx, Ctx.Lun, Tur, sizeof (Tur), 0U, 0U, 200U);
      if (!EFI_ERROR (Status)) {
        break;
      }
      gBS->Stall (10000);
    }
    if (EFI_ERROR (Status)) {
      AsciiSPrint (mHyperOsDiag, sizeof (mHyperOsDiag), "tur lun=%u st=%r", (UINT32)Ctx.Lun, Status);
      goto Done;
    }

    ZeroMem (&Ops, sizeof (Ops));
    Ops.Ctx   = &Ctx;
    Ops.Read  = UfsLunRead;
    Ops.Write = UfsLunWrite;
    Ops.Flush = UfsLunFlush;
    Status    = ShengProcessLun (&Ops, WorkBuf, FoundMask);
    if (EFI_ERROR (Status)) {
      AsciiSPrint (mHyperOsDiag, sizeof (mHyperOsDiag), "lun=%u st=%r m=%x", (UINT32)Ctx.Lun, Status, *FoundMask);
      goto Done;
    }
  }

  if (*FoundMask == SHENG_LUN_MASK_ALL) {
    UINT32  BootLun = 0U;

    if (EFI_ERROR (UfsQueryReadAttr (&Ctx, 0x00U, &BootLun))) {
      BootLun = 0U;
    }
    if ((BootLun & 0xFFU) != 1U) {
      Status = UfsQueryWriteAttr (&Ctx, 0x00U, 1U);
      if (EFI_ERROR (Status)) {
        UINT8  *Rsp = Ctx.DmaVirt + SHENG_UFS_RSP_OFF;
        AsciiSPrint (mHyperOsDiag, sizeof (mHyperOsDiag), "blunw=%x st=%r r=%02x%02x", BootLun, Status, Rsp[0], Rsp[6]);
        goto Done;
      }
      Status = UfsQueryReadAttr (&Ctx, 0x00U, &BootLun);
      if (EFI_ERROR (Status) || ((BootLun & 0xFFU) != 1U)) {
        AsciiSPrint (mHyperOsDiag, sizeof (mHyperOsDiag), "blunv=%x st=%r", BootLun, Status);
        Status = EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
        goto Done;
      }
    }
    UniXNULog ("ufs: bBootLunEn -> %u", BootLun & 0xFFU);
  }

  Status = (*FoundMask == SHENG_LUN_MASK_ALL) ? EFI_SUCCESS : EFI_NOT_FOUND;

Done:
  if (!QueueStarted) {
    gBS->FreePages (DmaPhys, SHENG_UFS_DMA_PAGES);
  }
  return Status;
}

/**
  Switch A/B GPT partitions to Slot A, clear PMIC bootloader reboot reason,
  and reboot into HyperOS (Android).
**/
EFI_STATUS
UniXNUBootHyperOS (
  VOID
  )
{
  EFI_PHYSICAL_ADDRESS  WorkPhys;
  UINT8                 *WorkBuf;
  UINT32                FoundMask;
  EFI_STATUS            Status;

  mHyperOsDiag[0] = '\0';
  WorkPhys        = 0xFFFFFFFFULL;
  Status          = gBS->AllocatePages (AllocateMaxAddress, EfiBootServicesData, 16U, &WorkPhys);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  WorkBuf   = (UINT8 *)(UINTN)WorkPhys;
  FoundMask = 0U;

  Status = ShengSwitchViaBlockIo (WorkBuf, &FoundMask);
  if (FoundMask != SHENG_LUN_MASK_ALL) {
    UniXNULog ("gpt: BlockIo incomplete (0x%x), trying raw UFS", FoundMask);
    Status = ShengSwitchViaRawUfs (WorkBuf, &FoundMask);
  }

  gBS->FreePages (WorkPhys, 16U);

  if (EFI_ERROR (Status) || (FoundMask != SHENG_LUN_MASK_ALL)) {
    if (mHyperOsDiag[0] == '\0') {
      AsciiSPrint (mHyperOsDiag, sizeof (mHyperOsDiag), "mask=%x", FoundMask);
    }
    UniXNULog ("hyperos: slot switch failed status=%r mask=0x%x diag=%a", Status, FoundMask, mHyperOsDiag);
    return EFI_ERROR (Status) ? Status : EFI_NOT_FOUND;
  }

  ShengClearRebootReason ();
  gBS->Stall (100000);
  ShengSmcCall (SHENG_WDT_CONTROL, SHENG_WDT_DISABLE, 0ULL, 0ULL);
  ShengSmcCall (SHENG_PSCI_SYSTEM_RESET, 0ULL, 0ULL, 0ULL);
  gRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);
  return EFI_DEVICE_ERROR;
}
