// Project Kaos-Byte - portable Skylanders 1KB save editor engine (C++11, integer-only, endian-safe).
// Builds identically on big-endian PowerPC Xbox 360 (xrt) and little-endian host unit tests.
#pragma once

#include <stddef.h>

namespace skyed {

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

const int kDumpSize = 1024;
const int kNickMax = 15;
const int kMaxLevel = 20;

// Protection level for figures that should not be edited as standard Skylanders.
enum Protection {
  kProtNone = 0,       // Standard Skylander / Giant / Trap Master / Swapper / Mini
  kProtSwapBottom,     // Swapper Bottom half: editable, warn that Gold/XP/Nick/Hat live on Top
  kProtSoftWarn,       // Imaginators Sensei or SuperChargers Vehicle: locked until explicit override
  kProtHardLock        // Creation Crystal, Trap, Magic Item, Adventure Pack, Chest: read-only
};

struct FigureInfo {
  u16 char_id;
  u16 variant_id;
  u8 gen;
  bool is_swap_top;
  bool is_swap_bottom;
  bool is_imaginators;
  bool is_crystal;
  bool is_vehicle;
  bool has_wow_pow;
  Protection protection;
  const char* prot_reason;
};

struct CrcPair {
  u16 stored;
  u16 calc;
  bool ok;
};

struct AreaCrcs {
  bool empty;
  CrcPair t1;
  CrcPair t2;
  CrcPair t3;
};

struct SecAreaCrcs {
  bool empty;
  CrcPair t6;
};

struct AllCrcs {
  CrcPair t0;
  AreaCrcs a0;
  AreaCrcs a1;
  SecAreaCrcs a2;
  SecAreaCrcs a3;
};

struct Stats {
  int active_area;      // 0 or 1
  int active_sec_area;  // 2 or 3
  u8 seq0;
  u8 seq1;
  u32 xp_ssa;           // 0..33000 (Area 0/1 +0x00)
  u32 xp_giants;        // 0..63500 (Area 2/3 +0x03)
  u32 xp_swap;          // 0..101000 (Area 2/3 +0x08)
  u32 total_xp;
  int level;            // 1..20
  u16 gold;             // 0..65535
  u32 playtime;         // seconds
  u16 upgrades;         // Area 0/1 +0x10 (bits 0-9 active)
  u8 extra_upgrades;    // Area 2/3 +0x06 low nibble (bit 0=Wow Pow/Sky-Chi, bits 1-3=Alt Path 1-3)
  u8 platform;          // Area 0/1 +0x13
  u16 hat_id;           // Unified Hat ID (0..280)
  u8 hat_ssa;
  u8 hat_giants;
  u8 hat_swap;
  u8 hat_sc;
  char nick[kNickMax + 1];  // ASCII representation of UTF-16LE nickname
  u32 heroics;          // 32 SSA Heroic Challenges (Area 0/1 +0x56)
  u32 giants_heroics;   // 18 Giants Heroic Challenges (Area 2/3 +0x14 low 18 bits)
  u16 hero_points;      // 0..100 (Area 0/1 +0x5A)
  bool sec_empty;
};

// Low-level crypto & CRC primitives
void Md5(const u8* data, size_t len, u8 out[16]);
void AesEncryptBlock(const u8 in[16], const u8 key[16], u8 out[16]);
void AesDecryptBlock(const u8 in[16], const u8 key[16], u8 out[16]);
void DeriveBlockKey(const u8 dump1k[kDumpSize], u8 block_idx, u8 key_out[16]);
u16 Crc16(const u8* data, size_t len);

// Dump encryption / decryption / detection
bool DetectAndDecrypt(const u8 raw[kDumpSize], u8 dec_out[kDumpSize], bool* was_encrypted,
                      bool* was_fresh);
void EncryptDump(const u8 dec[kDumpSize], u8 enc_out[kDumpSize]);

// CRC diagnostics & repair
void CheckAllCrcs(const u8 dec[kDumpSize], AllCrcs* out);
void FixAllCrcs(u8 dec[kDumpSize]);

// Classification & protection (category matches FigureLibrary::Category, or -1 if unknown)
void ClassifyFigure(const u8 dec[kDumpSize], int category, int game, FigureInfo* out);

// Stats read / write / auto-max / clean reset
void ReadStats(const u8 dec[kDumpSize], Stats* out);
void ApplyStats(u8 dec[kDumpSize], const Stats& st, bool safe_mode);
void AutoMax(u8 dec[kDumpSize], bool path_b, bool safe_mode, const FigureInfo& info);
void ResetFigure(u8 dec[kDumpSize]);

// Level & Hat helpers
int XpToLevel(u32 total_xp);
u32 LevelToXp(int level);
int HatPresetCount();
u16 HatPresetId(int index);
const char* HatPresetName(int index);
const char* FindHatName(u16 hat_id);
int FindHatPresetIndex(u16 hat_id);

}  // namespace skyed
