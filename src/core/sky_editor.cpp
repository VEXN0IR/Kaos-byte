// Project Kaos-Byte - portable Skylanders 1KB save editor implementation. See sky_editor.h.
#include "sky_editor.h"

#include <string.h>

namespace skyed {

namespace {

inline u16 Rd16LE(const u8* p) { return (u16)((u16)p[0] | ((u16)p[1] << 8)); }
inline void Wr16LE(u8* p, u16 v) {
  p[0] = (u8)(v & 0xFF);
  p[1] = (u8)((v >> 8) & 0xFF);
}
inline u32 Rd24LE(const u8* p) {
  return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16);
}
inline void Wr24LE(u8* p, u32 v) {
  p[0] = (u8)(v & 0xFF);
  p[1] = (u8)((v >> 8) & 0xFF);
  p[2] = (u8)((v >> 16) & 0xFF);
}
inline u32 Rd32LE(const u8* p) {
  return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
inline void Wr32LE(u8* p, u32 v) {
  p[0] = (u8)(v & 0xFF);
  p[1] = (u8)((v >> 8) & 0xFF);
  p[2] = (u8)((v >> 16) & 0xFF);
  p[3] = (u8)((v >> 24) & 0xFF);
}

inline bool IsSectorTrailer(int b) { return ((b + 1) & 3) == 0; }
bool IsBlockZero(const u8* buf, int off) {
  for (int i = 0; i < 16; ++i) {
    if (buf[off + i] != 0) return false;
  }
  return true;
}

bool AreaIsEmpty(const u8* d, int base, const int* blocks, int count) {
  for (int i = 0; i < count; ++i) {
    if (!IsBlockZero(d, base + blocks[i] * 16)) return false;
  }
  return true;
}

// ---- RFC 1321 MD5 ----
const u32 kMd5K[64] = {
    0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu, 0x4787c62au, 0xa8304613u,
    0xfd469501u, 0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu, 0x6b901122u, 0xfd987193u,
    0xa679438eu, 0x49b40821u, 0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau, 0xd62f105du,
    0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u, 0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu,
    0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au, 0xfffa3942u, 0x8771f681u, 0x6d9d6122u,
    0xfde5380cu, 0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u, 0x289b7ec6u, 0xeaa127fau,
    0xd4ef3085u, 0x04881d05u, 0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u, 0xf4292244u,
    0x432aff97u, 0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
    0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u, 0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu,
    0xeb86d391u};

const u8 kMd5S[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                      5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 5, 9,  14, 20,
                      4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                      6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};

inline u32 RotL(u32 x, u8 s) { return (x << s) | (x >> (32 - s)); }

// ---- FIPS-197 AES-128 ----
const u8 kSbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16};

const u8 kInvSbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d};

const u8 kRcon[10] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};

inline u8 XTime(u8 a) { return (u8)((a << 1) ^ ((a & 0x80) ? 0x1b : 0)); }
u8 GMul(u8 a, u8 b) {
  u8 p = 0;
  for (int i = 0; i < 8; ++i) {
    if (b & 1) p ^= a;
    a = XTime(a);
    b >>= 1;
  }
  return p;
}

void AesExpandKey(const u8 key[16], u8 rk[176]) {
  memcpy(rk, key, 16);
  int i = 16, rcon = 0;
  while (i < 176) {
    u8 t0 = rk[i - 4], t1 = rk[i - 3], t2 = rk[i - 2], t3 = rk[i - 1];
    if ((i & 15) == 0) {
      u8 tmp = t0;
      t0 = (u8)(kSbox[t1] ^ kRcon[rcon++]);
      t1 = kSbox[t2];
      t2 = kSbox[t3];
      t3 = kSbox[tmp];
    }
    rk[i] = (u8)(rk[i - 16] ^ t0);
    rk[i + 1] = (u8)(rk[i - 15] ^ t1);
    rk[i + 2] = (u8)(rk[i - 14] ^ t2);
    rk[i + 3] = (u8)(rk[i - 13] ^ t3);
    i += 4;
  }
}

const u8 kActivisionConst[53] = {
    0x20, 0x43, 0x6F, 0x70, 0x79, 0x72, 0x69, 0x67, 0x68, 0x74, 0x20, 0x28, 0x43, 0x29, 0x20,
    0x32, 0x30, 0x31, 0x30, 0x20, 0x41, 0x63, 0x74, 0x69, 0x76, 0x69, 0x73, 0x69, 0x6F, 0x6E,
    0x2E, 0x20, 0x41, 0x6C, 0x6C, 0x20, 0x52, 0x69, 0x67, 0x68, 0x74, 0x73, 0x20, 0x52, 0x65,
    0x73, 0x65, 0x72, 0x76, 0x65, 0x64, 0x2E, 0x20};

const u32 kLevelXp[20] = {0,     1000,  2200,  3800,  6000,   9000,   13000,  18200,  24800,  33000,
                          42700, 53900, 66600, 80800, 96500, 113700, 132400, 152600, 174300, 197500};

struct HatPreset {
  u16 id;
  const char* name;
};

const HatPreset kHats[] = {
    {0, "None (No Hat)"},
    {1, "Combat Hat (SSA)"},
    {2, "Napoleon Hat (SSA)"},
    {3, "Spyder Hat (SSA)"},
    {4, "Miner Hat (SSA)"},
    {5, "General's Hat (SSA)"},
    {6, "Pirate Hat (SSA)"},
    {7, "Propeller Cap (SSA)"},
    {11, "Top Hat (SSA)"},
    {12, "Viking Helmet (SSA)"},
    {14, "Anvil Hat (SSA)"},
    {16, "Birthday Hat (SSA)"},
    {21, "Chef Hat (SSA)"},
    {22, "Cowboy Hat (SSA)"},
    {24, "Royal Crown (SSA)"},
    {25, "Lil Devil (SSA)"},
    {28, "Crown of Light (SSA)"},
    {29, "Jester Hat (SSA)"},
    {30, "Winged Hat (SSA)"},
    {34, "Rocket Hat (SSA)"},
    {35, "Santa Hat (SSA)"},
    {38, "Unicorn Hat (SSA)"},
    {39, "Wizard Hat (SSA)"},
    {40, "Pumpkin Hat (SSA)"},
    {46, "Baseball Cap (Giants)"},
    {49, "Firefighter (Giants)"},
    {50, "Graduation Hat (Giants)"},
    {56, "Purple Fedora (Giants)"},
    {61, "Traffic Cone (Giants)"},
    {66, "Elf Hat (Giants)"},
    {82, "Sombrero (Giants)"},
    {85, "Knight Helm (Giants)"},
    {89, "Gold Top Hat (Giants)"},
    {90, "UFO Hat (Giants)"},
    {91, "Whirlwind Diadem (Giants)"},
    {92, "Obsidian Helmet (Giants)"},
    {95, "Awesome Hat (Giants)"},
    {100, "Kaos Crown (Swap Force)"},
    {106, "Springtime Hat (SF)"},
    {131, "Rainbow Hat (Swap Force)"},
    {155, "Tricorn Hat (Trap Team)"},
    {167, "Kaos Krown (Trap Team)"},
    {260, "Dive Bomber Helmet (SC)"},
    {266, "Tomb Buggy Skullcap (SC)"},
    {270, "Kaos Helmet (SC)"},
};

const int kPrimaryBlocks[7] = {0, 1, 2, 4, 5, 6, 8};
const int kSecBlocks[4] = {0, 1, 3, 4};

u16 CalcType0(const u8* d) { return Crc16(d, 0x1e); }

u16 CalcType1(const u8* d, int base) {
  u8 buf[16];
  memcpy(buf, d + base, 16);
  buf[0x0e] = 0x05;
  buf[0x0f] = 0x00;
  return Crc16(buf, 16);
}

u16 CalcType2(const u8* d, int base) {
  u8 buf[0x30];
  memcpy(buf + 0x00, d + base + 0x10, 0x10);
  memcpy(buf + 0x10, d + base + 0x20, 0x10);
  memcpy(buf + 0x20, d + base + 0x40, 0x10);
  return Crc16(buf, 0x30);
}

u16 CalcType3(const u8* d, int base) {
  u8 buf[0x110];
  memset(buf, 0, sizeof(buf));
  memcpy(buf + 0x00, d + base + 0x50, 0x10);
  memcpy(buf + 0x10, d + base + 0x60, 0x10);
  memcpy(buf + 0x20, d + base + 0x80, 0x10);
  return Crc16(buf, sizeof(buf));
}

u16 CalcType6(const u8* d, int base) {
  u8 buf[0x40];
  memcpy(buf + 0x00, d + base + 0x00, 0x10);
  memcpy(buf + 0x10, d + base + 0x10, 0x10);
  memcpy(buf + 0x20, d + base + 0x30, 0x10);
  memcpy(buf + 0x30, d + base + 0x40, 0x10);
  buf[0] = 0x06;
  buf[1] = 0x01;
  return Crc16(buf, sizeof(buf));
}

int PickActiveArea(const u8* d) {
  AllCrcs c;
  CheckAllCrcs(d, &c);
  if (c.a0.t1.ok && !c.a1.t1.ok) return 0;
  if (c.a1.t1.ok && !c.a0.t1.ok) return 1;
  const u8 s0 = d[0x089], s1 = d[0x249];
  if (s1 == s0) return 0;
  const int diff = (s1 - s0) & 0xFF;
  return (diff > 0 && diff < 128) ? 1 : 0;
}

int PickActiveSecArea(const u8* d) {
  AllCrcs c;
  CheckAllCrcs(d, &c);
  if (c.a2.t6.ok && !c.a3.t6.ok) return 2;
  if (c.a3.t6.ok && !c.a2.t6.ok) return 3;
  const u8 s2 = d[0x112], s3 = d[0x2d2];
  if (s3 == s2) return 2;
  const int diff = (s3 - s2) & 0xFF;
  return (diff > 0 && diff < 128) ? 3 : 2;
}

void DecryptDumpRaw(const u8 raw[kDumpSize], u8 out[kDumpSize]) {
  memcpy(out, raw, kDumpSize);
  for (int b = 8; b < 64; ++b) {
    if (IsSectorTrailer(b)) continue;
    const int off = b * 16;
    if (IsBlockZero(out, off)) continue;
    u8 key[16], dec[16];
    DeriveBlockKey(out, (u8)b, key);
    AesDecryptBlock(out + off, key, dec);
    memcpy(out + off, dec, 16);
  }
}

}  // namespace

void Md5(const u8* data, size_t len, u8 out[16]) {
  u32 a0 = 0x67452301u, b0 = 0xefcdab89u, c0 = 0x98badcfeu, d0 = 0x10325476u;
  u8 block[64];
  size_t off = 0;

  // Process full 64-byte chunks + final padded 1 or 2 chunks without heap allocation
  const size_t total_pad = ((len + 8) / 64 + 1) * 64;
  for (size_t pos = 0; pos < total_pad; pos += 64) {
    memset(block, 0, 64);
    if (pos < len) {
      size_t copy = len - pos;
      if (copy > 64) copy = 64;
      memcpy(block, data + pos, copy);
    }
    if (pos <= len && len < pos + 64) block[len - pos] = 0x80;
    if (pos + 64 == total_pad) {
      const u32 bit_lo = (u32)(len * 8);
      const u32 bit_hi = (u32)(len >> 29);
      Wr32LE(block + 56, bit_lo);
      Wr32LE(block + 60, bit_hi);
    }
    u32 M[16];
    for (int j = 0; j < 16; ++j) M[j] = Rd32LE(block + j * 4);
    u32 A = a0, B = b0, C = c0, D = d0;
    for (int i = 0; i < 64; ++i) {
      u32 F, g;
      if (i < 16) {
        F = (B & C) | ((~B) & D);
        g = (u32)i;
      } else if (i < 32) {
        F = (D & B) | ((~D) & C);
        g = (u32)((5 * i + 1) & 15);
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (u32)((3 * i + 5) & 15);
      } else {
        F = C ^ (B | (~D));
        g = (u32)((7 * i) & 15);
      }
      const u32 tmp = F + A + kMd5K[i] + M[g];
      A = D;
      D = C;
      C = B;
      B = B + RotL(tmp, kMd5S[i]);
    }
    a0 += A;
    b0 += B;
    c0 += C;
    d0 += D;
    off += 64;
  }
  (void)off;
  Wr32LE(out + 0, a0);
  Wr32LE(out + 4, b0);
  Wr32LE(out + 8, c0);
  Wr32LE(out + 12, d0);
}

void AesEncryptBlock(const u8 in[16], const u8 key[16], u8 out[16]) {
  u8 rk[176], s[16];
  AesExpandKey(key, rk);
  for (int i = 0; i < 16; ++i) s[i] = (u8)(in[i] ^ rk[i]);
  for (int round = 1; round <= 10; ++round) {
    for (int j = 0; j < 16; ++j) s[j] = kSbox[s[j]];
    u8 t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;
    t = s[2];
    s[2] = s[10];
    s[10] = t;
    t = s[6];
    s[6] = s[14];
    s[14] = t;
    t = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t;
    if (round < 10) {
      for (int c = 0; c < 4; ++c) {
        const int o = c * 4;
        const u8 a0 = s[o], a1 = s[o + 1], a2 = s[o + 2], a3 = s[o + 3];
        const u8 xr = (u8)(a0 ^ a1 ^ a2 ^ a3);
        s[o] = (u8)(a0 ^ xr ^ XTime((u8)(a0 ^ a1)));
        s[o + 1] = (u8)(a1 ^ xr ^ XTime((u8)(a1 ^ a2)));
        s[o + 2] = (u8)(a2 ^ xr ^ XTime((u8)(a2 ^ a3)));
        s[o + 3] = (u8)(a3 ^ xr ^ XTime((u8)(a3 ^ a0)));
      }
    }
    const int ro = round * 16;
    for (int k = 0; k < 16; ++k) s[k] ^= rk[ro + k];
  }
  memcpy(out, s, 16);
}

void AesDecryptBlock(const u8 in[16], const u8 key[16], u8 out[16]) {
  u8 rk[176], s[16];
  AesExpandKey(key, rk);
  for (int i = 0; i < 16; ++i) s[i] = (u8)(in[i] ^ rk[160 + i]);
  for (int round = 9; round >= 0; --round) {
    u8 t = s[13];
    s[13] = s[9];
    s[9] = s[5];
    s[5] = s[1];
    s[1] = t;
    t = s[2];
    s[2] = s[10];
    s[10] = t;
    t = s[6];
    s[6] = s[14];
    s[14] = t;
    t = s[3];
    s[3] = s[7];
    s[7] = s[11];
    s[11] = s[15];
    s[15] = t;
    for (int j = 0; j < 16; ++j) s[j] = kInvSbox[s[j]];
    const int ro = round * 16;
    for (int k = 0; k < 16; ++k) s[k] ^= rk[ro + k];
    if (round > 0) {
      for (int c = 0; c < 4; ++c) {
        const int o = c * 4;
        const u8 a0 = s[o], a1 = s[o + 1], a2 = s[o + 2], a3 = s[o + 3];
        s[o] = (u8)(GMul(a0, 14) ^ GMul(a1, 11) ^ GMul(a2, 13) ^ GMul(a3, 9));
        s[o + 1] = (u8)(GMul(a0, 9) ^ GMul(a1, 14) ^ GMul(a2, 11) ^ GMul(a3, 13));
        s[o + 2] = (u8)(GMul(a0, 13) ^ GMul(a1, 9) ^ GMul(a2, 14) ^ GMul(a3, 11));
        s[o + 3] = (u8)(GMul(a0, 11) ^ GMul(a1, 13) ^ GMul(a2, 9) ^ GMul(a3, 14));
      }
    }
  }
  memcpy(out, s, 16);
}

void DeriveBlockKey(const u8 dump1k[kDumpSize], u8 block_idx, u8 key_out[16]) {
  u8 hash_in[86];
  memcpy(hash_in, dump1k, 32);
  hash_in[32] = block_idx;
  memcpy(hash_in + 33, kActivisionConst, 53);
  Md5(hash_in, sizeof(hash_in), key_out);
}

u16 Crc16(const u8* data, size_t len) {
  u16 crc = 0xFFFFu;
  for (size_t i = 0; i < len; ++i) {
    crc ^= (u16)((u16)data[i] << 8);
    for (int j = 0; j < 8; ++j) {
      if (crc & 0x8000u) crc = (u16)((crc << 1) ^ 0x1021u);
      else crc = (u16)(crc << 1);
    }
  }
  return crc;
}

void CheckAllCrcs(const u8 d[kDumpSize], AllCrcs* out) {
  out->t0.stored = Rd16LE(d + 0x1e);
  out->t0.calc = CalcType0(d);
  out->t0.ok = out->t0.stored == out->t0.calc;

  const int p_bases[2] = {0x080, 0x240};
  AreaCrcs* p_dst[2] = {&out->a0, &out->a1};
  for (int i = 0; i < 2; ++i) {
    const int base = p_bases[i];
    AreaCrcs* a = p_dst[i];
    a->empty = AreaIsEmpty(d, base, kPrimaryBlocks, 7);
    a->t1.stored = Rd16LE(d + base + 0x0e);
    a->t1.calc = CalcType1(d, base);
    a->t1.ok = !a->empty && a->t1.stored == a->t1.calc;
    a->t2.stored = Rd16LE(d + base + 0x0c);
    a->t2.calc = CalcType2(d, base);
    a->t2.ok = !a->empty && a->t2.stored == a->t2.calc;
    a->t3.stored = Rd16LE(d + base + 0x0a);
    a->t3.calc = CalcType3(d, base);
    a->t3.ok = !a->empty && a->t3.stored == a->t3.calc;
  }

  const int s_bases[2] = {0x110, 0x2d0};
  SecAreaCrcs* s_dst[2] = {&out->a2, &out->a3};
  for (int i = 0; i < 2; ++i) {
    const int base = s_bases[i];
    SecAreaCrcs* s = s_dst[i];
    s->empty = AreaIsEmpty(d, base, kSecBlocks, 4);
    s->t6.stored = Rd16LE(d + base + 0x00);
    s->t6.calc = CalcType6(d, base);
    s->t6.ok = !s->empty && s->t6.stored == s->t6.calc;
  }
}

bool DetectAndDecrypt(const u8 raw[kDumpSize], u8 dec_out[kDumpSize], bool* was_encrypted,
                      bool* was_fresh) {
  AllCrcs c_raw;
  CheckAllCrcs(raw, &c_raw);
  if (c_raw.a0.t1.ok || c_raw.a1.t1.ok) {
    memcpy(dec_out, raw, kDumpSize);
    if (was_encrypted) *was_encrypted = false;
    if (was_fresh) *was_fresh = false;
    return true;
  }
  if (c_raw.a0.empty && c_raw.a1.empty) {
    memcpy(dec_out, raw, kDumpSize);
    if (was_encrypted) *was_encrypted = true;
    if (was_fresh) *was_fresh = true;
    return true;
  }
  DecryptDumpRaw(raw, dec_out);
  if (was_encrypted) *was_encrypted = true;
  if (was_fresh) *was_fresh = false;
  return true;
}

void EncryptDump(const u8 dec[kDumpSize], u8 enc_out[kDumpSize]) {
  memcpy(enc_out, dec, kDumpSize);
  const bool a0_pop = !AreaIsEmpty(dec, 0x080, kPrimaryBlocks, 7);
  const bool a1_pop = !AreaIsEmpty(dec, 0x240, kPrimaryBlocks, 7);
  const bool a2_pop = !AreaIsEmpty(dec, 0x110, kSecBlocks, 4);
  const bool a3_pop = !AreaIsEmpty(dec, 0x2d0, kSecBlocks, 4);

  for (int b = 8; b < 64; ++b) {
    if (IsSectorTrailer(b)) continue;
    bool must_enc = !IsBlockZero(dec, b * 16);
    if (!must_enc) {
      if (a0_pop && (b == 0x08 || b == 0x09 || b == 0x0a || b == 0x0c || b == 0x0d || b == 0x0e || b == 0x10)) must_enc = true;
      else if (a1_pop && (b == 0x24 || b == 0x25 || b == 0x26 || b == 0x28 || b == 0x29 || b == 0x2a || b == 0x2c)) must_enc = true;
      else if (a2_pop && (b == 0x11 || b == 0x12 || b == 0x14 || b == 0x15)) must_enc = true;
      else if (a3_pop && (b == 0x2d || b == 0x2e || b == 0x30 || b == 0x31)) must_enc = true;
    }
    if (!must_enc) continue;
    u8 key[16], enc[16];
    DeriveBlockKey(enc_out, (u8)b, key);
    AesEncryptBlock(dec + b * 16, key, enc);
    memcpy(enc_out + b * 16, enc, 16);
  }
}

void FixAllCrcs(u8 dec[kDumpSize]) {
  Wr16LE(dec + 0x1e, CalcType0(dec));
  const int p_bases[2] = {0x080, 0x240};
  for (int i = 0; i < 2; ++i) {
    if (!AreaIsEmpty(dec, p_bases[i], kPrimaryBlocks, 7)) {
      Wr16LE(dec + p_bases[i] + 0x0a, CalcType3(dec, p_bases[i]));
      Wr16LE(dec + p_bases[i] + 0x0c, CalcType2(dec, p_bases[i]));
      Wr16LE(dec + p_bases[i] + 0x0e, CalcType1(dec, p_bases[i]));
    }
  }
  const int s_bases[2] = {0x110, 0x2d0};
  for (int i = 0; i < 2; ++i) {
    if (!AreaIsEmpty(dec, s_bases[i], kSecBlocks, 4)) {
      Wr16LE(dec + s_bases[i] + 0x00, CalcType6(dec, s_bases[i]));
    }
  }
}

void ClassifyFigure(const u8 dec[kDumpSize], int category, int game, FigureInfo* out) {
  memset(out, 0, sizeof(*out));
  const u16 cid = Rd16LE(dec + 0x10);
  const u16 vid = Rd16LE(dec + 0x1c);
  out->char_id = cid;
  out->variant_id = vid;
  out->gen = (u8)((vid >> 12) & 0x0F);
  out->is_swap_bottom = (cid >= 1000 && cid <= 1015);
  out->is_swap_top = (cid >= 2000 && cid <= 2015);
  out->is_crystal = (cid >= 680 && cid <= 699) || category == 1 /* kCatCrystal */;
  out->is_imaginators = (cid >= 600 && cid <= 699) || out->gen >= 5 || game == 6;
  out->is_vehicle = (cid >= 3200 && cid <= 3599) || category == 3 /* kCatVehicle */;
  out->has_wow_pow = ((vid >> 11) & 1) != 0;

  // Hard locks: non-Skylander items & Imaginators Creation Crystals
  if (out->is_crystal) {
    out->protection = kProtHardLock;
    out->prot_reason = "CREATION CRYSTAL: Locked to prevent corrupting crystal data";
  } else if (category == 4 /* kCatTrap */ || (cid >= 210 && cid <= 239)) {
    out->protection = kProtHardLock;
    out->prot_reason = "TRAP / VILLAIN: Not a Skylander (read-only diagnostics & backups)";
  } else if (category == 5 /* kCatAdventure */ || category == 6 /* kCatItem */ ||
             (cid >= 200 && cid <= 209) || (cid >= 300 && cid <= 399)) {
    out->protection = kProtHardLock;
    out->prot_reason = "MAGIC ITEM / PACK: Not a Skylander (read-only & backups)";
  } else if (out->is_vehicle) {
    out->protection = kProtSoftWarn;
    out->prot_reason = "VEHICLE: Uses garage upgrades; press START to unlock override";
  } else if (out->is_imaginators) {
    out->protection = kProtSoftWarn;
    out->prot_reason = "IMAGINATORS (GEN 6): Protected; press START to unlock override";
  } else if (out->is_swap_bottom) {
    out->protection = kProtSwapBottom;
    out->prot_reason = "SWAPPER BOTTOM: Gold/XP/Nick/Hat live on Top Half";
  } else {
    out->protection = kProtNone;
    out->prot_reason = "";
  }
}

void ReadStats(const u8 dec[kDumpSize], Stats* out) {
  memset(out, 0, sizeof(*out));
  const int active = PickActiveArea(dec);
  const int base = active == 0 ? 0x080 : 0x240;
  const int active_sec = PickActiveSecArea(dec);
  const int sec_base = active_sec == 2 ? 0x110 : 0x2d0;

  out->active_area = active;
  out->active_sec_area = active_sec;
  out->seq0 = dec[0x089];
  out->seq1 = dec[0x249];
  out->xp_ssa = Rd24LE(dec + base + 0x00);
  out->gold = Rd16LE(dec + base + 0x03);
  out->playtime = Rd32LE(dec + base + 0x05);
  out->upgrades = Rd16LE(dec + base + 0x10);
  out->platform = dec[base + 0x13];
  out->hat_ssa = (u8)(Rd16LE(dec + base + 0x14) & 0xFF);

  int nlen = 0;
  for (int i = 0; i < kNickMax; ++i) {
    const int off = i < 8 ? (base + 0x20 + i * 2) : (base + 0x40 + (i - 8) * 2);
    const u16 ch = Rd16LE(dec + off);
    if (ch == 0) break;
    out->nick[nlen++] = (ch >= 0x20 && ch < 0x7F) ? (char)ch : '?';
  }
  out->nick[nlen] = 0;

  out->heroics = Rd32LE(dec + base + 0x56);
  out->hero_points = Rd16LE(dec + base + 0x5a);

  out->sec_empty = AreaIsEmpty(dec, sec_base, kSecBlocks, 4);
  out->xp_giants = out->sec_empty ? 0 : (u32)Rd16LE(dec + sec_base + 0x03);
  out->hat_giants = out->sec_empty ? 0 : dec[sec_base + 0x05];
  out->extra_upgrades = out->sec_empty ? 0 : (u8)(dec[sec_base + 0x06] & 0x0F);
  out->xp_swap = out->sec_empty ? 0 : Rd32LE(dec + sec_base + 0x08);
  out->hat_swap = out->sec_empty ? 0 : dec[sec_base + 0x0c];
  out->hat_sc = out->sec_empty ? 0 : dec[sec_base + 0x0e];
  out->giants_heroics = out->sec_empty ? 0 : (Rd24LE(dec + sec_base + 0x14) & 0x03FFFFu);

  if (out->hat_sc > 0) out->hat_id = (u16)(out->hat_sc + 256);
  else if (out->hat_swap > 0) out->hat_id = out->hat_swap;
  else if (out->hat_giants > 0) out->hat_id = out->hat_giants;
  else out->hat_id = out->hat_ssa;

  out->total_xp = out->xp_ssa + out->xp_giants + out->xp_swap;
  out->level = XpToLevel(out->total_xp);
}

void ApplyStats(u8 dec[kDumpSize], const Stats& st, bool safe_mode) {
  const int active = PickActiveArea(dec);
  const int src_base = active == 0 ? 0x080 : 0x240;
  u8 next_seq = (u8)((dec[src_base + 0x09] + 1) & 0xFF);
  if (next_seq == 0) next_seq = 1;

  const int block_offs[7] = {0x00, 0x10, 0x20, 0x40, 0x50, 0x60, 0x80};
  const int bases[2] = {0x080, 0x240};
  for (int bi = 0; bi < 2; ++bi) {
    if (bases[bi] != src_base) {
      for (int k = 0; k < 7; ++k) {
        memcpy(dec + bases[bi] + block_offs[k], dec + src_base + block_offs[k], 16);
      }
    }
  }

  const u32 xp_ssa = st.xp_ssa > 33000u ? 33000u : st.xp_ssa;
  const u32 xp_giants = safe_mode ? 0u : (st.xp_giants > 63500u ? 63500u : st.xp_giants);
  const u32 xp_swap = safe_mode ? 0u : (st.xp_swap > 101000u ? 101000u : st.xp_swap);
  const u16 gold = st.gold;
  const u16 prev_upg = Rd16LE(dec + src_base + 0x10);
  const u16 upgrades = (u16)((st.upgrades & 0x03FFu) | (prev_upg & 0xFC00u));
  const u8 extra_upg = safe_mode ? 0u : (u8)(st.extra_upgrades & 0x0Fu);
  const u16 hero_pts = st.hero_points > 100u ? 100u : st.hero_points;

  u8 hat_ssa = 0, hat_giants = 0, hat_swap = 0, hat_sc = 0;
  if (st.hat_id >= 1 && st.hat_id <= 45) hat_ssa = (u8)st.hat_id;
  else if (!safe_mode && st.hat_id >= 46 && st.hat_id <= 96) hat_giants = (u8)st.hat_id;
  else if (!safe_mode && st.hat_id >= 97 && st.hat_id <= 253) hat_swap = (u8)st.hat_id;
  else if (!safe_mode && st.hat_id >= 260 && st.hat_id <= 280) hat_sc = (u8)(st.hat_id - 256);

  for (int ai = 0; ai < 2; ++ai) {
    const int base = bases[ai];
    Wr24LE(dec + base + 0x00, xp_ssa);
    Wr16LE(dec + base + 0x03, gold);
    Wr32LE(dec + base + 0x05, st.playtime);
    dec[base + 0x09] = (u8)((next_seq + ai) & 0xFF);
    Wr16LE(dec + base + 0x10, upgrades);
    if (dec[base + 0x13] == 0) dec[base + 0x13] = 0x02;  // Xbox 360 platform bit
    Wr16LE(dec + base + 0x14, hat_ssa);
    if (!safe_mode) dec[base + 0x16] |= 0x01;
    else dec[base + 0x16] &= 0xFE;

    memset(dec + base + 0x20, 0, 16);
    memset(dec + base + 0x40, 0, 16);
    for (int c = 0; c < kNickMax && st.nick[c]; ++c) {
      const int off = c < 8 ? (base + 0x20 + c * 2) : (base + 0x40 + (c - 8) * 2);
      Wr16LE(dec + off, (u16)(u8)st.nick[c]);
    }
    Wr32LE(dec + base + 0x56, st.heroics);
    Wr16LE(dec + base + 0x5a, hero_pts);

    Wr16LE(dec + base + 0x0a, CalcType3(dec, base));
    Wr16LE(dec + base + 0x0c, CalcType2(dec, base));
    Wr16LE(dec + base + 0x0e, CalcType1(dec, base));
  }

  if (!safe_mode) {
    const int active_sec = PickActiveSecArea(dec);
    const int src_sec = active_sec == 2 ? 0x110 : 0x2d0;
    u8 sec_seq = (u8)((dec[src_sec + 0x02] + 1) & 0xFF);
    if (sec_seq == 0) sec_seq = 1;
    const int sec_offs[4] = {0x00, 0x10, 0x30, 0x40};
    const int sec_bases[2] = {0x110, 0x2d0};
    for (int sbi = 0; sbi < 2; ++sbi) {
      const int sd = sec_bases[sbi];
      if (sd != src_sec) {
        for (int sk = 0; sk < 4; ++sk) {
          memcpy(dec + sd + sec_offs[sk], dec + src_sec + sec_offs[sk], 16);
        }
      }
      dec[sd + 0x02] = (u8)((sec_seq + sbi) & 0xFF);
      Wr16LE(dec + sd + 0x03, (u16)xp_giants);
      dec[sd + 0x05] = hat_giants;
      dec[sd + 0x06] = (u8)((dec[sd + 0x06] & 0xF0u) | extra_upg);
      Wr32LE(dec + sd + 0x08, xp_swap);
      dec[sd + 0x0c] = hat_swap;
      dec[sd + 0x0e] = hat_sc;
      const u32 prev_gh = Rd24LE(dec + sd + 0x14);
      Wr24LE(dec + sd + 0x14, (prev_gh & 0xFC0000u) | (st.giants_heroics & 0x03FFFFu));
      Wr16LE(dec + sd + 0x00, CalcType6(dec, sd));
    }
  }
}

void AutoMax(u8 dec[kDumpSize], bool path_b, bool safe_mode, const FigureInfo& info) {
  Stats st;
  ReadStats(dec, &st);
  const bool is_swap = info.is_swap_top || info.is_swap_bottom;
  const u16 path_bits = path_b ? 0x0003u : 0x0001u;
  st.gold = 65000;
  st.xp_ssa = 33000;
  st.xp_giants = safe_mode ? 0 : 63500;
  st.xp_swap = safe_mode ? 0 : 101000;
  st.hero_points = 100;
  st.upgrades = is_swap ? (u16)(path_bits | 0x001Cu | 0x0060u | 0x0080u)
                        : (u16)(path_bits | 0x003Cu | 0x01C0u | 0x0200u);
  st.extra_upgrades = (safe_mode || is_swap) ? 0u : 0x0Fu;
  st.heroics = 0xFFFFFFFFu;
  st.giants_heroics = safe_mode ? 0u : 0x03FFFFu;
  ApplyStats(dec, st, safe_mode);
}

void ResetFigure(u8 dec[kDumpSize]) {
  for (int b = 8; b < 64; ++b) {
    if (IsSectorTrailer(b)) continue;
    memset(dec + b * 16, 0, 16);
  }
  Wr16LE(dec + 0x1e, CalcType0(dec));
}

int XpToLevel(u32 total_xp) {
  int lv = 1;
  for (int i = 0; i < 20; ++i) {
    if (total_xp >= kLevelXp[i]) lv = i + 1;
  }
  return lv;
}

u32 LevelToXp(int level) {
  if (level < 1) level = 1;
  if (level > 20) level = 20;
  return kLevelXp[level - 1];
}

int HatPresetCount() { return (int)(sizeof(kHats) / sizeof(kHats[0])); }

u16 HatPresetId(int index) {
  if (index < 0 || index >= HatPresetCount()) return 0;
  return kHats[index].id;
}

const char* HatPresetName(int index) {
  if (index < 0 || index >= HatPresetCount()) return "None";
  return kHats[index].name;
}

const char* FindHatName(u16 hat_id) {
  for (int i = 0; i < HatPresetCount(); ++i) {
    if (kHats[i].id == hat_id) return kHats[i].name;
  }
  return "Custom Hat";
}

int FindHatPresetIndex(u16 hat_id) {
  for (int i = 0; i < HatPresetCount(); ++i) {
    if (kHats[i].id == hat_id) return i;
  }
  return 0;
}

}  // namespace skyed
