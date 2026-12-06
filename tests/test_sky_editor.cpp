// Host unit tests for src/core/sky_editor.cpp (verifies MD5, AES-128-ECB, CRC-16,
// Activision 86-byte KDF, Level 20 XP, Hat routing, Extra Upgrades, Protections, and round-trips).
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../src/core/sky_editor.h"

static void MakeVirginDump(skyed::u8 out[skyed::kDumpSize], skyed::u16 char_id, skyed::u16 var_id) {
  memset(out, 0, skyed::kDumpSize);
  out[0] = 0x8c; out[1] = 0xa0; out[2] = 0x80; out[3] = 0xa6;
  out[4] = (skyed::u8)(out[0] ^ out[1] ^ out[2] ^ out[3]);
  out[5] = 0x81; out[6] = 0x01; out[7] = 0x0f;
  out[0x10] = (skyed::u8)(char_id & 0xFF);
  out[0x11] = (skyed::u8)((char_id >> 8) & 0xFF);
  out[0x1c] = (skyed::u8)(var_id & 0xFF);
  out[0x1d] = (skyed::u8)((var_id >> 8) & 0xFF);
  skyed::u16 t0 = skyed::Crc16(out, 0x1e);
  out[0x1e] = (skyed::u8)(t0 & 0xFF);
  out[0x1f] = (skyed::u8)((t0 >> 8) & 0xFF);
  static const skyed::u8 kTr0[4] = {0x0F, 0x0F, 0x0F, 0x69};
  static const skyed::u8 kTrN[4] = {0x7F, 0x0F, 0x08, 0x69};
  memcpy(out + 0x36, kTr0, 4);
  for (int s = 1; s < 16; ++s) memcpy(out + s * 64 + 0x36, kTrN, 4);
}

int main() {
  using namespace skyed;

  // 1. RFC 1321 MD5("abc")
  u8 md5_out[16];
  Md5((const u8*)"abc", 3, md5_out);
  const u8 md5_exp[16] = {0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
                          0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72};
  assert(memcmp(md5_out, md5_exp, 16) == 0);
  printf("md5\n");

  // 2. FIPS-197 AES-128-ECB Appendix C.1
  const u8 key[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                      0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
  const u8 pt[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                     0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
  const u8 ct_exp[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
                         0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
  u8 ct[16], dec_blk[16];
  AesEncryptBlock(pt, key, ct);
  assert(memcmp(ct, ct_exp, 16) == 0);
  AesDecryptBlock(ct, key, dec_blk);
  assert(memcmp(dec_blk, pt, 16) == 0);
  printf("aes-128-ecb\n");

  // 3. CRC-16/CCITT-FALSE ("123456789" -> 0x29B1)
  assert(Crc16((const u8*)"123456789", 9) == 0x29B1u);
  printf("crc-16\n");

  // 4. Virgin figure -> Auto-Max -> Encrypt -> Decrypt -> Check CRCs & Stats
  u8 raw[kDumpSize], dec[kDumpSize], enc[kDumpSize], dec2[kDumpSize];
  MakeVirginDump(raw, 416, 0x0000);  // Legendary Spyro
  bool was_enc = false, was_fresh = false;
  DetectAndDecrypt(raw, dec, &was_enc, &was_fresh);
  assert(was_enc && was_fresh);

  FigureInfo info;
  ClassifyFigure(dec, 2 /* kCatSkylander */, 1, &info);
  assert(info.protection == kProtNone);

  AutoMax(dec, false, false, info);
  AllCrcs crcs;
  CheckAllCrcs(dec, &crcs);
  assert(crcs.t0.ok && crcs.a0.t1.ok && crcs.a0.t2.ok && crcs.a0.t3.ok);
  assert(crcs.a1.t1.ok && crcs.a1.t2.ok && crcs.a1.t3.ok);
  assert(crcs.a2.t6.ok && crcs.a3.t6.ok);

  EncryptDump(dec, enc);
  int sum0a = 0;
  for (int i = 0; i < 16; ++i) sum0a += enc[0x0A * 16 + i];
  assert(sum0a > 0);

  DetectAndDecrypt(enc, dec2, &was_enc, &was_fresh);
  assert(was_enc && !was_fresh);
  Stats st;
  ReadStats(dec2, &st);
  assert(st.gold == 65000);
  assert(st.xp_ssa == 33000 && st.xp_giants == 63500 && st.xp_swap == 101000);
  assert(st.total_xp == 197500 && st.level == 20);
  assert(st.hat_id == 0 && st.hat_ssa == 0 && st.hat_giants == 0 && st.hat_swap == 0 && st.hat_sc == 0);
  assert(st.upgrades == 0x03FD && st.extra_upgrades == 0x0F);
  assert(st.heroics == 0xFFFFFFFFu && st.giants_heroics == 0x03FFFFu);
  assert(dec2[0x080 + 0x16] & 0x01);
  printf("auto-max + round-trip\n");

  // 5. Protections check
  FigureInfo p_crys, p_trap, p_item, p_veh, p_sensei, p_bot;
  ClassifyFigure(dec, 1 /* kCatCrystal */, 6, &p_crys);
  assert(p_crys.protection == kProtHardLock);
  ClassifyFigure(dec, 4 /* kCatTrap */, 4, &p_trap);
  assert(p_trap.protection == kProtHardLock);
  ClassifyFigure(dec, 6 /* kCatItem */, 1, &p_item);
  assert(p_item.protection == kProtHardLock);
  ClassifyFigure(dec, 3 /* kCatVehicle */, 5, &p_veh);
  assert(p_veh.protection == kProtSoftWarn);
  ClassifyFigure(dec, 0 /* kCatGimmick */, 6, &p_sensei);
  assert(p_sensei.protection == kProtSoftWarn);

  u8 bot_dump[kDumpSize];
  MakeVirginDump(bot_dump, 1004, 0x2000);
  ClassifyFigure(bot_dump, 0, 3, &p_bot);
  assert(p_bot.protection == kProtSwapBottom);
  printf("protections\n");

  printf("all sky_editor tests passed\n");
  return 0;
}
