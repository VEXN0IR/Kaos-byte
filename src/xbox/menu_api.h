// SkyPortal360 - what the figure menus (pop-up and drawn) need from the plugin. Implemented in
// main.cpp; called from the worker thread only.
#pragma once

namespace menu {

struct View {
  int pos;            // browse position, 0-based
  int count;          // figures that can be browsed
  int id;             // library id of the figure at `pos`, -1 when there are none
  const char* name;   // its display name ("" when none)
  int element;        // elements::Element
  int game;           // 1 Spyro's Adventure ... 6 Imaginators, 0 unknown
  char series[40];    // "Series 2", "Legendary", "Trap Master", ... or ""
  char group[96];     // the folder it is in, for the menu ("Giants / LightCores")
  char image[260];    // full path of its picture, "" when there is none
  bool on_portal;
  int portal_count;   // figures on the portal
  char portal_names[160];  // "Spyro, Bash" (truncated)
  bool picks_available;   // the game has "My Picks" (R3 switches lists)
  bool picks_mode;        // showing My Picks
  char next_list[24];     // what R3 shows next ("MY PICKS", "GIANTS", "ALL"), "" = nothing else
  char remote[32];        // the phone remote's address ("192.168.1.23"), "" while it's off
  char nickname[24];      // the nickname given to this figure ("" when none)
  // The nickname keyboard (START on a figure), while it's up:
  bool kb_open;
  char kb_text[24];       // what's typed so far
  int kb_row, kb_col;     // the key picked (keyboard.h)
  bool kb_caps;
  bool start_hint;        // START gives the figure a nickname (the drawn menu)
  bool edit_hint;         // L3 opens the on-TV Skylanders Save Editor

  // On-TV Skylanders Save Editor (L3 on a figure), while it's up:
  struct EditorView {
    bool open;
    int tab;               // 0 = STATS, 1 = UPGRADES, 2 = BACKUPS & TOOLS
    int row;               // highlighted item in the active tab
    bool dirty;            // unsaved edits pending
    int protection;        // 0=none, 1=swap_bottom, 2=soft_warn, 3=hard_lock
    bool unlocked;         // user unlocked soft_warn override
    char prot_reason[80];
    char status_msg[80];
    bool status_bad;
    bool is_swapper;
    bool safe_mode;
    unsigned short char_id;
    unsigned short variant_id;
    int crc_t0, crc_a0, crc_a1, crc_a2, crc_a3;  // 0=EMPTY, 1=PASS, -1=FAIL
    int gold, level, total_xp, xp_ssa, xp_giants, xp_swap, hero_points, playtime_hrs;
    int hat_id;
    char hat_name[32];
    char in_game_nick[16];
    int path;              // 0=None, 1=Path A, 2=Path B
    unsigned short upgrades;
    unsigned char extra_upgrades;
    int ssa_heroics_count;
    bool giants_heroics_all;
    int backup_count;
    int backup_slot[6];
    char backup_label[6][64];
  } ed;
};

enum Action { kAdd, kSwap, kRemove, kClear };

int Pos();
void SetPos(int pos);                 // wraps around
void GetView(int pos, View* out);     // pos wraps around
void Do(Action action, bool toast);   // acts on the figure at Pos()

// Game names for display, 1-6 ("" otherwise).
const char* GameName(int game);

}  // namespace menu
