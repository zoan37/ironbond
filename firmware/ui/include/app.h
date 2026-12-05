// Dev-board app: a status / bring-up screen plus clear-signing UI mockups.
// Portable; a port calls app_init() once and app_tick() every few ms.
#pragma once

void app_init(void);  // also runs the wallet power-on self-test
int app_selftest_result(void);  // 0 = pass
void app_tick(void);
void app_clear_ram(void);  // wipe cached wallet addresses & demo state on lock/fault
