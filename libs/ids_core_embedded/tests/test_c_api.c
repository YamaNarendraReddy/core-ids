/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 Yama Narendra Reddy */

#include "kore-ids.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                                           \
    do {                                                                                      \
        if (!(cond)) {                                                                        \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            return 1;                                                                         \
        }                                                                                     \
    } while (0)

static kore_ids_ctx_t g_ctx;

int main(void) {
    kore_ids_config_t cfg;
    kore_ids_config_init(&cfg);
    cfg.max_linear_vel_mps = 1.0F;
    cfg.dos_rate_hz = 100U;
    cfg.require_heartbeat = false;

    CHECK(kore_ids_sizeof_ctx() >= kore_ids_sizeof_engine());
    CHECK(kore_ids_init(&g_ctx, &cfg, 1U, 0x0021U));
    kore_ids_load_default_can_rules(&g_ctx);
    kore_ids_arm(&g_ctx, 1000ULL);

    CHECK(kore_ids_state(&g_ctx) == KORE_IDS_STATE_MONITORING);
    CHECK(kore_ids_sto_allow(&g_ctx));
    CHECK(!kore_ids_intrusion_active(&g_ctx));

    /* Nominal 50 Hz drive + matching odom + IMU keeps D2 buzzer off */
    for (uint64_t step = 0ULL; step < 5ULL; ++step) {
        const uint64_t t = 10000ULL + (step * 20000ULL);
        kore_ids_drive(&g_ctx, 0.45F, 0.0F, t);
        kore_ids_odom(&g_ctx, 0.45F, 0.0F, t);
        kore_ids_imu(&g_ctx, 0.0F, 0.0F, 0.0F, t);
        kore_ids_tick(&g_ctx, t);
    }
    CHECK(!kore_ids_intrusion_active(&g_ctx));
    CHECK(kore_ids_sto_allow(&g_ctx));

    float out_vx = 0.0F;
    float out_wz = 0.0F;
    CHECK(kore_ids_filter_drive(&g_ctx, 0.5F, 0.1F, &out_vx, &out_wz));
    CHECK(out_vx > 0.4F);
    CHECK(out_wz > 0.05F);

    /* Rogue bounds velocity command triggers SAFE_STOP and intrusion alert */
    kore_ids_drive(&g_ctx, 3.5F, 0.0F, 150000ULL);
    CHECK(kore_ids_state(&g_ctx) == KORE_IDS_STATE_SAFE_STOP);
    CHECK(kore_ids_intrusion_active(&g_ctx));
    CHECK(!kore_ids_sto_allow(&g_ctx));
    CHECK(kore_ids_last_attack(&g_ctx) == KORE_IDS_ATTACK_ROGUE_BOUNDS);
    CHECK(kore_ids_alert_count(&g_ctx) >= 1ULL);

    CHECK(!kore_ids_filter_drive(&g_ctx, 0.5F, 0.0F, &out_vx, &out_wz));
    CHECK(out_vx == 0.0F && out_wz == 0.0F);

    char audit_line[384];
    CHECK(kore_ids_pop_audit_line(&g_ctx, audit_line, sizeof(audit_line)));
    CHECK(strstr(audit_line, "ROGUE_BOUNDS") != NULL);

    /* Authorized rearm restores MONITORING after cooldown */
    CHECK(kore_ids_rearm(&g_ctx, 1000000ULL, true));
    CHECK(!kore_ids_intrusion_active(&g_ctx));
    CHECK(kore_ids_sto_allow(&g_ctx));

    /* Unauthorized CAN arbitration ID triggers intrusion as well */
    const uint8_t payload[8] = {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U};
    kore_ids_can_frame(&g_ctx, 0x7FFU, payload, 8U, false, false, 1020000ULL);
    CHECK(kore_ids_intrusion_active(&g_ctx));
    CHECK(kore_ids_last_attack(&g_ctx) == KORE_IDS_ATTACK_CAN_UNAUTHORIZED_ID);

    kore_ids_snapshot_t snap;
    kore_ids_snapshot(&g_ctx, 1025000ULL, &snap);
    CHECK(snap.intrusion_active);
    CHECK(snap.total_alerts >= 2ULL);
    CHECK(strcmp(kore_ids_state_name(snap.state), "SAFE_STOP") == 0);
    CHECK(strcmp(kore_ids_attack_name(snap.last_attack), "CAN_UNAUTH_ID") == 0);

    printf("test_c_api PASSED (engine=%zu B, ctx=%zu B)\n",
           kore_ids_sizeof_engine(),
           kore_ids_sizeof_ctx());
    return 0;
}
