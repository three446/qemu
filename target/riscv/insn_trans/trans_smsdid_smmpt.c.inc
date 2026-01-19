/*
 * RISC-V translation routines for the Smsdid/smmpt extension.
 *
 * Copyright (c) 2025 Shandong University, School of Cyber Science and Technology.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2 or later, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#define REQUIRE_SMSDID(ctx) do {          \
    if (!ctx->cfg_ptr->ext_smsdid) {      \
        return false;                     \
    }                                     \
} while (0)

static bool trans_mfence_mcpa(DisasContext *ctx, arg_sfence_vma *a)
{
#ifndef CONFIG_USER_ONLY
    if (ctx->priv != PRV_M) {
        return false;
    }
    REQUIRE_SMSDID(ctx);
    decode_save_opc(ctx);
    gen_helper_mpt_cache_flush(tcg_env);
    return true;
#endif
    return false;
}