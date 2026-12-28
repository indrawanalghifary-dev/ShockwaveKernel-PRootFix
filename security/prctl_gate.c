// SPDX-License-Identifier: GPL-2.0
/*
 * Isolation Build A: CONFIG_SECURITY_SCOPED_CRED_GATE=y is enabled, but no
 * LSM hook or initcall is registered. Used to determine whether the config
 * option / build alone or the hook code causes the bootloop.
 */
