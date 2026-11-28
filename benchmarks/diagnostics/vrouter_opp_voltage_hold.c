// SPDX-License-Identifier: GPL-2.0
/* Temporary RK3588 A55 voltage hold for DVFS diagnostics; never installed at boot.
 * Vote for the voltage of the live 1.8 GHz OPP. Do not modify OPP tables, PMIC
 * registers, or the CPU/memory consumers' own requests. Unload to remove vote.
 */
#include <linux/cpu.h>
#include <linux/err.h>
#include <linux/limits.h>
#include <linux/module.h>
#include <linux/pm_opp.h>
#include <linux/regulator/consumer.h>

static struct regulator *held;

static int __init voltage_hold_init(void)
{
    struct device *cpu = get_cpu_device(0);
    struct dev_pm_opp *opp;
    unsigned long uv;
    int err;

    if (!cpu)
        return -ENODEV;
    opp = dev_pm_opp_find_freq_exact(cpu, 1800000000UL, true);
    if (IS_ERR(opp))
        return PTR_ERR(opp);
    uv = dev_pm_opp_get_voltage(opp);
    dev_pm_opp_put(opp);
    /* This diagnostic was validated against the live 675--950 mV A55 OPP
     * ranges. Refuse a different voltage bin instead of guessing its limits.
     */
    if (uv != 925000)
        return -EINVAL;
    held = regulator_get(NULL, "vdd_cpu_lit_s0");
    if (IS_ERR(held))
        return PTR_ERR(held);
    err = regulator_set_voltage(held, uv, uv);
    if (err) {
        regulator_put(held);
        return err;
    }
    pr_info("vrouter_opp_voltage_hold: A55 OPP voltage vote %lu uV\n", uv);
    return 0;
}

static void __exit voltage_hold_exit(void)
{
    int err;

    /* Relax only our own vote. Framework aggregation preserves the live
     * CPU/memory OPP requests while rebalancing; no raw voltage restoration.
     */
    err = regulator_set_voltage(held, 0, INT_MAX);
    if (err)
        pr_warn("vrouter_opp_voltage_hold: relax vote failed: %d\n", err);
    regulator_put(held);
    pr_info("vrouter_opp_voltage_hold: voltage vote removed\n");
}

module_init(voltage_hold_init);
module_exit(voltage_hold_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Temporary RK3588 A55 live-OPP voltage hold for DVFS experiments");
