"""Exercise the candidate patch's C helpers against regulator boundary mocks.

This verifies vote/rollback/order semantics, not real kernel locking or PMIC I/O.
The two complete patched kernel objects are also built separately on ARM64.
"""
from pathlib import Path
import subprocess
import tempfile
import unittest

PATCH = Path(__file__).resolve().parents[2] / 'patches/linux/0001-rockchip-opp-coalesce-shared-regulator-votes.patch'


def function(text, signature):
    start = text.index(signature)
    opening = text.index('{', start)
    depth = 1
    end = opening + 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[start:end]


PREFIX = r'''
#include <assert.h>
#include <stdbool.h>
#include <errno.h>
#include <stddef.h>
#define PM_SUSPEND_ON 0
#define REGULATOR_CHANGE_VOLTAGE 1
struct regulator_voltage { int min_uV, max_uV; };
struct regulator;
struct regulator_dev {
    bool adjustable;
    int low, high, current, failure, locks, unlocks, balances;
    struct regulator *consumers[3];
};
struct regulator { struct regulator_dev *rdev; struct regulator_voltage voltage[1]; int id; };
struct ww_acquire_ctx { int unused; };
static void regulator_lock_dependent(struct regulator_dev *r, struct ww_acquire_ctx *c) {
    (void)c; r->locks++;
}
static void regulator_unlock_dependent(struct regulator_dev *r, struct ww_acquire_ctx *c) {
    (void)c; r->unlocks++;
}
static bool regulator_ops_is_valid(struct regulator_dev *r, int op) { (void)op; return r->adjustable; }
static int regulator_check_voltage(struct regulator_dev *r, int *low, int *high) {
    if (*low < r->low) *low = r->low;
    if (*high > r->high) *high = r->high;
    return *low > *high ? -EINVAL : 0;
}
/* Model the existing helper's same-request no-op, aggregation of every
 * consumer, and restoration on validation/driver error. */
static int regulator_set_voltage_unlocked(struct regulator *c, int low, int high, int state) {
    (void)state;
    struct regulator_dev *r = c->rdev;
    struct regulator_voltage old = c->voltage[0];
    if (old.min_uV == low && old.max_uV == high) return 0;
    if (!r->adjustable && low <= r->current && r->current <= high) {
        c->voltage[0] = (struct regulator_voltage){low, high}; return 0;
    }
    int ret = regulator_check_voltage(r, &low, &high);
    if (ret) return ret;
    c->voltage[0] = (struct regulator_voltage){low, high};
    r->balances++;
    for (int i = 0; i < 3; i++) {
        struct regulator *other = r->consumers[i];
        if (!other) continue;
        if (other->voltage[0].min_uV > low) low = other->voltage[0].min_uV;
        if (other->voltage[0].max_uV < high) high = other->voltage[0].max_uV;
    }
    ret = low > high ? -EINVAL : r->failure;
    if (ret) c->voltage[0] = old;
    else r->current = low;
    return ret;
}
static int regulator_set_voltage(struct regulator *c, int low, int high) {
    struct ww_acquire_ctx ctx;
    regulator_lock_dependent(c->rdev, &ctx);
    int ret = regulator_set_voltage_unlocked(c, low, high, 0);
    regulator_unlock_dependent(c->rdev, &ctx);
    return ret;
}
struct device { int unused; };
struct dev_pm_opp_supply { unsigned long u_volt_min, u_volt, u_volt_max; };
static int order[8], norder;
static int regulator_is_equal(struct regulator *a, struct regulator *b) { return a->rdev == b->rdev; }
static int rockchip_opp_set_volt(struct device *d, struct regulator *c,
                                struct dev_pm_opp_supply *s, char *name) {
    (void)d; (void)name; order[norder++] = c->id;
    int ret = regulator_set_voltage(c, s->u_volt, s->u_volt_max);
    return ret ? regulator_set_voltage(c, s->u_volt_min, s->u_volt_max) : 0;
}
'''

SUFFIX = r'''
static void scenario(int which) {
    struct regulator_dev r = {.adjustable=true, .low=600, .high=1000, .current=675};
    struct regulator_dev other = r;
    struct regulator a = {&r, {{675, 950}}, 0}, b = {&r, {{675, 950}}, 1};
    struct regulator hold = {&r, {{925, 950}}, 2};
    r.consumers[0] = &a; r.consumers[1] = &b;
    int ret;
    switch (which) {
    case 0: /* retain an independent voltage floor */
        r.consumers[2] = &hold;
        ret = regulator_set_voltage_pair(&a, &b, 700, 950);
        assert(!ret && r.current == 925 && r.balances == 1);
        assert(a.voltage[0].min_uV == 700 && b.voltage[0].min_uV == 700);
        assert(hold.voltage[0].min_uV == 925); break;
    case 1: /* unchanged first handle must not suppress second's update */
        a.voltage[0].min_uV = 925;
        ret = regulator_set_voltage_pair(&a, &b, 925, 950);
        assert(!ret && r.current == 925 && r.balances == 1);
        assert(b.voltage[0].min_uV == 925); break;
    case 2: /* both unchanged: no balance */
        assert(!regulator_set_voltage_pair(&a, &b, 675, 950));
        assert(r.balances == 0); break;
    case 3: /* an unrelated upper bound rejects both proposed votes */
        hold.voltage[0] = (struct regulator_voltage){600, 800};
        r.consumers[2] = &hold;
        assert(regulator_set_voltage_pair(&a, &b, 925, 950) == -EINVAL);
        assert(a.voltage[0].min_uV == 675 && b.voltage[0].min_uV == 675); break;
    case 4: /* provider failure restores both ranges */
        r.failure = -EIO;
        assert(regulator_set_voltage_pair(&a, &b, 925, 940) == -EIO);
        assert(a.voltage[0].min_uV == 675 && b.voltage[0].min_uV == 675);
        assert(a.voltage[0].max_uV == 950 && b.voltage[0].max_uV == 950); break;
    case 5: /* distinct providers cannot use the batch API */
        b.rdev = &other;
        assert(regulator_set_voltage_pair(&a, &b, 925, 950) == -EINVAL);
        assert(r.locks == 0); break;
    case 6:
        assert(regulator_set_voltage_pair(&a, &b, 960, 950) == -EINVAL);
        assert(regulator_set_voltage_pair(&a, &b, 1100, 1200) == -EINVAL);
        assert(a.voltage[0].min_uV == 675 && b.voltage[0].min_uV == 675); break;
    case 7:
        assert(!regulator_set_voltage_pair(&a, &a, 925, 950));
        assert(a.voltage[0].min_uV == 925 && b.voltage[0].min_uV == 675);
        assert(r.balances == 1); break;
    case 8: /* board constraints clamp both votes identically */
        assert(!regulator_set_voltage_pair(&a, &b, 500, 1200));
        assert(a.voltage[0].min_uV == 600 && b.voltage[0].min_uV == 600);
        assert(a.voltage[0].max_uV == 1000 && b.voltage[0].max_uV == 1000); break;
    default: {
        struct regulator *regs[] = {&a, &b};
        struct dev_pm_opp_supply supplies[] = {{700, 925, 950}, {700, 925, 950}};
        struct device dev = {0};
        norder = 0;
        if (which == 9) {
            assert(!rockchip_opp_set_voltages(&dev, regs, supplies, 2, true));
            assert(norder == 0 && r.balances == 1);
        } else if (which == 10) { /* retry the minimum if preferred target conflicts */
            hold.voltage[0] = (struct regulator_voltage){600, 800}; r.consumers[2] = &hold;
            assert(!rockchip_opp_set_voltages(&dev, regs, supplies, 2, true));
            assert(norder == 0 && r.current == 700 && r.balances == 2);
        } else if (which == 11) { /* fixed providers retain individual semantics */
            r.adjustable = false; r.current = 925;
            assert(!rockchip_opp_set_voltages(&dev, regs, supplies, 2, true));
            assert(norder == 2 && order[0] == 1 && order[1] == 0);
        } else {
            bool up = which == 12;
            if (which < 14) b.rdev = &other;
            else supplies[1].u_volt = 800; /* same rail, different constraints */
            assert(!rockchip_opp_set_voltages(&dev, regs, supplies, 2, up));
            assert(norder == 2 && order[0] == (up ? 1 : 0) && order[1] == (up ? 0 : 1));
        }
    }
    }
    assert(r.locks == r.unlocks);
}
int main(void) { for (int i = 0; i < 15; i++) scenario(i); return 0; }
'''


class SharedRegulatorTests(unittest.TestCase):
    def test_actual_patch_helpers(self):
        added = '\n'.join(line[1:] for line in PATCH.read_text().splitlines()
                          if line.startswith('+') and not line.startswith('+++'))
        source = PREFIX + function(added, 'int regulator_set_voltage_pair(')
        source += function(added, 'static int rockchip_opp_set_voltages(') + SUFFIX
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            (p/'test.c').write_text(source)
            subprocess.run(['cc', '-O2', '-Wall', '-Wextra', '-Werror',
                            '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                            str(p/'test.c'), '-o', str(p/'test')], check=True)
            subprocess.run([str(p/'test')], check=True)


if __name__ == '__main__':
    unittest.main()
