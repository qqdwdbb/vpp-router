/* Compile the real hn_intr.c with deterministic UIO/EAL callback scheduling.
 * Needs DPDK headers/libraries; does not use hardware, root, EAL or hugepages.
 */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/eventfd.h>
#include <rte_ethdev.h>
#include <rte_bus_vmbus.h>
#include <rte_interrupts.h>
#include <rte_ring.h>
#include <rte_eal.h>

static enum rte_proc_type_t process_type = RTE_PROC_PRIMARY;
static enum rte_proc_type_t fake_process_type(void) { return process_type; }

static ssize_t fake_write(int, const void *, size_t);
static ssize_t fake_read(int, void *, size_t);
static int fake_fcntl(int, int, ...);
static int fake_register(const struct rte_intr_handle *, rte_intr_callback_fn, void *);
static int fake_unregister(const struct rte_intr_handle *, rte_intr_callback_fn, void *);
static bool fake_empty(const struct vmbus_channel *);
static int fake_eventfd(unsigned, int);

#define write fake_write
#define read fake_read
#define fcntl fake_fcntl
#define eventfd fake_eventfd
#define rte_intr_callback_register fake_register
#define rte_intr_callback_unregister_sync fake_unregister
#define rte_vmbus_chan_rx_empty fake_empty
#define rte_eal_process_type fake_process_type
#include "hn_intr.c"
#undef write
#undef read
#undef fcntl
#undef eventfd
#undef rte_intr_callback_register
#undef rte_intr_callback_unregister_sync
#undef rte_vmbus_chan_rx_empty
#undef rte_eal_process_type

int hn_logtype_driver;
static struct hn_data hv;
static struct hn_rx_queue rxq;
static struct rte_vmbus_device bus;
static struct rte_eth_dev dev;
static struct rte_eth_dev_data data;
static struct rte_ring *ring;
static rte_intr_callback_fn callback;
static void *callback_arg;
static bool hardware_empty, uio_pending, unmasked;
static bool inject_at_unmask, transfer_at_check, fail_control, fail_register;
static int last_eventfd;

static int fake_eventfd(unsigned value, int flags)
{
	last_eventfd = eventfd(value, flags);
	return last_eventfd;
}

static int fd_count(void)
{
	DIR *d = opendir("/proc/self/fd");
	assert(d);
	int n = 0;
	while (readdir(d))
		n++;
	closedir(d);
	return n;
}

static ssize_t
fake_write(int fd, const void *p, size_t n)
{
	if (fd == 9999) {
		assert(n == sizeof(int32_t));
		if (fail_control) {
			errno = EIO;
			return -1;
		}
		unmasked = *(const int32_t *)p != 0;
		if (unmasked && inject_at_unmask) {
			hardware_empty = false;
			uio_pending = true;
		}
		return n;
	}
	assert(n == sizeof(uint64_t));
	return eventfd_write(fd, *(const uint64_t *)p) ? -1 : (ssize_t)n;
}

static ssize_t
fake_read(int fd, void *p, size_t n)
{
	assert(fd == 9999 && n == sizeof(uint32_t));
	if (!uio_pending) {
		errno = EAGAIN;
		return -1;
	}
	uio_pending = false;
	*(uint32_t *)p = 1;
	return n;
}

static int fake_fcntl(int fd, int cmd, ...)
{
	assert(fd == 9999 && (cmd == F_GETFL || cmd == F_SETFL));
	return 0;
}

static int
fake_register(const struct rte_intr_handle *h, rte_intr_callback_fn cb, void *arg)
{
	assert(h == bus.intr_handle);
	if (fail_register)
		return -EIO;
	assert(!callback);
	callback = cb;
	callback_arg = arg;
	return 0;
}

static int
fake_unregister(const struct rte_intr_handle *h, rte_intr_callback_fn cb, void *arg)
{
	assert(h == bus.intr_handle && cb == callback && arg == callback_arg);
	assert(!hv.rx_intr_on && !hv.rx_intr_armed && !unmasked);
	/* A callback already in flight completes before the fd is closed.
	 * This deadlocks if teardown waits while holding rx_intr_lock.
	 */
	uio_pending = true;
	callback(callback_arg);
	assert(fcntl(hv.rx_intr_efd, F_GETFD) >= 0);
	callback = NULL;
	return 1;
}

static bool fake_empty(const struct vmbus_channel *channel __rte_unused)
{
	if (transfer_at_check) {
		transfer_at_check = false;
		assert(!rte_ring_sp_enqueue(ring, (void *)1));
		hardware_empty = true;
	}
	return hardware_empty;
}

static void empty_event(void)
{
	uint64_t value;
	assert(eventfd_read(hv.rx_intr_efd, &value) == -1 && errno == EAGAIN);
}

static void take_event(void)
{
	uint64_t value;
	assert(eventfd_read(hv.rx_intr_efd, &value) == 0 && value > 0);
	assert(!hv.rx_intr_armed && !unmasked);
}

static void reset_pending(void)
{
	void *p;
	while (!rte_ring_sc_dequeue(ring, &p))
		;
	hardware_empty = true;
	uio_pending = false;
	inject_at_unmask = transfer_at_check = false;
	assert(!hn_rx_intr_disable(&dev, 0));
	empty_event();
}

int main(void)
{
	int saved_fd, baseline_fds = fd_count();

	ring = calloc(1, rte_ring_get_memsize(8));
	assert(ring && !rte_ring_init(ring, "intr-test", 8, RING_F_SP_ENQ | RING_F_SC_DEQ));
	bus.intr_handle = rte_intr_instance_alloc(RTE_INTR_INSTANCE_F_PRIVATE);
	assert(bus.intr_handle && !rte_intr_fd_set(bus.intr_handle, 9999));
	/* VMBus remapping during MTU changes resets the raw handle to INTX. */
	rte_intr_type_set(bus.intr_handle, RTE_INTR_HANDLE_UIO_INTX);
	hv.vmbus = &bus;
	hv.primary = &rxq;
	rxq.rx_ring = ring;
	rte_spinlock_init(&hv.rx_intr_lock);
	dev.data = &data;
	data.dev_private = &hv;
	dev.intr_handle = bus.intr_handle;
	data.nb_rx_queues = data.nb_tx_queues = 1;
	data.dev_conf.intr_conf.rxq = 1;
	hardware_empty = true;

	/* Reject unsupported configurations without allocating resources. */
	data.nb_tx_queues = 2;
	assert(hn_rx_intr_setup(&dev) == -ENOTSUP && !callback);
	data.nb_tx_queues = 1;
	hv.vf_ctx.vf_vsp_reported = true;
	assert(hn_rx_intr_setup(&dev) == -ENOTSUP && !callback);
	hv.vf_ctx.vf_vsp_reported = false;
	fail_register = true;
	assert(hn_rx_intr_setup(&dev) == -EIO && !hv.rx_intr_on);
	assert(fcntl(last_eventfd, F_GETFD) == -1 && errno == EBADF);
	assert(dev.intr_handle == bus.intr_handle);
	fail_register = false;
	assert(!hn_rx_intr_setup(&dev) && callback && hv.rx_intr_on);
	assert(rte_intr_type_get(bus.intr_handle) == RTE_INTR_HANDLE_EXT);
	assert(dev.intr_handle != bus.intr_handle);
	assert(rte_intr_type_get(dev.intr_handle) == RTE_INTR_HANDLE_VDEV);
	assert(rte_intr_efd_counter_size_get(dev.intr_handle) == 8);
	assert(hn_rx_intr_enable(&dev, 1) == -EINVAL);

	/* A secondary must never consume or close the primary's local fd. */
	process_type = RTE_PROC_SECONDARY;
	assert(hn_rx_intr_setup(&dev) == -ENOTSUP);
	assert(hn_rx_intr_enable(&dev, 0) == -ENOTSUP);
	assert(hn_rx_intr_disable(&dev, 0) == -ENOTSUP);
	hn_rx_intr_pending(&hv);
	hn_rx_intr_teardown(&dev);
	assert(hv.rx_intr_on && callback);
	assert(fcntl(hv.rx_intr_efd, F_GETFD) >= 0);
	process_type = RTE_PROC_PRIMARY;

	/* Pending before arm, no new empty-to-nonempty edge. */
	hardware_empty = false;
	assert(!hn_rx_intr_enable(&dev, 0));
	take_event();
	reset_pending();
	assert(!rte_ring_sp_enqueue(ring, (void *)1));
	assert(!hn_rx_intr_enable(&dev, 0));
	take_event();
	reset_pending();

	/* Host write races with unmask. Later UIO delivery must not duplicate. */
	inject_at_unmask = true;
	assert(!hn_rx_intr_enable(&dev, 0));
	take_event();
	callback(callback_arg);
	empty_event();
	reset_pending();

	/* Arrives after the post-unmask check: kernel event wakes the reader. */
	assert(!hn_rx_intr_enable(&dev, 0));
	empty_event();
	hardware_empty = false;
	uio_pending = true;
	callback(callback_arg);
	take_event();
	reset_pending();

	/* TX moves RX to software between the two checks. Its post-publish
	 * notification must catch data the arming thread could not see.
	 */
	transfer_at_check = true;
	assert(!hn_rx_intr_enable(&dev, 0));
	empty_event();
	hn_rx_intr_pending(&hv);
	take_event();
	reset_pending();

	/* Stale UIO while polling cannot steal the next wakeup. */
	uio_pending = true;
	hardware_empty = false;
	callback(callback_arg);
	empty_event();
	assert(!hn_rx_intr_enable(&dev, 0));
	take_event();
	reset_pending();

	fail_control = true;
	assert(hn_rx_intr_enable(&dev, 0) == -EIO && !hv.rx_intr_armed);
	fail_control = false;
	empty_event();

	/* Saturated eventfd is already readable; EAGAIN is not a lost event. */
	assert(!eventfd_write(hv.rx_intr_efd, UINT64_MAX - 1));
	hardware_empty = false;
	assert(!hn_rx_intr_enable(&dev, 0));
	take_event();
	reset_pending();

	/* Repeated arm/wake/disarm and synchronous callback teardown. */
	for (int i = 0; i < 10000; ++i) {
		assert(!hn_rx_intr_enable(&dev, 0));
		uio_pending = true;
		callback(callback_arg);
		take_event();
	}
	saved_fd = hv.rx_intr_efd;
	hn_rx_intr_teardown(&dev);
	assert(!callback && dev.intr_handle == bus.intr_handle);
	assert(fcntl(saved_fd, F_GETFD) == -1 && errno == EBADF);
	assert(hn_rx_intr_enable(&dev, 0) == -ENOTSUP);
	hn_rx_intr_teardown(&dev);
	assert(!hn_rx_intr_setup(&dev));
	hn_rx_intr_teardown(&dev);
	for (int i = 0; i < 100; i++) {
		rte_intr_type_set(bus.intr_handle, RTE_INTR_HANDLE_UIO_INTX);
		assert(!hn_rx_intr_setup(&dev));
		assert(rte_intr_type_get(bus.intr_handle) == RTE_INTR_HANDLE_EXT);
		hn_rx_intr_teardown(&dev);
	}
	assert(fd_count() == baseline_fds);
	rte_intr_instance_free(bus.intr_handle);
	free(ring);
	puts("NetVSC interrupt handshakes: PASS (10000 cycles)");
	return 0;
}
