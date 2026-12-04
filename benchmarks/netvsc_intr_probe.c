/* Bounded hardware RX interrupt test. Never run against a port owned by VPP.
 * EAL args select exactly one NetVSC port; the argument after -- is the Linux
 * peer interface on the same vSwitch (default eth0). Sends only custom L2
 * frames to that port's assigned MAC. Requires root and free hugepages.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include <arpa/inet.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_cycles.h>

#define PACKETS 500
static uint8_t frame[60], seen[PACKETS];
static int peer_fd;
static atomic_int send_error;
static unsigned current_phase, duplicates;

static void *sender(void *unused)
{
	(void)unused;
	/* Let the receiver reach its first blocking wait. */
	usleep(20000);
	for (unsigned i = 0; i < PACKETS; i++) {
		uint32_t seq = htonl(i);
		memcpy(frame + 20, &seq, 4);
		if (send(peer_fd, frame, sizeof(frame), 0) != sizeof(frame)) {
			atomic_store(&send_error, errno ? errno : EIO);
			break;
		}
		/* Mix idle gaps and bursts around interrupt re-arm boundaries. */
		if (i % 50 == 0)
			usleep(30000);
		else if (i % 4 == 0)
			usleep(1000);
	}
	return NULL;
}

static unsigned drain(uint16_t port)
{
	struct rte_mbuf *packets[32];
	unsigned total = 0;
	uint16_t n;

	do {
		n = rte_eth_rx_burst(port, 0, packets, 32);
		for (uint16_t i = 0; i < n; i++) {
			uint8_t scratch[28];
			const uint8_t *p = rte_pktmbuf_read(packets[i], 0, 28, scratch);
			if (p && p[12] == 0x88 && p[13] == 0xb5 &&
			    !memcmp(p + 14, "NVIRQ1", 6)) {
				uint32_t seq, phase;
				memcpy(&seq, p + 20, 4);
				memcpy(&phase, p + 24, 4);
				seq = ntohl(seq);
				if (ntohl(phase) == current_phase && seq < PACKETS) {
					if (seen[seq])
						duplicates++;
					else {
						seen[seq] = 1;
						total++;
					}
				}
			}
			rte_pktmbuf_free(packets[i]);
		}
	} while (n == 32);
	return total;
}

static int phase(uint16_t port, int fd, bool interrupt, unsigned iteration)
{
	pthread_t thread;
	unsigned received = 0, wakes = 0, missed_wakes = 0;
	uint64_t deadline = rte_get_timer_cycles() + 10 * rte_get_timer_hz();
	int ret = 0;

	memset(seen, 0, sizeof(seen));
	current_phase = iteration;
	uint32_t phase_id = htonl(iteration);
	memcpy(frame + 24, &phase_id, sizeof(phase_id));
	duplicates = 0;
	atomic_store(&send_error, 0);
	assert(!rte_eth_dev_rx_intr_disable(port, 0));
	/* Discard previous phase's pending transport/notification data. */
	drain(port);
	memset(seen, 0, sizeof(seen));
	uint64_t value;
	while (eventfd_read(fd, &value) == 0)
		;
	assert(errno == EAGAIN);
	assert(!pthread_create(&thread, NULL, sender, NULL));
	while (received < PACKETS && rte_get_timer_cycles() < deadline) {
		received += drain(port);
		if (received == PACKETS)
			break;
		if (!interrupt)
			continue;
		ret = rte_eth_dev_rx_intr_enable(port, 0);
		if (ret)
			break;
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		int n = poll(&pfd, 1, 500);
		assert(!rte_eth_dev_rx_intr_disable(port, 0));
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0 || (n && !(pfd.revents & POLLIN))) {
			ret = -EIO;
			break;
		}
		if (n) {
			assert(!eventfd_read(fd, &value));
			wakes++;
		} else {
			unsigned pending = drain(port);
			if (pending)
				missed_wakes++;
			received += pending;
		}
	}
	assert(!pthread_join(thread, NULL));
	assert(!rte_eth_dev_rx_intr_disable(port, 0));
	printf("phase %u %s: received=%u/%u wakes=%u missed-wakes=%u duplicates=%u send-error=%d\n",
	       iteration, interrupt ? "interrupt" : "polling", received, PACKETS,
	       wakes, missed_wakes, duplicates, atomic_load(&send_error));
	fflush(stdout);
	return ret || received != PACKETS || missed_wakes || duplicates || atomic_load(&send_error);
}

int main(int argc, char **argv)
{
	int n = rte_eal_init(argc, argv);
	assert(n >= 0);
	argc -= n;
	argv += n;
	const char *peer = argc > 1 ? argv[1] : "eth0";
	assert(rte_eth_dev_count_avail() == 1);
	uint16_t port;
	RTE_ETH_FOREACH_DEV(port)
		break;
	struct rte_eth_conf conf = { 0 };
	conf.intr_conf.rxq = 1;
	struct rte_mempool *pool = rte_pktmbuf_pool_create("intr-probe", 2048,
		64, 0, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
	assert(pool);
	assert(!rte_eth_dev_configure(port, 1, 1, &conf));
	assert(!rte_eth_rx_queue_setup(port, 0, 128, SOCKET_ID_ANY, NULL, pool));
	assert(!rte_eth_tx_queue_setup(port, 0, 128, SOCKET_ID_ANY, NULL));
	assert(!rte_eth_dev_start(port));
	int fd = rte_eth_dev_rx_intr_ctl_q_get_fd(port, 0);
	assert(fd >= 0);
	struct rte_ether_addr mac;
	assert(!rte_eth_macaddr_get(port, &mac));
	memcpy(frame, mac.addr_bytes, 6);
	char path[128], text[32];
	snprintf(path, sizeof(path), "/sys/class/net/%s/address", peer);
	FILE *f = fopen(path, "r");
	assert(f && fgets(text, sizeof(text), f));
	fclose(f);
	assert(sscanf(text, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", frame+6, frame+7,
		      frame+8, frame+9, frame+10, frame+11) == 6);
	frame[12] = 0x88;
	frame[13] = 0xb5;
	memcpy(frame + 14, "NVIRQ1", 6);
	peer_fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(0x88b5));
	struct sockaddr_ll address = { .sll_family = AF_PACKET,
		.sll_protocol = htons(0x88b5), .sll_ifindex = if_nametoindex(peer) };
	assert(peer_fd >= 0 && address.sll_ifindex);
	assert(!bind(peer_fd, (struct sockaddr *)&address, sizeof(address)));
	int failed = 0;
	for (unsigned i = 0; i < 8 && !failed; i++)
		failed = phase(port, fd, i % 2 == 0, i);
	for (unsigned i = 8; i < 11 && !failed; i++) {
		assert(!rte_eth_dev_stop(port));
		/* Exercise VMBus fd replacement/type reset, as VPP MTU setup does. */
		assert(!rte_eth_dev_set_mtu(port, i % 2 ? 1500 : 1496));
		assert(!rte_eth_dev_start(port));
		fd = rte_eth_dev_rx_intr_ctl_q_get_fd(port, 0);
		assert(fd >= 0);
		failed = phase(port, fd, true, i);
	}
	close(peer_fd);
	assert(!rte_eth_dev_stop(port));
	assert(!rte_eth_dev_close(port));
	rte_mempool_free(pool);
	rte_eal_cleanup();
	return failed;
}
