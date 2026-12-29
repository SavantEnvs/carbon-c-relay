/* Fuzz carbon-c-relay's metric line path: the dispatcher's static
 * dispatch_received_metrics() (line splitting, sanitising, tag handling), which
 * calls router_route() (match / rewrite / validate rules) over a fixed rich
 * config.  dispatcher.c is #included to reach the static function; the
 * network threads are never started and all clusters are blackholes, so nothing
 * is sent and no state survives an input (aggregations are left out of the
 * config on purpose: their buckets would persist across inputs). */
#include "dispatcher.c"

#include <stdlib.h>

static router *rtr;
static dispatcher self;
static connection conn;

static const char route_conf[] =
"rewrite ^servers\\.(cloud|bc)\\.(int|test)\\.([a-zA-Z]+)([0-9]+) into servers.\\1.\\2.\\3.\\3\\4 ;\n"
"rewrite ^(.*)\\.protocol_counter\\.(.*)$ into \\1.\\2 ;\n"
"rewrite tcpconns\\.([0-9]+)-remote\\.(.*)$ into tcpconns.outbound.\\1.\\2 ;\n"
"rewrite ^(.+)\\.(derive|gauge)\\.(.+)$ into \\1.\\3 ;\n"
"rewrite ^foo\\.(.+)\\.(.+)$ into bar.\\2.\\1 ;\n"
"match ^invalid\\..* validate ^invalid\\.[a-z]+[[:space:]][0-9]+[[:space:]][0-9]+$ else drop send to blackhole stop ;\n"
"match .cpu. send to blackhole ;\n"
"match ^bar\\. send to blackhole stop ;\n"
"match \\.mem$ send to blackhole stop ;\n"
"match ^(app|svc)\\.([a-z]+)\\.(.+)$ send to blackhole ;\n"
"match _total$ _count$ ^db\\. send to blackhole stop ;\n"
"match * validate ^[a-zA-Z0-9._-]+[[:space:]][0-9.eE+-]+[[:space:]][0-9]+$ else log send to blackhole ;\n";

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	char path[512];
	const char *tmp = getenv("TMPDIR");
	FILE *f;

	(void)argc;
	(void)argv;
	snprintf(path, sizeof(path), "%s/fuzzrouteXXXXXX", tmp != NULL ? tmp : "/tmp");
	int fd = mkstemp(path);
	if (fd < 0)
		abort();
	f = fdopen(fd, "w");
	fwrite(route_conf, 1, sizeof(route_conf) - 1, f);
	fclose(f);
	rtr = router_readconfig(NULL, path, 2, 1000, 100, 4, 600, 0, 2003);
	unlink(path);
	if (rtr == NULL)
		abort();
	router_optimise(rtr, 50);

	self.id = 1;
	self.tags_supported = 1;
	self.rtr = rtr;
	self.allowed_chars = "-_:#";
	self.maxinplen = METRIC_BUFSIZ;
	self.maxmetriclen = METRIC_BUFSIZ;
	conn.sock = -1;
	snprintf(conn.srcaddr, sizeof(conn.srcaddr), "127.0.0.1");
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct timeval now = { 0, 0 };

	/* dispatch_connection() reads at most sizeof(conn->buf) - 1 bytes */
	if (size > sizeof(conn.buf) - 1)
		return -1;
	memcpy(conn.buf, data, size);
	conn.buflen = (int)size;
	conn.buf[size] = '\0';
	conn.needmore = 0;
	conn.destlen = 0;
	conn.maxsenddelay = 0;
	conn.lastwork = now;

	dispatch_received_metrics(&conn, &self, now);
	return 0;
}
