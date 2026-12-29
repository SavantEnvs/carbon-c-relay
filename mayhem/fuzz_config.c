/* Fuzz carbon-c-relay's configuration parser: router_readconfig() (flex/bison
 * lexer+parser, clusters, matches, rewrites, aggregates, validate rules, regex
 * compilation, address resolution), then optimise + print + free. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "relay.h"
#include "router.h"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char path[512];
	const char *tmp = getenv("TMPDIR");
	int fd;
	size_t off = 0;
	router *r;
	FILE *devnull;

	snprintf(path, sizeof(path), "%s/fuzzcfgXXXXXX", tmp != NULL ? tmp : "/tmp");
	fd = mkstemp(path);
	if (fd < 0)
		return 0;
	while (off < size) {
		ssize_t w = write(fd, data + off, size - off);
		if (w <= 0)
			break;
		off += (size_t)w;
	}
	close(fd);

	r = router_readconfig(NULL, path, 2, 1000, 100, 4, 600, 0, 2003);
	unlink(path);
	if (r == NULL)
		return -1;  /* config rejected */

	router_optimise(r, 50);
	devnull = tmpfile();  /* scratch sink, in TMPDIR */
	if (devnull != NULL) {
		router_printconfig(r, devnull, PMODE_AGGR | PMODE_NORM);
		router_printconfig(r, devnull, PMODE_AGGR | PMODE_DEBUG | PMODE_PEMT);
		fclose(devnull);
	}
	router_free(r);
	return 0;
}
