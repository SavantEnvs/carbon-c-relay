/* Globals and the logger that carbon-c-relay's relay.c (which holds main() and
 * is therefore not linked into the harnesses) normally provides. */
#include <stdarg.h>
#include <stdio.h>
#include "relay.h"

unsigned char mode = 0;
char relay_hostname[256] = "fuzz.host";
char noexpire = 0;
char *sslCA = NULL;
char sslCAisdir = 0;

int
relaylog(enum logdst dest, const char *fmt, ...)
{
	char buf[1024];
	va_list ap;
	int ret;

	(void)dest;
	/* format into a buffer and discard it, so format strings still run */
	va_start(ap, fmt);
	ret = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	return ret;
}
