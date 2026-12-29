/* Fuzz the compressed-listener read path of carbon-c-relay's dispatcher: a gzip
 * (FUZZ_GZIP) or lz4 frame (FUZZ_LZ4) stream arriving on a "listen ... proto tcp gzip|lz4"
 * socket.  The bytes are what a remote client sends; they go through the real
 * dispatch_connection() -> gzipread()/lzread() -> gzipreadbuf()/lzreadbuf() -> metric
 * dispatch, over a z_strm set up exactly like dispatch_addconnection() does it.  The socket
 * itself is replaced by an in-memory z_strm (mem_read) that hands the input out in
 * fixed-size chunks and then reports EOF, which is the same nextstrm interface sockread()
 * implements; no thread, socket or pipe is involved.  dispatcher.c is #included to reach
 * its static functions.  All clusters are blackholes, nothing is sent. */
#include "dispatcher.c"

#include <stdlib.h>

#if defined(FUZZ_GZIP) && !defined(HAVE_GZIP)
# error "HAVE_GZIP not defined: zlib was not found by configure"
#endif
#if defined(FUZZ_LZ4) && !defined(HAVE_LZ4)
# error "HAVE_LZ4 not defined: lz4 was not found by configure"
#endif

#define CHUNK 512  /* bytes a "socket read" delivers; small, so frames arrive split */

static router *rtr;
static dispatcher self;
static connection conn;

static const uint8_t *in_data;
static size_t in_size;
static size_t in_pos;

static const char route_conf[] =
"rewrite ^(.+)\\.(derive|gauge)\\.(.+)$ into \\1.\\3 ;\n"
"match ^invalid\\..* validate ^invalid\\.[a-z]+[[:space:]][0-9]+[[:space:]][0-9]+$ else drop send to blackhole stop ;\n"
"match * send to blackhole ;\n";

static ssize_t
mem_read(z_strm *strm, void *buf, size_t sze)
{
	size_t n = in_size - in_pos;

	(void)strm;
	if (n > sze)
		n = sze;
	if (n > CHUNK)
		n = CHUNK;
	memcpy(buf, in_data + in_pos, n);
	in_pos += n;
	return (ssize_t)n;  /* 0 once everything was delivered: EOF */
}

static int
mem_close(z_strm *strm)
{
	(void)strm;
	return 0;
}

static z_strm base_strm = { .strmread = mem_read, .strmclose = mem_close };

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	char path[512];
	const char *tmp = getenv("TMPDIR");
	FILE *f;
	int fd;

	(void)argc;
	(void)argv;
	snprintf(path, sizeof(path), "%s/fuzzstreamXXXXXX", tmp != NULL ? tmp : "/tmp");
	fd = mkstemp(path);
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
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct timeval now = { 0, 0 };
	z_strm *strm = malloc(sizeof(z_strm));
	char *ibuf = malloc(METRIC_BUFSIZ);
	int i;

	if (strm == NULL || ibuf == NULL)
		abort();
	in_data = data;
	in_size = size;
	in_pos = 0;

	/* the setup of dispatch_addconnection(), minus the socket */
	strm->ibuf = ibuf;
	strm->ipos = 0;
	strm->isize = METRIC_BUFSIZ;
	strm->nextstrm = &base_strm;
#ifdef FUZZ_GZIP
	memset(&strm->hdl.gz.z, 0, sizeof(strm->hdl.gz.z));
	strm->hdl.gz.z.next_in = (Bytef *)strm->ibuf;
	if (inflateInit2(&strm->hdl.gz.z, 15 + 16) != Z_OK)
		abort();
	strm->strmread = &gzipread;
	strm->strmreadbuf = &gzipreadbuf;
	strm->strmclose = &gzipclose;
	strm->hdl.gz.inflatemode = Z_SYNC_FLUSH;
#else
	if (LZ4F_isError(LZ4F_createDecompressionContext(&strm->hdl.lz4.lz, LZ4F_VERSION)))
		abort();
	strm->hdl.lz4.iloc = 0;
	strm->strmread = &lzread;
	strm->strmreadbuf = &lzreadbuf;
	strm->strmclose = &lzclose;
#endif

	memset(&conn, 0, sizeof(conn));
	conn.sock = 5;
	conn.strm = strm;
	conn.takenby = self.id;
	conn.datawaiting = 1;
	conn.needmore = 0;
	snprintf(conn.srcaddr, sizeof(conn.srcaddr), "127.0.0.1");
	conn.lastwork = now;

	/* the dispatcher loop: every call reads one chunk; the connection is closed (and the
	 * stream freed by strmclose) on EOF or error, which flags conn.sock = -1 */
	for (i = 0; i < (int)(size / CHUNK) + 64 && conn.sock != -1; i++) {
		conn.datawaiting = 1;
		conn.takenby = self.id;
		dispatch_connection(&conn, &self, now);
	}
	if (conn.sock != -1)
		conn.strm->strmclose(conn.strm);
	return 0;
}
