// lzbdec2 - verbatim apfs-fuse DecompressLZBITMAP (GPL-2.0, sgan81/apfs-fuse)
// + chunk driver. Usage: lzbdec2 <decmpfs_attr> <resource_fork> <out>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <cassert>
#include <cstdarg>
#include <vector>
#include <string>

static void log_error(const char *fmt, ...) { fprintf(stderr, "[lzb] "); va_list ap; va_start(ap, fmt); vfprintf(stderr, fmt, ap); va_end(ap); }
static void log_debug(const char *fmt, ...) { (void)fmt; }
size_t DecompressLZBITMAP(uint8_t* dst, size_t dst_size, const uint8_t* src, size_t src_size)
{
	uint8_t scratch[0x2000];
	uint8_t flags;
	uint32_t compressed_size;
	uint32_t uncompressed_size;
	uint32_t distances_offset;
	uint32_t bitmap_offset;
	uint32_t token_offset;
	uint8_t token_map_bmp[16] = {};
	uint8_t token_map_tkn[16] = {};
	const uint8_t* inp = src;
	const uint8_t* in_end = src + src_size;
	uint8_t* outp = dst;
	const uint8_t* out_end = dst + dst_size;
	const uint8_t* block_end;
	const uint8_t* bitmaps;
	const uint8_t* literals;
	const uint8_t* distances;
	unsigned n;
	unsigned m;
	unsigned o;
	const uint8_t* p;
	uint8_t tkn_split = 3; // TODO is dependent on flag ...
	uint8_t t;
	uint32_t rlecnt;
	uint16_t bitbuf;
	int nbits;
	uint32_t ntoken;
	uint32_t tmp_size;
	uint8_t bmp;
	uint8_t tkn;
	uint32_t dist;
	uint32_t bp;
	uint32_t dp;
	uint32_t lp;

	if (inp[0] != 'Z' || inp[1] != 'B' || inp[2] != 'M' || (inp[3] & 0xF0) != 0)
		return 0;

	flags = inp[3];

	assert(flags == 9);
	if (flags != 9) {
		log_error("LZBITMAP: Flags != 0x09\n");
		return 0;
	}

	inp += 4;

	while (true) {
		compressed_size = inp[0] | inp[1] << 8 | inp[2] << 16;
		uncompressed_size = inp[3] | inp[4] << 8 | inp[5] << 16;

		if (compressed_size == 6) {
			if (uncompressed_size != 0)
				log_error("LZBITMAP: Compressed size = 6, uncompressed size != 0???\n");
			break;
		}

		if (compressed_size == uncompressed_size + 6) {
			if (outp + uncompressed_size > out_end || inp + compressed_size > in_end) {
				log_error("LZBITMAP: Buffer overrun.\n");
				break;
			}
			memcpy(outp, inp + 6, uncompressed_size);
			outp += uncompressed_size;
			inp += compressed_size;
			continue;
		}

		distances_offset = inp[6] | inp[7] << 8 | inp[8] << 16;
		bitmap_offset = inp[9] | inp[10] << 8 | inp[11] << 16;
		token_offset = inp[12] | inp[13] << 8 | inp[14] << 16;

		literals = inp + 15;
		distances = inp + distances_offset;
		bitmaps = inp + bitmap_offset;

		p = inp + compressed_size - 0x11;

		for (n = 0; n < tkn_split; n++) {
			token_map_bmp[n] = 0;
			token_map_tkn[n] = n;
		}

		nbits = 0;
		bitbuf = 0;
		for (; n < 15; n++) {
			while (nbits < 10) {
				bitbuf |= *p << nbits;
				nbits += 8;
				p++;
			}
			token_map_bmp[n] = bitbuf & 0xFF;
			token_map_tkn[n] = bitbuf >> 8 & 3;
			bitbuf >>= 10;
			nbits -= 10;
		}

		ntoken = (uncompressed_size + 7) >> 3;

		tmp_size = compressed_size - token_offset - 0x11;

		for (n = 0; n < tmp_size; n++) {
			scratch[2 * n + 0x1000] = inp[token_offset + n] & 0xF;
			scratch[2 * n + 0x1001] = inp[token_offset + n] >> 4;
		}

		tmp_size *= 2;
		p = scratch + 0x1000;

		o = 0;
		for (n = 0; n < tmp_size; n++) {
			t = p[n];
			if (t == 0xF) {
				t = p[n - 1];
				rlecnt = 3;
				do {
					n++;
					rlecnt += p[n];
				} while (p[n] == 0xF);

				for (m = 0; m < rlecnt; m++)
					scratch[o++] = t;
			}
			else {
				scratch[o++] = t;
			}
		}

		if (o != ntoken)
			log_debug("RLE size = %X, ntoken = %X\n", o, ntoken);

		o = 0;
		m = 0;

		dist = 8;
		dp = 0;
		bp = 0;
		lp = 0;
		block_end = outp + uncompressed_size;
		assert(block_end <= out_end);

		if (block_end > out_end) {
			log_error("LZBITMAP: Output buffer too small.\n");
			block_end = out_end;
		}

		for (n = 0; n < ntoken; n++) {
			t = scratch[n];
			if (t < tkn_split)
				bmp = bitmaps[bp++];
			else
				bmp = token_map_bmp[t];
			tkn = token_map_tkn[t];

			if (tkn == 1) {
				dist = distances[dp++];
			}
			else if (tkn == 2) {
				dist = distances[dp] | distances[dp + 1] << 8;
				dp += 2;
			}

			for (m = 0; m < 8 && outp < block_end; m++) {
				if (bmp & 1)
					*outp = literals[lp++];
				else
					*outp = *(outp - dist);
				bmp >>= 1;
				outp++;
			}
		}

		if (lp != distances_offset - 15)
			log_error("lp = %06X (%06X)\n", lp, distances_offset - 15);
		if (dp != bitmap_offset - distances_offset)
			log_error("dp = %06X (%06X)\n", dp, bitmap_offset - distances_offset);
		if (bp != token_offset - bitmap_offset)
			log_error("bp = %06X (%06X)\n", bp, token_offset - bitmap_offset);

		inp += compressed_size;
	}

	return outp - dst;
}

static uint32_t rd32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | p[3] << 24; }
static uint64_t rd64(const uint8_t *p) { return rd32(p) | (uint64_t)rd32(p + 4) << 32; }

static std::vector<uint8_t> slurp(const char *path)
{
	FILE *f = fopen(path, "rb");
	if (!f) { perror(path); exit(1); }
	fseek(f, 0, SEEK_END);
	long n = ftell(f);
	fseek(f, 0, SEEK_SET);
	std::vector<uint8_t> v(n);
	if (n && fread(v.data(), 1, n, f) != (size_t)n) { fprintf(stderr, "read error\n"); exit(1); }
	fclose(f);
	return v;
}

int main(int argc, char **argv)
{
	if (argc != 4) {
		fprintf(stderr, "usage: %s <decmpfs_attr> <resource_fork> <out>\n", argv[0]);
		return 2;
	}

	std::vector<uint8_t> attr = slurp(argv[1]);
	std::vector<uint8_t> rsrc = slurp(argv[2]);

	if (attr.size() < 16 || memcmp(attr.data(), "fpmc", 4) != 0) {
		fprintf(stderr, "bad decmpfs attr\n");
		return 1;
	}
	uint32_t algo = rd32(attr.data() + 4);
	uint64_t size = rd64(attr.data() + 8);
	fprintf(stderr, "algo=%u size=%llu rsrc=%zu\n", algo, (unsigned long long)size, rsrc.size());
	if (algo != 14) {
		fprintf(stderr, "only algo 14 (LZBITMAP, rsrc) supported\n");
		return 1;
	}

	size_t n_chunks = (size + 0xFFFF) >> 16;
	std::vector<uint64_t> offs(n_chunks + 1);
	for (size_t k = 0; k <= n_chunks; k++)
		offs[k] = rd32(rsrc.data() + 4 * k);
	if (offs[n_chunks] != rsrc.size())
		fprintf(stderr, "warning: last offset %llu != rsrc size %zu\n", (unsigned long long)offs[n_chunks], rsrc.size());

	std::vector<uint8_t> out;
	out.reserve(size);
	for (size_t k = 0; k < n_chunks; k++) {
		if ((k % 512) == 0) fprintf(stderr, "chunk %zu/%zu\n", k, n_chunks);
		size_t expected = size - (k << 16);
		if (expected > 0x10000) expected = 0x10000;
		const uint8_t *src = rsrc.data() + offs[k];
		size_t src_len = offs[k + 1] - offs[k];
		size_t got;
		if (src[0] == 0xFF) {
			if (src_len - 1 != expected) { fprintf(stderr, "chunk %zu stored len mismatch %zu != %zu\n", k, src_len - 1, expected); return 1; }
			out.insert(out.end(), src + 1, src + src_len);
			got = expected;
		} else {
			size_t base = out.size();
			out.resize(base + expected);
			got = DecompressLZBITMAP(out.data() + base, expected, src, src_len);
			if (got != expected) { fprintf(stderr, "chunk %zu decoded %zu != %zu\n", k, got, expected); return 1; }
		}
	}
	out.resize(size);

	FILE *f = fopen(argv[3], "wb");
	if (!f) { perror(argv[3]); return 1; }
	fwrite(out.data(), 1, out.size(), f);
	fclose(f);
	fprintf(stderr, "OK: wrote %zu bytes\n", out.size());
	return 0;
}
