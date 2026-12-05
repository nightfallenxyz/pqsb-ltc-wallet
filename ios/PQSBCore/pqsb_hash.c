/* pqsb_hash.c — SHA-256 (FIPS 180-4, plain C) and RIPEMD-160 (ISO/IEC 10118-3). */
#include "pqsb_hash.h"
#include <string.h>

static uint32_t ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static const uint32_t K256[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t nbuf; } sha256_ctx;
static void sha256_init(sha256_ctx *c) {
    static const uint32_t H0[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(c->h,H0,sizeof H0); c->len=0; c->nbuf=0;
}
static void sha256_block(sha256_ctx *c, const uint8_t *p) {
    uint32_t w[64];
    for (int i=0;i<16;i++) w[i]=((uint32_t)p[4*i]<<24)|((uint32_t)p[4*i+1]<<16)|((uint32_t)p[4*i+2]<<8)|p[4*i+3];
    for (int i=16;i<64;i++){ uint32_t s0=ror32(w[i-15],7)^ror32(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1=ror32(w[i-2],17)^ror32(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+s0+w[i-7]+s1; }
    uint32_t a=c->h[0],b=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],h=c->h[7];
    for (int i=0;i<64;i++){
        uint32_t S1=ror32(e,6)^ror32(e,11)^ror32(e,25), ch=(e&f)^(~e&g);
        uint32_t t1=h+S1+ch+K256[i]+w[i];
        uint32_t S0=ror32(a,2)^ror32(a,13)^ror32(a,22), mj=(a&b)^(a&cc)^(b&cc);
        uint32_t t2=S0+mj; h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;
    }
    c->h[0]+=a;c->h[1]+=b;c->h[2]+=cc;c->h[3]+=d;c->h[4]+=e;c->h[5]+=f;c->h[6]+=g;c->h[7]+=h;
}
static void sha256_update(sha256_ctx *c, const uint8_t *data, size_t len) {
    c->len += len;
    while (len) {
        size_t take = 64 - c->nbuf; if (take > len) take = len;
        memcpy(c->buf + c->nbuf, data, take); c->nbuf += take; data += take; len -= take;
        if (c->nbuf == 64) { sha256_block(c, c->buf); c->nbuf = 0; }
    }
}
static void sha256_final(sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80; sha256_update(c, &pad, 1);
    uint8_t z = 0; while (c->nbuf != 56) sha256_update(c, &z, 1);
    uint8_t lb[8]; for (int i=0;i<8;i++) lb[i]=(uint8_t)(bits >> (56-8*i));
    /* update() would count the length bytes; feed them directly */
    memcpy(c->buf + c->nbuf, lb, 8); sha256_block(c, c->buf); c->nbuf = 0;
    for (int i=0;i<8;i++){ out[4*i]=(uint8_t)(c->h[i]>>24); out[4*i+1]=(uint8_t)(c->h[i]>>16); out[4*i+2]=(uint8_t)(c->h[i]>>8); out[4*i+3]=(uint8_t)c->h[i]; }
}
void pqsb_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    sha256_ctx c; sha256_init(&c); sha256_update(&c, data, len); sha256_final(&c, out);
}
void pqsb_sha256d(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint8_t t[32]; pqsb_sha256(data, len, t); pqsb_sha256(t, 32, out);
}

/* ---- RIPEMD-160 ---- */
static uint32_t rol32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
static const uint8_t R1[80] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13};
static const uint8_t R2[80] = {5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11};
static const uint8_t S1[80] = {11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6};
static const uint8_t S2[80] = {8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11};
static const uint32_t KK1[5] = {0x00000000,0x5a827999,0x6ed9eba1,0x8f1bbcdc,0xa953fd4e};
static const uint32_t KK2[5] = {0x50a28be6,0x5c4dd124,0x6d703ef3,0x7a6d76e9,0x00000000};
static uint32_t f_ripemd(int j, uint32_t x, uint32_t y, uint32_t z) {
    if (j < 16) return x ^ y ^ z;
    if (j < 32) return (x & y) | (~x & z);
    if (j < 48) return (x | ~y) ^ z;
    if (j < 64) return (x & z) | (y & ~z);
    return x ^ (y | ~z);
}
void pqsb_ripemd160(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t h[5] = {0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0};
    /* padded message, processed block by block */
    size_t total = ((len + 9 + 63) / 64) * 64;
    uint8_t blk[64];
    for (size_t off = 0; off < total; off += 64) {
        memset(blk, 0, 64);
        size_t chunk = len > off ? (len - off < 64 ? len - off : 64) : 0;
        if (chunk) memcpy(blk, data + off, chunk);
        if (off + chunk == len) {
            blk[chunk] = 0x80;
            if (chunk >= 56) { /* length goes in the next block: handled by total sizing */ }
        }
        if (off + 64 >= total) {
            uint64_t bits = (uint64_t)len * 8;
            for (int i = 0; i < 8; i++) blk[56 + i] = (uint8_t)(bits >> (8 * i));
        }
        uint32_t m[16];
        for (int i = 0; i < 16; i++) m[i] = blk[4*i] | (blk[4*i+1]<<8) | (blk[4*i+2]<<16) | ((uint32_t)blk[4*i+3]<<24);
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4], a2=a,b2=b,c2=c,d2=d,e2=e, t;
        for (int j = 0; j < 80; j++) {
            t = rol32(a + f_ripemd(j,b,c,d) + m[R1[j]] + KK1[j/16], S1[j]) + e; a=e; e=d; d=rol32(c,10); c=b; b=t;
            t = rol32(a2 + f_ripemd(79-j,b2,c2,d2) + m[R2[j]] + KK2[j/16], S2[j]) + e2; a2=e2; e2=d2; d2=rol32(c2,10); c2=b2; b2=t;
        }
        t = h[1] + c + d2; h[1] = h[2] + d + e2; h[2] = h[3] + e + a2; h[3] = h[4] + a + b2; h[4] = h[0] + b + c2; h[0] = t;
    }
    for (int i = 0; i < 5; i++) { out[4*i]=(uint8_t)h[i]; out[4*i+1]=(uint8_t)(h[i]>>8); out[4*i+2]=(uint8_t)(h[i]>>16); out[4*i+3]=(uint8_t)(h[i]>>24); }
}
void pqsb_hash160(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint8_t s[32]; pqsb_sha256(data, len, s); pqsb_ripemd160(s, 32, out);
}
void pqsb_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t out[32]) {
    uint8_t k[64]; memset(k, 0, 64);
    if (key_len > 64) { pqsb_sha256(key, key_len, k); } else memcpy(k, key, key_len);
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
    sha256_ctx c; uint8_t inner[32];
    sha256_init(&c); sha256_update(&c, ipad, 64); sha256_update(&c, data, data_len); sha256_final(&c, inner);
    sha256_init(&c); sha256_update(&c, opad, 64); sha256_update(&c, inner, 32); sha256_final(&c, out);
}
void pqsb_pbkdf2_hmac_sha256(const uint8_t *password, size_t pw_len, const uint8_t *salt, size_t salt_len,
                             uint32_t iterations, uint8_t *out, size_t out_len) {
    uint32_t block = 1;
    while (out_len) {
        uint8_t msg[128]; size_t ml = salt_len + 4;
        memcpy(msg, salt, salt_len);
        msg[salt_len]=(uint8_t)(block>>24); msg[salt_len+1]=(uint8_t)(block>>16); msg[salt_len+2]=(uint8_t)(block>>8); msg[salt_len+3]=(uint8_t)block;
        uint8_t u[32], t[32];
        pqsb_hmac_sha256(password, pw_len, msg, ml, u); memcpy(t, u, 32);
        for (uint32_t i = 1; i < iterations; i++) { pqsb_hmac_sha256(password, pw_len, u, 32, u); for (int j=0;j<32;j++) t[j]^=u[j]; }
        size_t take = out_len < 32 ? out_len : 32;
        memcpy(out, t, take); out += take; out_len -= take; block++;
    }
}

/* ---- midstate / partial compression, for the job builder ---- */
void pqsb_sha256_midstate(const uint8_t *data, size_t len, uint32_t state[8]) {
    sha256_ctx c; sha256_init(&c);
    /* data length is a multiple of 64 here; feed it block by block */
    for (size_t off = 0; off < len; off += 64) sha256_block(&c, data + off);
    memcpy(state, c.h, sizeof c.h);
}
void pqsb_sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    sha256_ctx c; memcpy(c.h, state, sizeof c.h); sha256_block(&c, block);
    memcpy(state, c.h, sizeof c.h);
}
void pqsb_sha256_rounds_nofeed(const uint32_t state[8], const uint8_t *block, int rounds, uint32_t out[8]) {
    uint32_t st[8]; memcpy(st, state, 32);
    uint32_t w[64]; int nw = rounds < 16 ? rounds : 16;
    for (int i = 0; i < nw; i++) w[i] = ((uint32_t)block[4*i]<<24)|((uint32_t)block[4*i+1]<<16)|((uint32_t)block[4*i+2]<<8)|block[4*i+3];
    for (int i = 16; i < rounds; i++) {
        uint32_t s0 = ror32(w[i-15],7)^ror32(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1 = ror32(w[i-2],17)^ror32(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16]+s0+w[i-7]+s1;
    }
    uint32_t a=st[0],b=st[1],cc=st[2],d=st[3],e=st[4],f=st[5],g=st[6],h=st[7];
    for (int i = 0; i < rounds; i++) {
        uint32_t S1=ror32(e,6)^ror32(e,11)^ror32(e,25), ch=(e&f)^(~e&g);
        uint32_t t1=h+S1+ch+K256[i]+w[i];
        uint32_t S0=ror32(a,2)^ror32(a,13)^ror32(a,22), mj=(a&b)^(a&cc)^(b&cc);
        uint32_t t2=S0+mj; h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;
    }
    out[0]=a;out[1]=b;out[2]=cc;out[3]=d;out[4]=e;out[5]=f;out[6]=g;out[7]=h;
}
void pqsb_sha256_compress_rounds(uint32_t state[8], const uint8_t *block, int rounds) {
    /* Rounds of one block from `state`, with the schedule built from the
     * first `rounds` words of the block (qsb2/solver.py _compress). */
    uint32_t w[64]; int nw = rounds < 16 ? rounds : 16;
    for (int i = 0; i < nw; i++) w[i] = ((uint32_t)block[4*i]<<24)|((uint32_t)block[4*i+1]<<16)|((uint32_t)block[4*i+2]<<8)|block[4*i+3];
    for (int i = 16; i < rounds; i++) {
        uint32_t s0 = ror32(w[i-15],7)^ror32(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1 = ror32(w[i-2],17)^ror32(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16]+s0+w[i-7]+s1;
    }
    uint32_t a=state[0],b=state[1],cc=state[2],d=state[3],e=state[4],f=state[5],g=state[6],h=state[7];
    for (int i = 0; i < rounds; i++) {
        uint32_t S1=ror32(e,6)^ror32(e,11)^ror32(e,25), ch=(e&f)^(~e&g);
        uint32_t t1=h+S1+ch+K256[i]+w[i];
        uint32_t S0=ror32(a,2)^ror32(a,13)^ror32(a,22), mj=(a&b)^(a&cc)^(b&cc);
        uint32_t t2=S0+mj; h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;
    }
    state[0]+=a;state[1]+=b;state[2]+=cc;state[3]+=d;state[4]+=e;state[5]+=f;state[6]+=g;state[7]+=h;
}
