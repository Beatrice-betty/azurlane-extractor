#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

static const uint8_t KEY_BYTES[76] = {
    0xBC, 0x4B, 0x77, 0x1D, 0xE8, 0xC0, 0x96, 0x00, 0x8C, 0xA2, 0x69, 0x00, 0xB9, 0xCB, 0xDA, 0x35,
    0xC2, 0xCE, 0x63, 0x00, 0xA5, 0x6B, 0x5A, 0x00, 0x2E, 0x71, 0x92, 0x14, 0x19, 0xDE, 0x92, 0x00,
    0x93, 0x62, 0x0B, 0x00, 0x46, 0x56, 0xDF, 0x03, 0xC2, 0x63, 0x50, 0x00, 0xD5, 0x93, 0x72, 0x00,
    0xA3, 0x5B, 0x5E, 0x00, 0xCB, 0xAF, 0xC3, 0x30, 0x76, 0xA6, 0x1C, 0x01, 0xAD, 0x4E, 0x78, 0x00,
    0x02, 0xB9, 0x4B, 0x00, 0x8C, 0xF4, 0x49, 0x00, 0x54, 0x39, 0x81, 0x05
};

static inline uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

EXPORT int uab_decrypt(const uint8_t *in, size_t sz, uint8_t **out_ptr, size_t *out_sz) {
    if (!in || !out_ptr || !out_sz || sz < 12) {
        return -1;
    }

    uint32_t wrapper_size = ((uint32_t)in[sz - 4] << 24) | ((uint32_t)in[sz - 3] << 16)
                          | ((uint32_t)in[sz - 2] << 8)  | (uint32_t)in[sz - 1];
    if ((size_t)wrapper_size + 4 > sz) {
        return -2;
    }

    size_t dec_size = sz - 4 - (size_t)wrapper_size;
    uint8_t *out = (uint8_t *)malloc(dec_size);
    if (!out) {
        return -3;
    }

    uint32_t key[19];
    for (int i = 0; i < 19; i++) {
        key[i] = rd_le32(KEY_BYTES + i * 4);
    }

    size_t offset = 0;
    uint32_t mode = 0;
    if (dec_size != 8 && dec_size > 8) {
        size_t limit = dec_size - 8;
        do {
            uint32_t v0 = rd_le32(in + offset);
            uint32_t v1 = rd_le32(in + offset + 4);

            if (mode == 0) {
                uint32_t sum = 234846730u;
                uint32_t y = v0;
                for (int r = 0; r < 2; r++) {
                    uint32_t e = (sum >> 2) & 3;
                    uint32_t z = v0;
                    v1 -= ((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((sum ^ y) + (key[e ^ 1] ^ z)));
                    y = v1;
                    z = v1;
                    v0 -= ((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((sum ^ y) + (key[e] ^ z)));
                    y = v0;
                    sum -= 117423365u;
                }
            } else if (mode == 1) {
                uint32_t sum = 234846730u;
                do {
                    v1 -= (key[2] + (v0 << 4)) ^ (sum + v0) ^ (key[3] + (v0 >> 5));
                    v0 -= (key[0] + (v1 << 4)) ^ (sum + v1) ^ (key[1] + (v1 >> 5));
                    sum -= 117423365u;
                } while (sum != 0);
            } else if (mode == 2) {
                v0 = key[13] ^ (uint32_t)offset ^ v0;
                v1 = key[2]  ^ (uint32_t)offset ^ v1;
            } else {
                uint32_t sum = 234846730u;
                uint32_t idx = 1;
                for (int r = 0; r < 2; r++) {
                    uint32_t kidx = (sum >> 11) & 3;
                    v1 -= (v0 + ((v0 << 4) ^ (v0 >> 5))) ^ (sum + key[kidx]);
                    v0 -= (v1 + ((v1 << 4) ^ (v1 >> 5))) ^ (sum + key[idx] - 117423365u);
                    idx--;
                    sum -= 117423365u;
                }
            }

            wr_le32(out + offset, v0);
            wr_le32(out + offset + 4, v1);
            mode = (mode + 1) & 3;
            offset += 8;
        } while (offset < limit);
    }

    while (offset < dec_size) {
        out[offset] = in[offset];
        offset++;
    }

    *out_ptr = out;
    *out_sz = dec_size;
    return 0;
}

EXPORT void uab_free(uint8_t *p) {
    free(p);
}
