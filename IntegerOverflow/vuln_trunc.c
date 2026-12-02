// vuln_trunc.c

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>

void vulnerable_function(unsigned char *pkt, size_t pkt_len)
{
    char stack_buffer[256];

    if (pkt_len <= 4)
    {
        printf("[-] Packet too short.\n");
        return;
    }

    uint32_t raw_len = *(uint32_t *)(pkt);
    unsigned char *payload = pkt + 4;
    size_t payload_avail = pkt_len - 4;

    if (raw_len > 1024)
    {
        printf("[-] raw_len too large: %u\n", raw_len);
        return;
    }

    uint8_t trunc_len = (uint8_t)raw_len;

    uint8_t wrapped8 = (uint8_t)(trunc_len - 10);

    size_t copy_len = sizeof(stack_buffer) + (size_t)wrapped8;

    printf("[*] raw_len = %u, trunc_len(uint8_t) = %u, wrapped8(uint8_t) = %u, copy_len = %" PRIuMAX ", payload_avail = %" PRIuMAX "\n",
           raw_len, (unsigned int)trunc_len, (unsigned int)wrapped8,
           (uintmax_t)copy_len, (uintmax_t)payload_avail);

    if (payload_avail < copy_len)
    {
        printf("[-] Payload shorter than copy_len (%u < %" PRIuMAX ").\n",
               (unsigned int)payload_avail, (uintmax_t)copy_len);
        return;
    }

    memcpy(stack_buffer, payload, copy_len);
}

int main(void)
{
    FILE *f = fopen("exploit.txt", "rb");
    if (!f)
    {
        printf("[-] Cannot open exploit.txt\n");
        return 1;
    }

    if (fseek(f, 0, SEEK_END) != 0)
    {
        fclose(f);
        return 1;
    }

    long sz = ftell(f);
    rewind(f);

    if (sz <= 0)
    {
        printf("[-] Empty or invalid file.\n");
        fclose(f);

        return 1;
    }

    unsigned char *buf = (unsigned char *)malloc((size_t)sz);
    if (!buf)
    {
        printf("[-] Memory allocation failed.\n");
        fclose(f);

        return 1;
    }

    size_t read_bytes = fread(buf, 1, (size_t)sz, f);
    fclose(f);

    vulnerable_function(buf, read_bytes);

    free(buf);

    return 0;
}