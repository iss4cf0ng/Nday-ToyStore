// vuln_sign_conv.c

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

    int len = *(int *)(pkt);
    unsigned char *payload = pkt + 4;
    size_t payload_avail = pkt_len - 4;

    if (len > (int)sizeof(stack_buffer))
    {
        printf("[-] Too large for stack buffer! (len = %d)\n", len);
        return;
    }

    size_t wrapped_len = (size_t)len;
    printf("[*] signed len = %d, wrapped size_t = %" PRIuMAX ", payload_avail = %" PRIuMAX "\n", len, (uintmax_t)wrapped_len, (uintmax_t)payload_avail);

    memcpy(stack_buffer, payload, payload_avail);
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