// vulnerable.c
// Integer overflow

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void vulnerable_function(unsigned char *pkt, unsigned int pkt_len)
{
    char stack_buffer[256];
    if (pkt_len < 8)
    {
        printf("[-] Packet too short.\n");
        return;
    }

    unsigned int a = *(unsigned int *)(pkt);
    unsigned int b = *(unsigned int *)(pkt + 4);
    unsigned char *payload = pkt + 8;
    unsigned int payload_avail = pkt_len - 8;

    unsigned int copy_len = a + b;

    if (copy_len > sizeof(stack_buffer))
    {
        printf("[-] Too large for stack buffer!\n");
        return;
    }

    printf("[*] copy_len (wrapped) = %u, copying %u bytes...\n", copy_len, payload_avail);
    memcpy(stack_buffer, payload, payload_avail);
}

int main()
{
    FILE *f = fopen("exploit.txt", "rb");
    if (!f)
    {
        // read nothing
        return 1;
    }

    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    rewind(f);

    if (sz <= 0)
    {
        fclose(f);
        return 1;
    }

    unsigned char *buf = (unsigned char *)malloc((size_t)sz);
    fread(buf, 1, (size_t)sz, f);
    fclose(f);

    vulnerable_function(buf, (unsigned int)sz);
    free(buf);
    
    return 0;
}