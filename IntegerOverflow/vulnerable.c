// vulnerable.c
// Heap overflow

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void vulnerable_function(char *packet_data, size_t packet_len)
{
    char stack_buffer[256];

    printf("[*] Reading %zu bytes into stack buffer (size 256)...\n", packet_len);

    memcpy(stack_buffer, packet_data, packet_len); 
    
    printf("[+] memcpy completed successfully.\n");
}

int main(int argc, char *argv[])
{
    FILE *f = fopen("exploit.txt", "rb");
    if (!f)
    {
        perror("[-] Failed to open exploit.txt");
        return 1;
    }

    fseek(f, 0, SEEK_END);
    long file_size = ftell(f);
    rewind(f);

    if (file_size <= 0) {
        printf("[-] exploit.txt is empty.\n");
        fclose(f);
        return 1;
    }

    char *malicious_data = (char *)malloc(file_size);
    if (!malicious_data)
    {
        fclose(f);
        printf("[-] Memory allocation failed\n");
        return 1;
    }

    size_t read_bytes = fread(malicious_data, 1, file_size, f);
    fclose(f);

    printf("[*] Loaded %ld bytes from exploit.txt.\n", read_bytes);

    vulnerable_function(malicious_data, read_bytes);

    free(malicious_data);
    printf("[*] Program finished.\n");

    return 0;
}