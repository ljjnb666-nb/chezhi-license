#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

int main(int argc, char **argv) {
    const char suffix[] = ".cloudflareaccess.com";
    if (argc != 2)
        return 2;
    size_t length = strlen(argv[1]);
    size_t suffix_length = sizeof(suffix) - 1;
    if (length <= suffix_length || length > 63 + suffix_length ||
        strcmp(argv[1] + length - suffix_length, suffix) != 0)
        return 2;

    struct addrinfo hints = {0};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *records = NULL;
    if (getaddrinfo(argv[1], NULL, &hints, &records) != 0)
        return 1;

    unsigned printed = 0;
    for (const struct addrinfo *entry = records; entry && printed < 8; entry = entry->ai_next) {
        char ip[NI_MAXHOST];
        if (getnameinfo(entry->ai_addr, entry->ai_addrlen, ip, sizeof(ip), NULL, 0, NI_NUMERICHOST) == 0) {
            puts(ip);
            printed++;
        }
    }
    freeaddrinfo(records);
    return printed ? 0 : 1;
}