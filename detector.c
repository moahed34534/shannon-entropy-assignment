#include "detector.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <dirent.h>
#include <errno.h>

#define MAX_FILE_SIZE (1024 * 1024)

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    for (size_t i = 0; i < len; i++)
        freq[buf[i]]++;

    double entropy = 0.0;

    for (int i = 0; i < 256; i++)
    {
        if (freq[i] != 0)
        {
            double p = (double)freq[i] / (double)len;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);

    if (fd < 0)
        return -1;

    struct stat st;

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
    {
        close(fd);
        return -1;
    }

    unsigned char *buffer = malloc(MAX_FILE_SIZE);

    if (!buffer)
    {
        close(fd);
        return -1;
    }

    size_t total = 0;

    while (total < MAX_FILE_SIZE)
    {
        ssize_t n = read(fd, buffer + total, MAX_FILE_SIZE - total);

        if (n < 0)
        {
            if (errno == EINTR)
                continue;

            free(buffer);
            close(fd);
            return -1;
        }

        if (n == 0)
            break;

        total += (size_t)n;
    }

    close(fd);

    if (total == 0)
    {
        free(buffer);
        return 0;
    }

    double entropy = shannon_entropy(buffer, total);

    free(buffer);

    return entropy >= threshold ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (!dir || !flagged || max == 0)
        return 0;

    DIR *dp = opendir(dir);

    if (!dp)
        return 0;

    size_t count = 0;
    struct dirent *entry;

    while (count < max && (entry = readdir(dp)) != NULL)
    {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t len = strlen(dir) + strlen(entry->d_name) + 2;

        char *path = malloc(len);

        if (!path)
            continue;

        snprintf(path, len, "%s/%s", dir, entry->d_name);

        struct stat st;

        if (lstat(path, &st) == 0 && S_ISREG(st.st_mode))
        {
            if (looks_encrypted(path, threshold) == 1)
            {
                flagged[count++] = path;
                continue;
            }
        }

        free(path);
    }

    closedir(dp);

    return count;
}