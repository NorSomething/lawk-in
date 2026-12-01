#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <signal.h>
#include <unistd.h>
#include <limits.h>
#include <ctype.h>

#include "../include/common.h"

int read_len_of_files(FILE *fp) {

    int lines = 0;
    int ch;
    int last_ch = '\n';

    while ((ch = fgetc(fp)) != EOF) {
        if (ch == '\n') {
            lines++;
        }
        last_ch = ch;
    }

    if (last_ch != '\n' && last_ch != EOF) {
            lines++;
    }

    return lines;

}

int load_blocklist(const char *path, struct domain_list *list) {

    FILE *config_file_ptr;

    config_file_ptr = fopen(path, "r");
    if (config_file_ptr == NULL) {
       perror("Something went wrong when opening the config file...");
       return 1;
    }

    list->size = 0;

    char *line = NULL;
    size_t line_capacity = 0;
    ssize_t line_length;

    while ((line_length = getline(&line, &line_capacity, config_file_ptr)) != -1) {

        //removing esc seq chars
        while (line_length > 0 && (line[line_length - 1] == '\n' || line[line_length - 1] == '\r')) {
            line[--line_length] = '\0';
        }

        size_t first = 0;
        while (first < (size_t)line_length && isspace((unsigned char)line[first])) {
            first++;
        }

        if (first == (size_t)line_length || line[first] == '#') {
            continue;
        }

        size_t last = (size_t)line_length;
        while (last > first && isspace((unsigned char)line[last - 1])) {
            last--;
        }

        line_length = (ssize_t)(last - first);
        memmove(line, line + first, (size_t)line_length);
        line[line_length] = '\0';

        if (list->size == 128) {
            fprintf(stderr, "Blocklist has more than 128 domains\n");
            free(line);
            fclose(config_file_ptr);
            exit(1);
        }

        if (line_length > 253) {
            fprintf(stderr, "Domain name exceeds 253 characters\n");
            free(line);
            fclose(config_file_ptr);
            exit(1);
        }

        //copy into next slot
        memcpy(list->domains[list->size], line, (size_t)line_length + 1);
        list->size++;
    }

    free(line);
    fclose(config_file_ptr);

    return 0;

}



static volatile sig_atomic_t running = 1;

static void stop_daemon(int signal) {

    (void)signal;
    running = 0;

}


//😈 
static int daemonize() {

    pid_t pid = fork();
    if (pid < 0)
        return -1;

    if (pid > 0)
        exit(EXIT_SUCCESS);

    if (setsid() < 0)
        return -1;

    pid = fork();
    if (pid < 0)
        return -1;
    
    if (pid > 0)
        exit(EXIT_SUCCESS);

    umask(0);
    if (chdir("/") != 0)
        return -1;

    for (int fd = 0; fd < 3; fd++)
        close(fd);

    return 0;
}

static int refresh_resolver(const char *blocklist_path) {
    
    struct domain_list list;
    struct address_list ipv4_list = {0};
    struct address_list ipv6_list = {0};
    int failed = 0;

    if (load_blocklist(blocklist_path, &list) != 0)
        return 1;

    for (size_t i = 0; i < list.size; i++) {
        if (resolve_domain(list.domains[i], &ipv4_list, &ipv6_list) != 0)
            failed = 1;
    }

    if (firewall_replace_ipv4(&ipv4_list) != 0 ||
        firewall_replace_ipv6(&ipv6_list) != 0)
        failed = 1;

    address_list_free(&ipv4_list);
    address_list_free(&ipv6_list);
    return failed;
}

int main(int argc, char *argv[]) {

    if (argc == 2 && strcmp(argv[1], "revert") == 0)
        return firewall_revert();

    if (argc != 1) {
        fprintf(stderr, "Usage: %s [revert]\n", argv[0]);
        return 1;
    }

    char blocklist_path[PATH_MAX];

    if (!realpath("config/blocklist.conf", blocklist_path)) {
        perror("Could not determine the blocklist path");
        return 1;
    }

    if (daemonize() != 0) {
        perror("Could not daemonize");
        return 1;
    }

    struct sigaction action = {0};
    action.sa_handler = stop_daemon;
    sigemptyset(&action.sa_mask);
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);

    if (firewall_init() != 0) {
        return 1;
    }

    while (running) {

        refresh_resolver(blocklist_path);

        for (unsigned int remaining = 300; running && remaining > 0; )
            remaining = sleep(remaining);
    }

    return 0;

}
