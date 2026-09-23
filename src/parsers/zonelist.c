#include "zonelist.h"

void load_zonelist(TrieNode *root, char *filepath) {
    FILE* fptr = fopen(filepath, "r");
    if (fptr == NULL) {
        fprintf(stderr, "Error: Cannot open file %s !\n", filepath);
        exit(EX_NOINPUT);
    }

    char line[512];

    while (fgets(line, sizeof(line), fptr) != NULL) {

        line[strcspn(line, "\n\r")] = '\0'; // remove \n\r from line

        char *domain_str = strtok(line, " ");
        char *ttl = strtok(NULL, " ");
        char *ip = strtok(NULL, " ");

        char *labels[128];
        size_t count = 0;

        char *token = strtok(domain_str, ".");
        while (token != NULL && count < 128) {
            labels[count++] = token;
            token = strtok(NULL, ".");
        }

        for (size_t idx = 0; idx < count / 2; idx++) {
            char *temp = labels[idx];
            labels[idx] = labels[count - 1 - idx];
            labels[count - 1 - idx] = temp;
        }

        TrieNode *inserted_node = insertNode(root, labels, count);
        if (inserted_node != NULL) {
            ZoneData *zone_data = calloc(1, sizeof(ZoneData));
            if (zone_data == NULL) {
                fprintf(stderr, "Error: Allocation failed!\n");
                exit(EX_OSERR);
            }

            zone_data->ttl = atoi(ttl);
            zone_data->ip = strdup(ip);
            inserted_node->zone_data = zone_data;
        }
    }

    fclose(fptr);


}