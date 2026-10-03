#include "zonelist.h"

void load_zonelist(TrieNode *root, char *filepath) {
    FILE* fptr = fopen(filepath, "r");
    if (fptr == NULL) {
        fprintf(stderr, "Error: Cannot open file %s !\n", filepath);
        exit(EX_NOINPUT);
    }

    char *current_origin = NULL;
    char *default_ttl = NULL;
    char *line = NULL;
    size_t line_num = 0;
    size_t size = 0;

    while(getline(&line, &size,  fptr) != NULL) {
        line_num++;
        // remove \n\r from line
        line[strcspn(line, "\n\r")] = '\0'; 

        // Remove all following ';' sign
        char *errase = strchr(line, ';'); 
        if (errase != NULL) {
            *errase = '\0';
        }

        // Empty line jumps to next line
        if (line == NULL) {
            continue;
        }

        // Tokenize by \t 
        char *token = strtok(line, " \t");

        if (token == NULL) {
            continue;
        }

        // First must be $ORIGIN
        if (strcmp("$ORIGIN", token) == 0) { 
            if (current_origin != NULL /* && No record*/) {
                //error 
            }
            current_origin = token;
        }
        else if (strcmp("$TTL", token) == 0) { 
            default_ttl = token;
        }
        else{
            
        }

    fclose(fptr);


}