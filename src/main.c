#include "config.h"
#include "validator.h"
#include "parser.h"
#include "trie.h"
#include "block_list.h"
#include "zone_list.h"

int main(int argc, char *argv[]) {

    // !#Help Message Control#! 
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            help_message();
            exit(0);
        }
    }

    // !#1#! - Gather CLI options
    Config config = parser(argc, argv);
    validator(config);

    // !#2#! - Create Trees
    TrieNode *block_root = createNode();
    TrieNode *zone_root = createNode();

    // !#3#! - Load files
    for (size_t idx = 0; idx < config.block_count; idx++) {
        load_blocklist(block_root, config.blocklists[idx]);
    }

    for (size_t idx = 0; idx < config.zone_count; idx++) {
        load_zonelist(zone_root, config.zone_files[idx]);
    }

    // !#4#! - NETeeeeem

    freeNode(block_root);
    freeNode(zone_root);
    free(config.zone_files);
    free(config.blocklists);

    return 0;
}