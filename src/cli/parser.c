/**
 * @file        parser.c
 * @brief       Command-line argument parsing implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Parses CLI options using getopt_long(),
 *              initializes configuration defaults, handles
 *              repeating file arguments, and converts numbers.
 */
#include "parser.h"

Config parser(int argc, char *argv[]) {
    //- Initialize configuration with assignment  defaults
    Config config = {
        .url = NULL,
        .port = 53,
        .address = NULL,
        .timeout = 3,
        .insecure = false,
        .zone_files = NULL,
        .zone_count = 0,
        .blocklists = NULL,
        .block_count = 0,
    };

    // Transform --help to -h, --insecure
    // * * * *
    struct option long_options[] = {{"help", no_argument, 0, 'h'},
                                    {"insecure", no_argument, 0, 'i'},
                                    {NULL, 0, NULL, 0}};

    int opt;
    int option_index = 0;
    //- These arguments can be used only once
    bool u_seen = false;
    bool p_seen = false; 
    bool a_seen = false;
    bool w_seen = false;
    bool i_seen = false;
    void *temp = NULL;
    //=====================================================
    //====================ARGS SELECTOR====================
    //=====================================================
    while ((opt = getopt_long(argc, argv, "u:p:a:z:b:w:hi", long_options, &option_index)) != -1) {
        switch (opt) {
        //=====================================================
        case 'u':
            if (u_seen == true) {
                fprintf(stderr, "Error: URL can be entered only once!\n");
                exit(EX_USAGE);
            }
            config.url = optarg;
            u_seen = true;
            break;
        //=====================================================
        case 'p':
            if (p_seen == true) {
                fprintf(stderr, "Error: Port can be entered only once!\n");
                exit(EX_USAGE);
            }
            config.port = parse_number(optarg, "-p");
            p_seen = true;
            break;
        //=====================================================
        case 'a':
            if (a_seen == true) {
                fprintf(stderr, "Error: Address can be entered only once!\n");
                exit(EX_USAGE);
            }
            config.address = optarg;
            a_seen = true;
            break;
        //=====================================================
        case 'w':
            if (w_seen == true) {
                fprintf(stderr, "Error: Timeout can be entered only once!\n");
                exit(EX_USAGE);
            }
            config.timeout = parse_number(optarg, "-w");
            w_seen = true;
            break;
        //=====================================================
        case 'z':
            config.zone_count++;
            temp = realloc(config.zone_files, config.zone_count * sizeof(char*));
            if (temp == NULL) {
                fprintf(stderr, "Error: Memory allocation failed!\n");
                exit(EX_OSERR);
            }
            config.zone_files = temp;
            config.zone_files[config.zone_count - 1] = optarg;
            break;
        //=====================================================
        case 'b':
            config.block_count++;
            temp = realloc(config.blocklists, config.block_count * sizeof(char*));
            if (temp == NULL) {
                fprintf(stderr, "Error: Memory allocation failed!\n");
                exit(EX_OSERR);
            }
            config.blocklists = temp;
            config.blocklists[config.block_count - 1] = optarg;
            break;
        //=====================================================
        case 'h':
            help_message();
            exit(0);
        //=====================================================
        case 'i':
            if (i_seen == true) {
                fprintf(stderr, "Error: Insecure mode can be entered only once!\n");
                exit(EX_USAGE);
            }
            config.insecure = true;
            i_seen = true;
            break;
        //=====================================================
        case '?':
            fprintf(stderr, "Error: Unknown flag!\n");
            exit(EX_USAGE);
        default:
            fprintf(stderr, "Error: Missing flag!\n");
            exit(EX_USAGE);
        }
    }
    //- Garbage in CLI
    if (optind < argc) {
        fprintf(stderr, "Error: Unexpected argument '%s'!\n", argv[optind]);
        exit(EX_USAGE);
    }
    return config;
}
//=====================================================

long parse_number(char *str_value, char *arg_name) {
    char *endptr;

    // Reset errno before conversion
    // * * * *
    errno = 0;
    long value = strtol(str_value, &endptr, 10); // to base 10

    // Check for overflow, underflow or invalid characters
    // * * * *
    // (ERANGE for big numbers, endptr for first problmeatic char)
    if (errno == ERANGE || str_value == endptr || *endptr != '\0') { 
        fprintf(stderr, "Error: Invalid number provided for %s: '%s'\n", arg_name, str_value);
        exit(EX_USAGE);
    }
    return value;
}