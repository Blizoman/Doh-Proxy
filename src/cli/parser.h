#ifndef PARSER_H
#define PARSER_H

#include <getopt.h>
#include <sysexits.h>
#include <errno.h>
#include <stdlib.h>

#include "config.h"
#include "message.h"

Config parser(int argc, char *argv[]);

long parse_number(char *str_value, char *arg_name);

#endif