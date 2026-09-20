#include "config.h"
#include "validator.h"
#include "parser.h"

int main(int argc, char *argv[]) {

    Config config = parser(argc, argv);

    validator(config);

}