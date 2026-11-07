/**
 * @file        help.c
 * @brief       Command-line help message implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Prints the supported CLI options, default
 *              values, and usage examples to stdout.
 */
#include "help.h"

void help_message() {
  printf("=====================================================\n");
  printf("      ISA Project - Filtering DNS-to-DoH Proxy       \n");
  printf("=====================================================\n\n");

  printf("USAGE:\n");
  printf("  ./isa-dnsproxy -u DOH_URL [-p PORT] [-a ADDRESS] [-z ZONEFILE]... [-b BLOCKLIST]... [-w TIMEOUT] [--insecure]\n");
  printf("  ./isa-dnsproxy -h | --help\n\n");

  printf("MANDATORY OPTIONS:\n");
  printf("  -u DOH_URL    https:// (or http://) URL of the upstream DoH resolver.\n\n");

  printf("NETWORK & LISTENER OPTIONS:\n");
  printf("  -p PORT       UDP and TCP port number, 1..65535. (Default: 53)\n");
  printf("  -a ADDRESS    IPv4 or IPv6 address to bind. (Default: all local addresses)\n");
  printf("  --insecure    Disable TLS certificate and hostname verification.\n\n");

  printf("FILE OPTIONS:\n");
  printf("  -z ZONEFILE   Path to a zone file to serve local names. (Repeatable)\n");
  printf("  -b BLOCKLIST  Path to a blocklist file to filter queries. (Repeatable)\n\n");

  printf("TIMING & OTHER OPTIONS:\n");
  printf("  -w TIMEOUT    Upstream timeout in whole seconds, 1..3600. (Default: 3)\n");
  printf("  -h, --help    Writes this usage instruction to stdout and terminates.\n\n");

  printf("=====================================================\n");
  printf(" For more detailed information about the architecture\n");
  printf(" and file formats, please look into README.md        \n");
  printf("=====================================================\n");
}