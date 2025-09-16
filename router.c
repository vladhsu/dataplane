#include "./include/lib.h"
#include "./include/protocols.h"
#include "arpa/inet.h"
#include "trie/trie.h"
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#define RT_MAX_SIZE 100000
#define ICMP_PAYLOAD_SIZE sizeof(struct ip_hdr) + sizeof(struct icmp_hdr)

const uint8_t broadcast_mac[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
const uint16_t IP_TYPE = 0x0800;
const uint16_t ARP_TYPE = 0x0806;

struct trie *rt_trie;
struct route_table_entry *rt;
int total_entries;

struct arp_table_entry *arp_table;
int total_arp_entries;

void debug(char buf[], size_t len) {
  struct ether_hdr *eth = (struct ether_hdr *)buf;

  printf("Printing ethernet header:\n");
  printf("Print source mac: ");
  for (int i = 0; i < 6; i++) {
    printf("%u", eth->ethr_shost[i]);
  }
  printf("\n");
  printf("Print dest mac: ");
  for (int i = 0; i < 6; i++) {
    printf("%u", eth->ethr_dhost[i]);
  }
  printf("\n");

  printf("Ethr type: %u\n", eth->ethr_type);
}

uint8_t *search_arp_table(uint32_t ip) {
  for (int i = 0; i < total_arp_entries; i++) {
    if (arp_table[i].ip == ip) {
      return arp_table[i].mac;
    }
  }
  return NULL;
}

uint8_t *get_mac(size_t interface) {
  uint8_t *mac = (uint8_t *)malloc(6);
  DIE(!mac, "get_mac memory failure");

  get_interface_mac(interface, mac);

  return mac;
}

struct route_table_entry *next_hop(uint32_t dest_ip) {
  uint32_t host_order_dip = ntohl(dest_ip);

  int best_fit_idx = get_lpm_index(rt_trie, host_order_dip);
  if (best_fit_idx == -1)
    return NULL;
  printf("Best fit index %d\n", best_fit_idx);
  printf("Interface of best fit: %u\n", rt[best_fit_idx].interface);
  return &rt[best_fit_idx];
}

void prepare_icmp(char buf[], size_t len, size_t my_interface, uint8_t *my_mac,
                  uint8_t mytype, uint8_t mycode) {

  struct icmp_hdr *icmp_h = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) +
                                                sizeof(struct ip_hdr));
  struct ip_hdr *iph = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));
  struct ether_hdr *eth_hdr = (struct ether_hdr *)buf;

  if (mytype == 11 || mytype == 3) {
    // Time limit exceded;
    char *message_content = malloc(ICMP_PAYLOAD_SIZE);

    memcpy(message_content, iph, ICMP_PAYLOAD_SIZE);
    memcpy((char *)icmp_h + sizeof(struct icmp_hdr), message_content,
           ICMP_PAYLOAD_SIZE);

    icmp_h->mtype = mytype;
    icmp_h->mcode = mycode;

    icmp_h->check = 0;
    icmp_h->check = htons(checksum((uint16_t *)icmp_h, sizeof(struct icmp_hdr) +
                                                           ICMP_PAYLOAD_SIZE));
    iph->tot_len = htons(2 * ICMP_PAYLOAD_SIZE);
  } else if (mytype == 0) {
    // Echo
    icmp_h->mtype = mytype;
    icmp_h->mcode = mycode;

    icmp_h->check = 0;
    icmp_h->check = htons(checksum(
        (uint16_t *)icmp_h, sizeof(struct icmp_hdr) + len -
                                sizeof(struct ether_hdr) - ICMP_PAYLOAD_SIZE));
    iph->tot_len = htons(len - sizeof(struct ether_hdr));
  }

  iph->ttl = 64;
  iph->dest_addr = iph->source_addr;

  char *char_ip = get_interface_ip(my_interface);
  uint32_t my_ntwo_ip;
  struct in_addr addr;

  DIE(inet_pton(AF_INET, char_ip, &addr) != 1,
      "error converting string IP to uint_32");

  my_ntwo_ip = addr.s_addr;

  iph->source_addr = my_ntwo_ip;
  iph->proto = 1;
  iph->tos = 0;
  iph->id = htons(4);
  iph->frag = 0;
  iph->ihl = 5;
  iph->ver = 4;
  iph->checksum = 0;
  iph->checksum = htons(checksum((uint16_t *)iph, sizeof(struct ip_hdr)));

  memcpy(eth_hdr->ethr_dhost, eth_hdr->ethr_shost, 6);
  memcpy(eth_hdr->ethr_shost, get_mac(my_interface), 6);
  eth_hdr->ethr_type = htons(IP_TYPE);

  if (mytype != 0)
    len = sizeof(struct ether_hdr) + sizeof(struct ip_hdr) +
          sizeof(struct icmp_hdr) + ICMP_PAYLOAD_SIZE;
  send_to_link(len, buf, my_interface);
}

void process_ip(char buf[], size_t len, size_t my_interface, uint8_t *my_mac) {
  struct ip_hdr *iph = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));

  char *char_ip = get_interface_ip(my_interface);
  uint32_t my_ntwo_ip;
  struct in_addr addr;

  DIE(inet_pton(AF_INET, char_ip, &addr) != 1,
      "error converting string IP to uint_32");

  my_ntwo_ip = addr.s_addr;

  uint16_t ho_checksum = ntohs(iph->checksum);
  iph->checksum = 0;
  uint16_t current_checksum = checksum((uint16_t *)iph, sizeof(struct ip_hdr));

  if (ho_checksum != current_checksum) {
    printf("Diff checksum, corupt packet, exiting...\n");
    return;
  }

  if (iph->ttl <= 1) {
    printf("Packet expired, sending icmp-timeout...\n");
    prepare_icmp(buf, len, my_interface, my_mac, 11, 0);
    return;
  }

  iph->ttl--;

  if (iph->dest_addr == my_ntwo_ip) {
    // Handle logic for ICMP
    printf("Sending ICMP echo reply...\n");
    prepare_icmp(buf, len, my_interface, my_mac, 0, 0);
    return;
  } else {
    // Find next hop in route table
    // Update package
    // Compute new checksum
    //  Send to next hop.
    printf("Forwarding the packet..\n");
    struct route_table_entry *next_h = next_hop(iph->dest_addr);

    if (!next_h) {
      printf("Unreachable host, sending ICMP..\n");
      prepare_icmp(buf, len, my_interface, my_mac, 3, 0);
      return;
    }

    iph->checksum = 0;

    uint16_t new_checksum = checksum((uint16_t *)iph, sizeof(struct ip_hdr));

    iph->checksum = htons(new_checksum);

    struct ether_hdr *eth_hdr = (struct ether_hdr *)buf;

    uint8_t *forward_mac = get_mac(next_h->interface);
    printf("Interface which will be used to send: %d\n", next_h->interface);
    memcpy(eth_hdr->ethr_shost, forward_mac, 6);
    free(forward_mac);

    uint8_t *next_hop_mac = search_arp_table(next_h->next_hop);
    memcpy(eth_hdr->ethr_dhost, next_hop_mac, 6);

    send_to_link(len, (char *)buf, next_h->interface);

    return;
  }
}

void parse_packet(char buf[], size_t len, size_t my_interface) {

  struct ether_hdr *eth_hdr = (struct ether_hdr *)buf;
  uint8_t *my_mac = get_mac(my_interface);

  printf("Print my mac: ");
  for (int i = 0; i < 6; i++) {
    printf("%u", my_mac[i]);
  }
  printf("\n");

  // the destiation is not the router's mac or a broadcast
  if (memcmp(my_mac, eth_hdr->ethr_dhost, 6) &&
      memcmp(eth_hdr->ethr_dhost, broadcast_mac, 6)) {
    printf("Neither broadcast nor good dest, exiting\n");
    free(my_mac);
    return;
  }

  uint16_t eth_ty = ntohs(eth_hdr->ethr_type);
  if (eth_ty != IP_TYPE && eth_ty != ARP_TYPE) {
    printf("Type not supported, exitiing\n");
    free(my_mac);
    return;
  }

  if (eth_ty == IP_TYPE) {
    printf("Processing IP packet..\n");
    process_ip(buf, len, my_interface, my_mac);
  }

  free(my_mac);
}

int main(int argc, char *argv[]) {
  char buf[MAX_PACKET_LEN];

  // Do not modify this line
  init(argv + 2, argc - 2);

  rt = (struct route_table_entry *)malloc(sizeof(struct route_table_entry) *
                                          RT_MAX_SIZE);
  total_entries = read_rtable(argv[1], rt);
  rt_trie = create_trie(rt, total_entries);
  printf("the numeber of entries is: %d\n", total_entries);

  arp_table =
      (struct arp_table_entry *)malloc(sizeof(struct arp_table_entry) * 20);
  total_arp_entries = parse_arp_table("arp_table.txt", arp_table);

  while (1) {

    size_t interface;
    size_t len;

    interface = recv_from_any_link(buf, &len);
    DIE(interface < 0, "recv_from_any_links");

    printf("--New packet is being processed--\n");
    debug(buf, len);

    // TODO: Implement the router forwarding logic

    /* Note that packets received are in network order,
                any header field which has more than 1 byte will need to be
       conerted to host order. For example, ntohs(eth_hdr->ether_type). The
       oposite is needed when sending a packet on the link, */

    parse_packet(buf, len, interface);
  }

  free_t(rt_trie);
  free(rt);
  free(arp_table);
}
