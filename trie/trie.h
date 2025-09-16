#ifndef TRIE_H
#define TRIE_H

#include "../include/lib.h"
#include <stdint.h>

struct trie {
  int rte_index;
  struct trie *links[2];
};

struct trie *create_node();
struct trie *create_trie(struct route_table_entry *rt, int total_entries);
void insert_entry(struct trie *root, struct route_table_entry *rt,
                  int rte_index);
int get_lpm_index(struct trie *root, uint32_t ip);
void free_t(struct trie *root);

#endif
