#include "trie.h"

#include <arpa/inet.h>
#include <stdlib.h>

struct trie *create_node() {
  struct trie *node = (struct trie *)malloc(sizeof(struct trie));

  DIE(!node, "something went rong when creating a node\n");

  node->rte_index = -1;
  node->links[0] = NULL;
  node->links[1] = NULL;

  return node;
}

void insert_entry(struct trie *root, struct route_table_entry *rt,
                  int rte_index) {
  if (!root)
    return;

  struct route_table_entry *rte = &rt[rte_index];
  struct trie *curr = root;

  uint32_t host_prefix = ntohl(rte->prefix);
  uint32_t host_mask = ntohl(rte->mask);

  int mask_lenght = 0;
  for (uint32_t i = 0x80000000; i != 0; i >>= 1) {
    if (host_mask & i)
      mask_lenght++;
    else
      break;
  }

  for (int i = 0; i < mask_lenght; i++) {
    int current_bit = (host_prefix & (1 << (31 - i))) != 0;

    if (!curr->links[current_bit])
      curr->links[current_bit] = create_node();

    curr = curr->links[current_bit];
  }

  curr->rte_index = rte_index;
}

struct trie *create_trie(struct route_table_entry *rt, int total_entries) {
  struct trie *root = create_node();

  for (int i = 0; i < total_entries; i++) {
    insert_entry(root, rt, i);
  }

  return root;
}

int get_lpm_index(struct trie *root, uint32_t ip) {
  if (!root)
    return -1;

  struct trie *curr = root;
  int best_match_idx = -1;

  for (int i = 0; i < 32; i++) {
    int current_bit = (ip & (1 << (31 - i))) != 0;

    if (curr->links[current_bit]) {
      curr = curr->links[current_bit];
      if (curr->rte_index != -1)
        best_match_idx = curr->rte_index;
    } else {
      break;
    }
  }

  return best_match_idx;
}

void free_t(struct trie *root) {
  if (!root)
    return;
  free_t(root->links[0]);
  free_t(root->links[1]);
  free(root);
}
