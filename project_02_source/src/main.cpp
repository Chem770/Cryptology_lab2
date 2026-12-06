#include "note_share/auth.hpp"
#include "note_share/crypto.hpp"
#include "note_share/share_link.hpp"
#include "note_share/types.hpp"

#include <iostream>

int main() {
  std::cout << "MMH Lab 02 — note share\n";
  std::cout << "crypto ready: " << std::boolalpha << note_share::crypto::is_implemented() << '\n';
  std::cout << "share rules ready: " << note_share::rules_implemented() << '\n';
  return 0;
}
