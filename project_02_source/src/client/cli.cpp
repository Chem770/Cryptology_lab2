#include "cli.hpp"

#include "note_share/crypto.hpp"
#include "note_share/share_link.hpp"

#include <iostream>

namespace note_share::client {

int run() {
  std::cout << "MMH Lab 02 — note share\n";
  std::cout << "crypto ready: " << std::boolalpha << crypto::is_implemented() << '\n';
  std::cout << "share rules ready: " << rules_implemented() << '\n';
  return 0;
}

}  // namespace note_share::client
