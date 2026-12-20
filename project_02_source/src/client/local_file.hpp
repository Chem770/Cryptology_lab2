#pragma once

#include "note_share/crypto.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <string_view>

namespace note_share::client {

class LocalFileLock {
 public:
  explicit LocalFileLock(const std::filesystem::path& path);
  ~LocalFileLock();
  LocalFileLock(const LocalFileLock&) = delete;
  LocalFileLock& operator=(const LocalFileLock&) = delete;

 private:
  struct State;
  std::unique_ptr<State> state_;
};

enum class FileWriteMode { create, replace };

std::filesystem::path local_path(std::string_view utf8);

// Writes via a temporary sibling. Create mode refuses to overwrite an existing destination.
void write_local_file(const std::filesystem::path& path, std::span<const std::uint8_t> bytes,
                      FileWriteMode mode);
void write_decrypted_note(const std::filesystem::path& path, const crypto::KeyBytes& key,
                          std::span<const std::uint8_t> sealed);

}  // namespace note_share::client
