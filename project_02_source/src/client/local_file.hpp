#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>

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

// Writes via a temporary sibling. Create mode refuses to overwrite an existing destination.
void write_local_file(const std::filesystem::path& path, std::span<const std::uint8_t> bytes,
                      FileWriteMode mode);

}  // namespace note_share::client
