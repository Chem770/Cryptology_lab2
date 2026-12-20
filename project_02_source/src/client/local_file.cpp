#include "local_file.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <stdexcept>
#include <string>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

namespace note_share::client {
namespace {

namespace fs = std::filesystem;

class NativeFile {
 public:
#ifdef _WIN32
  using Handle = HANDLE;
  static inline const Handle invalid = INVALID_HANDLE_VALUE;
#else
  using Handle = int;
  static constexpr Handle invalid = -1;
#endif

  explicit NativeFile(Handle handle) : handle_(handle) {}
  ~NativeFile() { close(); }
  NativeFile(const NativeFile&) = delete;
  NativeFile& operator=(const NativeFile&) = delete;

  Handle get() const { return handle_; }
  bool valid() const { return handle_ != invalid; }
  bool close() {
    if (!valid()) {
      return true;
    }
    const auto handle = std::exchange(handle_, invalid);
#ifdef _WIN32
    return CloseHandle(handle) != 0;
#else
    return ::close(handle) == 0;
#endif
  }

 private:
  Handle handle_;
};

NativeFile::Handle lock_handle(fs::path path) {
  // Leave the lock file in place so every process locks the same file.
  path += ".lock";
#ifdef _WIN32
  const auto lock = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (lock == NativeFile::invalid) {
    if (GetLastError() == ERROR_SHARING_VIOLATION) {
      throw std::runtime_error("This vault is already open.");
    }
    throw std::runtime_error("Could not open the vault lock.");
  }
#else
  const auto lock = ::open(path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
  if (lock < 0) {
    throw std::runtime_error("Could not open the vault lock.");
  }
  if (flock(lock, LOCK_EX | LOCK_NB) != 0) {
    const auto error = errno;
    ::close(lock);
    if (error == EWOULDBLOCK || error == EAGAIN) {
      throw std::runtime_error("This vault is already open.");
    }
    throw std::runtime_error("Could not lock the vault.");
  }
#endif
  return lock;
}

}  // namespace

struct LocalFileLock::State {
  explicit State(const fs::path& path) : handle(lock_handle(path)) {}
  NativeFile handle;
};

LocalFileLock::LocalFileLock(const fs::path& path) : state_(std::make_unique<State>(path)) {}
LocalFileLock::~LocalFileLock() = default;

fs::path local_path(std::string_view utf8) {
  return fs::path(std::u8string(utf8.begin(), utf8.end()));
}

void write_local_file(const fs::path& path, std::span<const std::uint8_t> bytes, FileWriteMode mode) {
  const bool creating = mode == FileWriteMode::create;
  std::array<unsigned char, 16> random{};
  randombytes_buf(random.data(), random.size());
  std::array<char, 33> suffix{};
  sodium_bin2hex(suffix.data(), suffix.size(), random.data(), random.size());
  const auto temporary = path.parent_path() / (std::string(".ns-") + suffix.data() + ".tmp");
#ifdef _WIN32
  NativeFile file(CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, nullptr));
#else
  NativeFile file(::open(temporary.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600));
#endif
  if (!file.valid()) {
    throw std::runtime_error("Could not create a temporary output file.");
  }

  try {
#ifdef _WIN32
    while (!bytes.empty()) {
      const auto size = static_cast<DWORD>(std::min<std::size_t>(bytes.size(), 1024 * 1024));
      DWORD written = 0;
      if (!WriteFile(file.get(), bytes.data(), size, &written, nullptr) || written == 0) {
        throw std::runtime_error("Could not write the output file.");
      }
      bytes = bytes.subspan(written);
    }
    if (!FlushFileBuffers(file.get()) || !file.close() ||
        !MoveFileExW(temporary.c_str(), path.c_str(),
                     MOVEFILE_WRITE_THROUGH | (creating ? 0 : MOVEFILE_REPLACE_EXISTING))) {
      throw std::runtime_error("Could not save the output file.");
    }
#else
    while (!bytes.empty()) {
      const auto written = ::write(file.get(), bytes.data(), bytes.size());
      if (written < 0 && errno == EINTR) {
        continue;
      }
      if (written <= 0) {
        throw std::runtime_error("Could not write the output file.");
      }
      bytes = bytes.subspan(static_cast<std::size_t>(written));
    }
    if (fsync(file.get()) != 0 || !file.close()) {
      throw std::runtime_error("Could not flush the output file.");
    }
    if (creating) {
      if (::link(temporary.c_str(), path.c_str()) != 0) {
        throw std::runtime_error("Could not create the output file.");
      }
      (void) ::unlink(temporary.c_str());
    } else {
      fs::rename(temporary, path);
    }
#endif
  } catch (...) {
    file.close();
    std::error_code ignored;
    fs::remove(temporary, ignored);
    throw;
  }
}

void write_decrypted_note(const fs::path& path, const crypto::KeyBytes& key,
                          std::span<const std::uint8_t> sealed) {
  auto plaintext = crypto::decrypt(key, crypto::deserialize(sealed));
  try {
    write_local_file(path, plaintext, FileWriteMode::create);
  } catch (...) {
    crypto::wipe(plaintext);
    throw;
  }
  crypto::wipe(plaintext);
}

}  // namespace note_share::client
