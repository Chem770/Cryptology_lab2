#include "vault.hpp"

#include "local_file.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>

namespace note_share::client {
namespace {

using Bytes = std::vector<std::uint8_t>;
namespace fs = std::filesystem;

constexpr unsigned long long kOperations = 2;
constexpr std::size_t kMemory = 64 * 1024 * 1024;
constexpr std::size_t kMaxVaultBytes = 16 * 1024 * 1024;
// Magic and version, then Argon2id, operations, and memory in MiB (big endian).
constexpr std::array<std::uint8_t, 8> kFormat{'N', 'S', 'V', 1, crypto_pwhash_ALG_ARGON2ID13,
                                              kOperations, 0, kMemory / (1024 * 1024)};
constexpr auto kSaltOffset = kFormat.size();
constexpr auto kNonceOffset = kSaltOffset + crypto_pwhash_SALTBYTES;
constexpr auto kHeaderSize = kNonceOffset + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
constexpr auto kTagSize = crypto_aead_xchacha20poly1305_ietf_ABYTES;
constexpr auto kMaxPlainBytes = kMaxVaultBytes - kHeaderSize - kTagSize;
using Header = std::array<std::uint8_t, kHeaderSize>;

void initialize_sodium() {
  if (sodium_init() < 0) {
    throw std::runtime_error("Could not initialize libsodium for the vault.");
  }
}

Bytes read_vault(const fs::path& path) {
  std::ifstream input(path, std::ios::binary | std::ios::ate);
  const auto size = input.tellg();
  if (size < static_cast<std::streamoff>(kHeaderSize + kTagSize) ||
      size > static_cast<std::streamoff>(kMaxVaultBytes)) {
    throw std::runtime_error("Could not read the vault or its size is invalid.");
  }
  Bytes bytes(static_cast<std::size_t>(size));
  if (!input.seekg(0).read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(size))) {
    throw std::runtime_error("Could not read the vault.");
  }
  return bytes;
}

struct Plaintext {
  explicit Plaintext(std::size_t size) : bytes(size) {}
  ~Plaintext() { crypto::wipe(bytes); }
  Bytes bytes;
};

void put_size(Bytes& bytes, std::size_t size) {
  for (int shift = 0; shift < 32; shift += 8) {
    bytes.push_back(static_cast<std::uint8_t>(size >> shift));
  }
}

void put_id(Bytes& bytes, std::string_view id) {
  put_size(bytes, id.size());
  bytes.insert(bytes.end(), id.begin(), id.end());
}

class Reader {
 public:
  explicit Reader(std::span<const std::uint8_t> bytes) : remaining_(bytes) {}

  std::span<const std::uint8_t> read(std::size_t size) {
    if (size > remaining_.size()) {
      throw std::runtime_error("Vault contents are truncated.");
    }
    const auto value = remaining_.first(size);
    remaining_ = remaining_.subspan(size);
    return value;
  }

  std::size_t size() {
    const auto input = read(4);
    std::uint32_t result = 0;
    for (unsigned i = 0; i < 4; ++i) {
      result |= static_cast<std::uint32_t>(input[i]) << (i * 8);
    }
    return result;
  }

  std::string id() {
    const auto input = read(size());
    if (input.empty()) {
      throw std::runtime_error("Vault contains an empty ID.");
    }
    return {reinterpret_cast<const char*>(input.data()), input.size()};
  }

  template <std::size_t Size>
  void read_into(std::array<std::uint8_t, Size>& output) {
    const auto input = read(Size);
    std::ranges::copy(input, output.begin());
  }

  bool done() const { return remaining_.empty(); }

 private:
  std::span<const std::uint8_t> remaining_;
};

}  // namespace

struct Vault::Data {
  crypto::KeyPair identity{};
  bool registered = false;
  std::map<std::string, crypto::KeyBytes, std::less<>> notes;
  std::map<std::string, PendingUpload, std::less<>> pending;

  ~Data() {
    crypto::wipe(identity.secret_key);
    for (auto& [id, key] : notes) {
      crypto::wipe(key);
    }
    for (auto& [id, upload] : pending) {
      crypto::wipe(upload.key);
    }
  }

  void encode(Plaintext& plaintext) const {
    auto size = identity.public_key.size() + identity.secret_key.size() + 1 + 4 + 4;
    for (const auto& [id, key] : notes) {
      size += 4 + id.size() + key.size();
    }
    for (const auto& [id, upload] : pending) {
      size += 4 + id.size() + upload.key.size() + upload.ciphertext_hash.size();
    }
    if (size > kMaxPlainBytes) {
      throw std::runtime_error("Vault exceeds its size limit.");
    }

    auto& out = plaintext.bytes;
    out.reserve(size);
    out.insert(out.end(), identity.public_key.begin(), identity.public_key.end());
    out.insert(out.end(), identity.secret_key.begin(), identity.secret_key.end());
    out.push_back(registered ? 1 : 0);
    put_size(out, notes.size());
    for (const auto& [id, key] : notes) {
      put_id(out, id);
      out.insert(out.end(), key.begin(), key.end());
    }
    put_size(out, pending.size());
    for (const auto& [id, upload] : pending) {
      put_id(out, id);
      out.insert(out.end(), upload.key.begin(), upload.key.end());
      out.insert(out.end(), upload.ciphertext_hash.begin(), upload.ciphertext_hash.end());
    }
  }

  void decode(std::span<const std::uint8_t> plaintext) {
    Reader reader(plaintext);
    reader.read_into(identity.public_key);
    reader.read_into(identity.secret_key);
    const auto flag = reader.read(1).front();
    if (flag > 1) {
      throw std::runtime_error("Vault registration state is invalid.");
    }
    registered = flag == 1;

    const auto note_count = reader.size();
    for (std::size_t i = 0; i < note_count; ++i) {
      const auto [entry, inserted] = notes.try_emplace(reader.id());
      if (!inserted) {
        throw std::runtime_error("Vault contains duplicate note IDs.");
      }
      reader.read_into(entry->second);
    }
    const auto pending_count = reader.size();
    for (std::size_t i = 0; i < pending_count; ++i) {
      const auto [entry, inserted] = pending.try_emplace(reader.id());
      if (!inserted) {
        throw std::runtime_error("Vault contains duplicate pending upload IDs.");
      }
      reader.read_into(entry->second.key);
      reader.read_into(entry->second.ciphertext_hash);
    }
    if (!reader.done()) {
      throw std::runtime_error("Vault contains unexpected data.");
    }
  }
};

struct Vault::State {
  explicit State(const fs::path& filename) : path(filename), lock(path) {}
  ~State() { crypto::wipe(key); }

  void derive_key(std::string_view password) {
    if (password.empty() ||
        crypto_pwhash(key.data(), key.size(), password.data(), password.size(),
                      header.data() + kSaltOffset, kOperations, kMemory, crypto_pwhash_ALG_ARGON2ID13) != 0) {
      throw std::runtime_error("Could not derive the vault key.");
    }
  }

  void save(const Data& value, bool creating) {
    Plaintext plaintext(0);
    value.encode(plaintext);
    randombytes_buf(header.data() + kNonceOffset, header.size() - kNonceOffset);
    Bytes bytes(kHeaderSize + plaintext.bytes.size() + kTagSize);
    std::ranges::copy(header, bytes.begin());
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            bytes.data() + kHeaderSize, nullptr, plaintext.bytes.data(), plaintext.bytes.size(),
            header.data(), header.size(), nullptr, header.data() + kNonceOffset, key.data()) != 0) {
      throw std::runtime_error("Could not encrypt the vault.");
    }
    write_local_file(path, bytes, creating ? FileWriteMode::create : FileWriteMode::replace);
  }

  fs::path path;
  LocalFileLock lock;
  Header header{};
  std::array<std::uint8_t, crypto_aead_xchacha20poly1305_ietf_KEYBYTES> key{};
  std::unique_ptr<Data> data = std::make_unique<Data>();
};

fs::path default_vault_directory() {
#ifdef _WIN32
  const auto* home = _wgetenv(L"LOCALAPPDATA");
  const fs::path directory = home ? fs::path(home) : fs::path{};
  if (directory.is_absolute()) {
    return directory / "note_share" / "vaults";
  }
#else
#if !defined(__APPLE__)
  if (const auto* xdg = std::getenv("XDG_DATA_HOME"); xdg && fs::path(xdg).is_absolute()) {
    return fs::path(xdg) / "note_share" / "vaults";
  }
#endif
  const auto* home = std::getenv("HOME");
  if (home && fs::path(home).is_absolute()) {
#ifdef __APPLE__
    return fs::path(home) / "Library" / "Application Support" / "note_share" / "vaults";
#else
    return fs::path(home) / ".local" / "share" / "note_share" / "vaults";
#endif
  }
#endif
  throw std::runtime_error("Could not determine the local vault directory.");
}

fs::path Vault::profile_path(const fs::path& directory, std::string_view origin, std::string_view account) {
  if (origin.empty() || account.empty() || origin.find('\0') != std::string_view::npos ||
      account.find('\0') != std::string_view::npos) {
    throw std::invalid_argument("A server and an account are required for the vault profile.");
  }
  initialize_sodium();
  std::string profile(origin);
  profile.push_back('\0');
  profile.append(account);
  std::array<unsigned char, 32> digest{};
  crypto_generichash(digest.data(), digest.size(), reinterpret_cast<const unsigned char*>(profile.data()),
                     profile.size(), nullptr, 0);
  std::array<char, 65> filename{};
  sodium_bin2hex(filename.data(), filename.size(), digest.data(), digest.size());
  return directory / (std::string(filename.data()) + ".vault");
}

Vault::Vault(std::unique_ptr<State> state) : state_(std::move(state)) {}
Vault::~Vault() = default;

std::unique_ptr<Vault> Vault::create(const fs::path& path, std::string_view password) {
  initialize_sodium();
  if (!path.parent_path().empty()) {
    fs::create_directories(path.parent_path());
  }
  auto state = std::make_unique<State>(path);
  if (fs::exists(path)) {
    throw std::runtime_error("A vault already exists for this profile.");
  }
  std::ranges::copy(kFormat, state->header.begin());
  randombytes_buf(state->header.data() + kSaltOffset, crypto_pwhash_SALTBYTES);
  state->derive_key(password);
  auto& identity = state->data->identity;
  if (crypto_kx_keypair(identity.public_key.data(), identity.secret_key.data()) != 0) {
    throw std::runtime_error("Could not generate the vault identity.");
  }
  state->save(*state->data, true);
  return std::unique_ptr<Vault>(new Vault(std::move(state)));
}

std::unique_ptr<Vault> Vault::open(const fs::path& path, std::string_view password) {
  if (!fs::exists(path)) {
    return nullptr;
  }
  initialize_sodium();
  auto state = std::make_unique<State>(path);
  const auto bytes = read_vault(path);
  if (!std::ranges::equal(kFormat, std::span(bytes).first(kFormat.size()))) {
    throw std::runtime_error("Unsupported or damaged vault header.");
  }
  std::ranges::copy(std::span(bytes).first(kHeaderSize), state->header.begin());
  state->derive_key(password);

  Plaintext plaintext(bytes.size() - kHeaderSize - kTagSize);
  if (crypto_aead_xchacha20poly1305_ietf_decrypt(
          plaintext.bytes.data(), nullptr, nullptr, bytes.data() + kHeaderSize, bytes.size() - kHeaderSize,
          state->header.data(), state->header.size(), state->header.data() + kNonceOffset, state->key.data()) != 0) {
    throw std::runtime_error("Vault password is incorrect or the vault is damaged.");
  }
  state->data->decode(plaintext.bytes);
  return std::unique_ptr<Vault>(new Vault(std::move(state)));
}

const crypto::KeyPair& Vault::key_pair() const { return state_->data->identity; }
bool Vault::public_key_registered() const { return state_->data->registered; }

void Vault::update(std::unique_ptr<Data> data) {
  state_->save(*data, false);
  state_->data = std::move(data);
}

void Vault::mark_public_key_registered() {
  if (!public_key_registered()) {
    auto next = std::make_unique<Data>(*state_->data);
    next->registered = true;
    update(std::move(next));
  }
}

const crypto::KeyBytes* Vault::find_note_key(std::string_view note_id) const {
  const auto entry = state_->data->notes.find(note_id);
  return entry == state_->data->notes.end() ? nullptr : &entry->second;
}

const PendingUpload* Vault::find_pending_upload(std::string_view pending_id) const {
  const auto entry = state_->data->pending.find(pending_id);
  return entry == state_->data->pending.end() ? nullptr : &entry->second;
}

void Vault::add_pending_upload(std::string_view pending_id, const PendingUpload& upload) {
  if (pending_id.empty() || find_pending_upload(pending_id)) {
    throw std::invalid_argument("Pending upload ID is empty or already exists.");
  }
  auto next = std::make_unique<Data>(*state_->data);
  next->pending.emplace(std::string(pending_id), upload);
  update(std::move(next));
}

void Vault::attach_note_key(std::string_view pending_id, std::string_view note_id) {
  if (note_id.empty() || find_note_key(note_id) || !find_pending_upload(pending_id)) {
    throw std::invalid_argument("Cannot attach the pending upload to this note ID.");
  }
  auto next = std::make_unique<Data>(*state_->data);
  const auto pending = next->pending.find(pending_id);
  next->notes.emplace(std::string(note_id), pending->second.key);
  crypto::wipe(pending->second.key);
  next->pending.erase(pending);
  update(std::move(next));
}

void Vault::remove_note_key(std::string_view note_id) {
  if (find_note_key(note_id)) {
    auto next = std::make_unique<Data>(*state_->data);
    const auto entry = next->notes.find(note_id);
    crypto::wipe(entry->second);
    next->notes.erase(entry);
    update(std::move(next));
  }
}

}  // namespace note_share::client
