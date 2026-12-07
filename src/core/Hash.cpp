// CaseLens Lite - src/core/Hash.cpp
// SHA-256 hashing via Windows CNG / Bcrypt.lib.

#include <caselens/Errors.hpp>
#include <caselens/Hash.hpp>

#include <array>
#include <cstdio>
#include <fstream>
#include <vector>

#include <windows.h>
#include <bcrypt.h>

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

namespace caselens {
namespace {

class AlgorithmHandle {
public:
    AlgorithmHandle() {
        const NTSTATUS status = BCryptOpenAlgorithmProvider(
            &handle_, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
        if (!NT_SUCCESS(status)) {
            throw CaseLensError(ErrorCode::HashInvalid, "cannot open SHA-256 provider");
        }
    }

    ~AlgorithmHandle() {
        if (handle_ != nullptr) {
            BCryptCloseAlgorithmProvider(handle_, 0);
        }
    }

    AlgorithmHandle(const AlgorithmHandle&) = delete;
    AlgorithmHandle& operator=(const AlgorithmHandle&) = delete;

    BCRYPT_ALG_HANDLE get() const noexcept { return handle_; }

private:
    BCRYPT_ALG_HANDLE handle_ = nullptr;
};

class HashHandle {
public:
    HashHandle(BCRYPT_ALG_HANDLE algorithm, const std::vector<unsigned char>& object)
        : object_(object) {
        const NTSTATUS status = BCryptCreateHash(
            algorithm, &handle_, object_.data(),
            static_cast<ULONG>(object_.size()), nullptr, 0, 0);
        if (!NT_SUCCESS(status)) {
            throw CaseLensError(ErrorCode::HashInvalid, "cannot create SHA-256 hash");
        }
    }

    ~HashHandle() {
        if (handle_ != nullptr) {
            BCryptDestroyHash(handle_);
        }
    }

    HashHandle(const HashHandle&) = delete;
    HashHandle& operator=(const HashHandle&) = delete;

    void update(const void* data, std::size_t size) {
        if (size == 0) {
            return;
        }
        const NTSTATUS status = BCryptHashData(
            handle_, static_cast<PUCHAR>(const_cast<void*>(data)),
            static_cast<ULONG>(size), 0);
        if (!NT_SUCCESS(status)) {
            throw CaseLensError(ErrorCode::HashInvalid, "SHA-256 update failed");
        }
    }

    std::string finish() {
        std::array<unsigned char, 32> digest{};
        const NTSTATUS status = BCryptFinishHash(handle_, digest.data(),
                                                 static_cast<ULONG>(digest.size()), 0);
        if (!NT_SUCCESS(status)) {
            throw CaseLensError(ErrorCode::HashInvalid, "SHA-256 finalization failed");
        }
        static const char* hex = "0123456789abcdef";
        std::string result;
        result.reserve(digest.size() * 2);
        for (const unsigned char byte : digest) {
            result.push_back(hex[byte >> 4]);
            result.push_back(hex[byte & 0x0F]);
        }
        return result;
    }

private:
    BCRYPT_HASH_HANDLE handle_ = nullptr;
    std::vector<unsigned char> object_;
};

std::vector<unsigned char> objectLength(BCRYPT_ALG_HANDLE algorithm) {
    ULONG length = 0;
    ULONG written = 0;
    const NTSTATUS status = BCryptGetProperty(
        algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&length),
        sizeof(length), &written, 0);
    if (!NT_SUCCESS(status) || length == 0) {
        throw CaseLensError(ErrorCode::HashInvalid, "cannot query SHA-256 object length");
    }
    return std::vector<unsigned char>(length);
}

} // namespace

std::string Hash::sha256Bytes(const void* data, std::size_t size) {
    AlgorithmHandle algorithm;
    HashHandle hash(algorithm.get(), objectLength(algorithm.get()));
    hash.update(data, size);
    return hash.finish();
}

std::string Hash::sha256String(const std::string& text) {
    return sha256Bytes(text.data(), text.size());
}

std::string Hash::sha256File(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw CaseLensError(ErrorCode::HashInvalid,
                            "cannot open file for hashing: " + path.u8string());
    }

    AlgorithmHandle algorithm;
    HashHandle hash(algorithm.get(), objectLength(algorithm.get()));

    std::array<char, 65536> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize count = input.gcount();
        if (count > 0) {
            hash.update(buffer.data(), static_cast<std::size_t>(count));
        }
    }
    if (!input.eof()) {
        throw CaseLensError(ErrorCode::HashInvalid,
                            "read failure while hashing: " + path.u8string());
    }
    return hash.finish();
}

} // namespace caselens
