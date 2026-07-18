#ifndef FILE_ENCRYPTOR_H
#define FILE_ENCRYPTOR_H

#include <string>
#include <vector>
#include <fstream>
#include <stdexcept>

// FileEncryptor implements a simple XOR stream cipher.
//
// EDUCATIONAL NOTE: This is NOT production-grade cryptography (that
// would use AES-GCM via a vetted library such as OpenSSL, exactly
// what a real HSM/KMS product like JISA's CryptoBind would use).
// The goal here is to demonstrate the *architecture* of a key-based
// encryption pipeline - key generation, key storage, stream
// processing, and file I/O - using core C++ (STL, bitwise ops,
// file streams) without external dependencies.
class FileEncryptor {
public:
    // XORs every byte of the input file against a repeating key stream
    // and writes the result to the output file. Because XOR is its own
    // inverse, calling this twice with the same key restores the original
    // file - so the same function serves as both encrypt() and decrypt().
    static void xorProcess(const std::string& inputPath,
                            const std::string& outputPath,
                            const std::string& hexKey) {
        std::vector<unsigned char> key = hexToBytes(hexKey);
        if (key.empty()) {
            throw std::runtime_error("Encryption key is empty or invalid");
        }

        std::ifstream in(inputPath, std::ios::binary);
        if (!in.is_open()) {
            throw std::runtime_error("Could not open input file: " + inputPath);
        }
        std::ofstream out(outputPath, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            throw std::runtime_error("Could not open output file: " + outputPath);
        }

        char byte;
        size_t keyIndex = 0;
        while (in.get(byte)) {
            unsigned char processed = static_cast<unsigned char>(byte) ^ key[keyIndex % key.size()];
            out.put(static_cast<char>(processed));
            ++keyIndex;
        }
    }

    static void encrypt(const std::string& inputPath, const std::string& outputPath, const std::string& hexKey) {
        xorProcess(inputPath, outputPath, hexKey);
    }

    static void decrypt(const std::string& inputPath, const std::string& outputPath, const std::string& hexKey) {
        xorProcess(inputPath, outputPath, hexKey);
    }

private:
    static std::vector<unsigned char> hexToBytes(const std::string& hex) {
        std::vector<unsigned char> bytes;
        bytes.reserve(hex.size() / 2);
        for (size_t i = 0; i + 1 < hex.size(); i += 2) {
            std::string byteStr = hex.substr(i, 2);
            unsigned char byte = static_cast<unsigned char>(strtol(byteStr.c_str(), nullptr, 16));
            bytes.push_back(byte);
        }
        return bytes;
    }
};

#endif
