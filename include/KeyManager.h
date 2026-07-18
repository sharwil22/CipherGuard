#ifndef KEY_MANAGER_H
#define KEY_MANAGER_H

#include <string>
#include <unordered_map>
#include <mutex>
#include <random>
#include <fstream>
#include <sstream>
#include <iomanip>

// KeyManager centrally generates, stores, and retrieves symmetric
// encryption keys - a simplified software analogue of a Key
// Management System (KMS) sitting on top of an HSM.
class KeyManager {
private:
    std::unordered_map<std::string, std::string> keyStore; // fileId -> hex key
    mutable std::mutex keyMutex;
    std::string keyStoreFile;

    static std::string toHex(const std::string& raw) {
        std::ostringstream oss;
        for (unsigned char c : raw) {
            oss << std::hex << std::setw(2) << std::setfill('0') << (int)c;
        }
        return oss.str();
    }

public:
    explicit KeyManager(const std::string& storeFile) : keyStoreFile(storeFile) {
        loadFromDisk();
    }

    // Generates a pseudo-random 16-byte key for a given fileId and stores it.
    std::string generateKey(const std::string& fileId, size_t keyLength = 16) {
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<int> dist(0, 255);

        std::string rawKey;
        rawKey.reserve(keyLength);
        for (size_t i = 0; i < keyLength; ++i) {
            rawKey.push_back(static_cast<char>(dist(gen)));
        }

        std::string hexKey = toHex(rawKey);

        {
            std::lock_guard<std::mutex> lock(keyMutex);
            keyStore[fileId] = hexKey;
        }
        saveToDisk();
        return hexKey;
    }

    bool hasKey(const std::string& fileId) const {
        std::lock_guard<std::mutex> lock(keyMutex);
        return keyStore.find(fileId) != keyStore.end();
    }

    std::string getKey(const std::string& fileId) const {
        std::lock_guard<std::mutex> lock(keyMutex);
        auto it = keyStore.find(fileId);
        if (it == keyStore.end()) return "";
        return it->second;
    }

    size_t keyCount() const {
        std::lock_guard<std::mutex> lock(keyMutex);
        return keyStore.size();
    }

private:
    // Persists the key store to disk so keys survive across runs.
    // NOTE: for a real product, keys would live inside a hardware
    // security boundary (HSM), never in a plaintext file like this.
    void saveToDisk() {
        std::lock_guard<std::mutex> lock(keyMutex);
        std::ofstream out(keyStoreFile, std::ios::trunc);
        for (const auto& pair : keyStore) {
            out << pair.first << " " << pair.second << "\n";
        }
    }

    void loadFromDisk() {
        std::ifstream in(keyStoreFile);
        if (!in.is_open()) return;
        std::string fileId, hexKey;
        while (in >> fileId >> hexKey) {
            keyStore[fileId] = hexKey;
        }
    }
};

#endif
