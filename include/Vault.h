#ifndef VAULT_H
#define VAULT_H

#include <string>
#include <vector>
#include <thread>
#include <iostream>
#include <filesystem>

#include "KeyManager.h"
#include "FileEncryptor.h"
#include "AccessControl.h"
#include "Logger.h"
#include "TaskQueue.h"
#include "User.h"

namespace fs = std::filesystem;

// Vault is the top-level orchestrator: it wires together key
// management, encryption, access control and logging - mirroring
// how a real product stacks HSM + KMS + Encryption + DAM together.
class Vault {
private:
    KeyManager keyManager;
    AccessControl accessControl;
    Logger logger;
    std::string vaultDir;

public:
    Vault(const std::string& keyStorePath, const std::string& logPath, const std::string& vaultDirectory)
        : keyManager(keyStorePath), logger(logPath), vaultDir(vaultDirectory) {
        fs::create_directories(vaultDir);
    }

    AccessControl& access() { return accessControl; }
    Logger& log() { return logger; }
    KeyManager& keys() { return keyManager; }

    // Encrypts one file, requires OPERATOR permission or higher.
    bool encryptFile(const std::string& username, const std::string& filePath) {
        if (!accessControl.authorize(username, AccessLevel::OPERATOR)) {
            logger.log(username, "ENCRYPT_DENIED", filePath);
            std::cout << "Access denied: " << username << " lacks OPERATOR permission.\n";
            return false;
        }
        if (!fs::exists(filePath)) {
            std::cout << "File not found: " << filePath << "\n";
            return false;
        }

        std::string fileId = fs::path(filePath).filename().string();
        std::string hexKey = keyManager.generateKey(fileId);
        std::string outputPath = vaultDir + "/" + fileId + ".enc";

        try {
            FileEncryptor::encrypt(filePath, outputPath, hexKey);
            logger.log(username, "ENCRYPT_SUCCESS", fileId);
            std::cout << "Encrypted -> " << outputPath << " (key stored under id: " << fileId << ")\n";
            return true;
        } catch (const std::exception& e) {
            logger.log(username, "ENCRYPT_ERROR", std::string(e.what()));
            std::cout << "Encryption failed: " << e.what() << "\n";
            return false;
        }
    }

    // Decrypts one file, requires OPERATOR permission or higher.
    bool decryptFile(const std::string& username, const std::string& fileId, const std::string& outputPath) {
        if (!accessControl.authorize(username, AccessLevel::OPERATOR)) {
            logger.log(username, "DECRYPT_DENIED", fileId);
            std::cout << "Access denied: " << username << " lacks OPERATOR permission.\n";
            return false;
        }
        if (!keyManager.hasKey(fileId)) {
            std::cout << "No key found for file id: " << fileId << "\n";
            return false;
        }

        std::string encryptedPath = vaultDir + "/" + fileId + ".enc";
        std::string hexKey = keyManager.getKey(fileId);

        try {
            FileEncryptor::decrypt(encryptedPath, outputPath, hexKey);
            logger.log(username, "DECRYPT_SUCCESS", fileId);
            std::cout << "Decrypted -> " << outputPath << "\n";
            return true;
        } catch (const std::exception& e) {
            logger.log(username, "DECRYPT_ERROR", std::string(e.what()));
            std::cout << "Decryption failed: " << e.what() << "\n";
            return false;
        }
    }

    // Encrypts a batch of files in parallel using a fixed pool of worker
    // threads pulling from a shared, thread-safe TaskQueue.
    void encryptBatch(const std::string& username, const std::vector<std::string>& filePaths, unsigned int numThreads = 4) {
        if (!accessControl.authorize(username, AccessLevel::OPERATOR)) {
            std::cout << "Access denied: " << username << " lacks OPERATOR permission.\n";
            return;
        }

        TaskQueue queue;
        for (const auto& path : filePaths) {
            queue.push({path, "encrypt"});
        }

        auto worker = [this, &queue, &username]() {
            while (auto task = queue.pop()) {
                encryptFile(username, task->filePath);
            }
        };

        std::vector<std::thread> pool;
        unsigned int threadCount = std::min<unsigned int>(numThreads, std::max<unsigned int>(1, filePaths.size()));
        for (unsigned int i = 0; i < threadCount; ++i) {
            pool.emplace_back(worker);
        }
        for (auto& t : pool) {
            t.join();
        }
        std::cout << "Batch encryption complete: " << filePaths.size()
                  << " file(s) using " << threadCount << " thread(s).\n";
    }
};

#endif
