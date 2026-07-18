#include <iostream>
#include <string>
#include <vector>
#include <sstream>
#include "../include/Vault.h"

void printMenu() {
    std::cout << "\n===== SecureVault =====\n"
              << "1. Register user\n"
              << "2. Encrypt a file\n"
              << "3. Decrypt a file\n"
              << "4. Batch-encrypt multiple files (multithreaded)\n"
              << "5. View recent activity log\n"
              << "6. Switch current user\n"
              << "7. Exit\n"
              << "Choice: ";
}

AccessLevel parseLevel(const std::string& s) {
    if (s == "1" || s == "VIEWER") return AccessLevel::VIEWER;
    if (s == "2" || s == "OPERATOR") return AccessLevel::OPERATOR;
    return AccessLevel::ADMIN;
}

int main() {
    Vault vault("keys/keystore.txt", "logs/activity.log", "vault_files");

    // Seed a default admin so the demo is usable immediately.
    vault.access().registerUser("admin", AccessLevel::ADMIN);
    std::cout << "SecureVault initialized. Default admin user: 'admin'\n";

    std::string currentUser = "admin";
    std::cout << "Logged in as: " << currentUser << "\n";

    int choice = 0;
    while (true) {
        printMenu();
        std::cin >> choice;
        std::cin.ignore();

        if (choice == 1) {
            std::string uname, levelStr;
            std::cout << "New username: ";
            std::getline(std::cin, uname);
            std::cout << "Access level (1=VIEWER, 2=OPERATOR, 3=ADMIN): ";
            std::getline(std::cin, levelStr);
            bool ok = vault.access().registerUser(uname, parseLevel(levelStr));
            std::cout << (ok ? "User registered.\n" : "User already exists.\n");

        } else if (choice == 2) {
            std::string path;
            std::cout << "File path to encrypt: ";
            std::getline(std::cin, path);
            vault.encryptFile(currentUser, path);

        } else if (choice == 3) {
            std::string fileId, outPath;
            std::cout << "File id (original filename used at encrypt time): ";
            std::getline(std::cin, fileId);
            std::cout << "Output path for decrypted file: ";
            std::getline(std::cin, outPath);
            vault.decryptFile(currentUser, fileId, outPath);

        } else if (choice == 4) {
            std::string line;
            std::cout << "Enter file paths separated by commas: ";
            std::getline(std::cin, line);
            std::vector<std::string> paths;
            std::stringstream ss(line);
            std::string item;
            while (std::getline(ss, item, ',')) {
                paths.push_back(item);
            }
            vault.encryptBatch(currentUser, paths);

        } else if (choice == 5) {
            vault.log().printRecent(20);

        } else if (choice == 6) {
            std::string uname;
            std::cout << "Switch to username: ";
            std::getline(std::cin, uname);
            if (vault.access().userExists(uname)) {
                currentUser = uname;
                std::cout << "Now logged in as: " << currentUser
                          << " (role: " << vault.access().getUserRole(currentUser) << ")\n";
            } else {
                std::cout << "No such user. Register them first (option 1).\n";
            }

        } else if (choice == 7) {
            std::cout << "Exiting SecureVault.\n";
            break;

        } else {
            std::cout << "Invalid choice.\n";
        }
    }

    return 0;
}
