#ifndef ACCESS_CONTROL_H
#define ACCESS_CONTROL_H

#include <unordered_map>
#include <string>
#include <mutex>
#include "User.h"

// Manages registered users and checks permissions before any
// sensitive operation (encrypt/decrypt/key access) is allowed.
class AccessControl {
private:
    std::unordered_map<std::string, User> users; // username -> User
    mutable std::mutex accessMutex; // protects 'users' in multithreaded use

public:
    bool registerUser(const std::string& username, AccessLevel level) {
        std::lock_guard<std::mutex> lock(accessMutex);
        if (users.find(username) != users.end()) return false; // already exists
        users.emplace(username, User(username, level));
        return true;
    }

    bool userExists(const std::string& username) const {
        std::lock_guard<std::mutex> lock(accessMutex);
        return users.find(username) != users.end();
    }

    bool authorize(const std::string& username, AccessLevel required) const {
        std::lock_guard<std::mutex> lock(accessMutex);
        auto it = users.find(username);
        if (it == users.end()) return false;
        return it->second.hasPermission(required);
    }

    std::string getUserRole(const std::string& username) const {
        std::lock_guard<std::mutex> lock(accessMutex);
        auto it = users.find(username);
        if (it == users.end()) return "UNKNOWN";
        return User::levelToString(it->second.getAccessLevel());
    }
};

#endif
