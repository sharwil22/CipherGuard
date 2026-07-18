#ifndef USER_H
#define USER_H

#include <string>

// Access levels used for simple role-based access control (RBAC)
enum class AccessLevel {
    VIEWER = 1,   // can only decrypt/read files they own
    OPERATOR = 2, // can encrypt and decrypt files
    ADMIN = 3     // can manage users and view all logs
};

class User {
private:
    std::string username;
    AccessLevel level;

public:
    User(const std::string& name, AccessLevel lvl)
        : username(name), level(lvl) {}

    std::string getUsername() const { return username; }
    AccessLevel getAccessLevel() const { return level; }

    bool hasPermission(AccessLevel required) const {
        return static_cast<int>(level) >= static_cast<int>(required);
    }

    static std::string levelToString(AccessLevel lvl) {
        switch (lvl) {
            case AccessLevel::VIEWER: return "VIEWER";
            case AccessLevel::OPERATOR: return "OPERATOR";
            case AccessLevel::ADMIN: return "ADMIN";
        }
        return "UNKNOWN";
    }
};

#endif
