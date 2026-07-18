#ifndef LOGGER_H
#define LOGGER_H

#include <string>
#include <fstream>
#include <iostream>
#include <mutex>
#include <vector>
#include <ctime>

// Thread-safe logger that records every security-relevant action
// (login attempts, key generation, encrypt/decrypt calls) with a
// timestamp - similar in spirit to JISA's Database Activity Monitoring (DAM).
class Logger {
private:
    std::string logFilePath;
    mutable std::mutex logMutex;
    std::vector<std::string> inMemoryLog; // recent logs, viewable at runtime

    static std::string currentTimestamp() {
        std::time_t now = std::time(nullptr);
        char buf[64];
        std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", std::localtime(&now));
        return std::string(buf);
    }

public:
    explicit Logger(const std::string& path) : logFilePath(path) {
        loadFromDisk();
    }

    void log(const std::string& username, const std::string& action, const std::string& detail) {
        std::lock_guard<std::mutex> lock(logMutex);
        std::string entry = "[" + currentTimestamp() + "] user=" + username +
                             " action=" + action + " detail=" + detail;
        inMemoryLog.push_back(entry);

        std::ofstream out(logFilePath, std::ios::app);
        if (out.is_open()) {
            out << entry << "\n";
        }
    }

    void printRecent(size_t count) const {
        std::lock_guard<std::mutex> lock(logMutex);
        size_t start = inMemoryLog.size() > count ? inMemoryLog.size() - count : 0;
        for (size_t i = start; i < inMemoryLog.size(); ++i) {
            std::cout << inMemoryLog[i] << "\n";
        }
        if (inMemoryLog.empty()) {
            std::cout << "(no activity logged yet)\n";
        }
    }

private:
    void loadFromDisk() {
        std::ifstream in(logFilePath);
        if (!in.is_open()) return;
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty()) inMemoryLog.push_back(line);
        }
    }
};

#endif
