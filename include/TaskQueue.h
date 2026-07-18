#ifndef TASK_QUEUE_H
#define TASK_QUEUE_H

#include <queue>
#include <mutex>
#include <string>
#include <optional>

// Represents one unit of work: encrypt or decrypt a single file.
struct EncryptionTask {
    std::string filePath;
    std::string mode; // "encrypt" or "decrypt"
};

// Thread-safe FIFO queue that multiple worker threads pull tasks from.
// This is what lets SecureVault encrypt a whole batch of files in
// parallel instead of one at a time (demonstrates multithreading + STL).
class TaskQueue {
private:
    std::queue<EncryptionTask> tasks;
    mutable std::mutex queueMutex;

public:
    void push(const EncryptionTask& task) {
        std::lock_guard<std::mutex> lock(queueMutex);
        tasks.push(task);
    }

    // Returns std::nullopt when the queue is empty (no blocking).
    std::optional<EncryptionTask> pop() {
        std::lock_guard<std::mutex> lock(queueMutex);
        if (tasks.empty()) return std::nullopt;
        EncryptionTask task = tasks.front();
        tasks.pop();
        return task;
    }

    bool empty() const {
        std::lock_guard<std::mutex> lock(queueMutex);
        return tasks.empty();
    }
};

#endif
