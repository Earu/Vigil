#pragma once

#include <dbus/dbus.h>

#include <climits>
#include <cstdint>
#include <cstring>
#include <string>
#include <sys/types.h>
#include <vector>

namespace vigil_dbus {

constexpr size_t kMaxRequestJson = 1024 * 1024;
constexpr size_t kMaxClientDataHash = 64;
constexpr size_t kMaxOrigin = 4096;
constexpr const char* kCallSignature = "saysa{sv}";

struct CallArgs {
    std::string requestJson;
    std::vector<uint8_t> clientDataHash;
    std::string origin;
};

struct PeerCredentials {
    int64_t uid = -1;
    int64_t pid = -1;
    int pidfd = -1;
};

inline bool ParseCall(DBusMessage* msg, CallArgs* call) {
    if (!dbus_message_has_signature(msg, kCallSignature)) return false;
    DBusMessageIter iter;
    if (!dbus_message_iter_init(msg, &iter)) return false;

    const char* json = nullptr;
    dbus_message_iter_get_basic(&iter, &json);
    if (!json || strlen(json) > kMaxRequestJson) return false;

    if (!dbus_message_iter_next(&iter)) return false;
    DBusMessageIter bytes;
    dbus_message_iter_recurse(&iter, &bytes);
    const uint8_t* hash = nullptr;
    int length = 0;
    if (dbus_message_iter_get_arg_type(&bytes) == DBUS_TYPE_BYTE) {
        dbus_message_iter_get_fixed_array(&bytes, &hash, &length);
    }
    if (length < 0 || static_cast<size_t>(length) > kMaxClientDataHash || (length > 0 && !hash)) return false;

    if (!dbus_message_iter_next(&iter)) return false;
    const char* origin = nullptr;
    dbus_message_iter_get_basic(&iter, &origin);
    if (!origin || strlen(origin) > kMaxOrigin) return false;

    call->requestJson = json;
    if (length > 0) call->clientDataHash.assign(hash, hash + length);
    else call->clientDataHash.clear();
    call->origin = origin;
    return true;
}

inline bool ParseCredentials(DBusMessage* reply, PeerCredentials* creds) {
    DBusMessageIter iter;
    if (!dbus_message_has_signature(reply, "a{sv}") || !dbus_message_iter_init(reply, &iter)) return false;
    DBusMessageIter entries;
    dbus_message_iter_recurse(&iter, &entries);
    while (dbus_message_iter_get_arg_type(&entries) == DBUS_TYPE_DICT_ENTRY) {
        DBusMessageIter entry;
        dbus_message_iter_recurse(&entries, &entry);
        const char* key = nullptr;
        dbus_message_iter_get_basic(&entry, &key);
        dbus_message_iter_next(&entry);
        DBusMessageIter value;
        dbus_message_iter_recurse(&entry, &value);
        const int type = dbus_message_iter_get_arg_type(&value);
        if (key && strcmp(key, "UnixUserID") == 0 && type == DBUS_TYPE_UINT32) {
            dbus_uint32_t number = 0;
            dbus_message_iter_get_basic(&value, &number);
            creds->uid = number;
        } else if (key && strcmp(key, "ProcessID") == 0 && type == DBUS_TYPE_UINT32) {
            dbus_uint32_t number = 0;
            dbus_message_iter_get_basic(&value, &number);
            creds->pid = number;
        } else if (key && strcmp(key, "ProcessFD") == 0 && type == DBUS_TYPE_UNIX_FD && creds->pidfd < 0) {
            int fd = -1;
            dbus_message_iter_get_basic(&value, &fd);
            creds->pidfd = fd;
        }
        dbus_message_iter_next(&entries);
    }
    return true;
}

inline bool ParseFdinfoPid(const char* text, size_t size, pid_t* pid) {
    size_t line = 0;
    while (line < size) {
        size_t end = line;
        while (end < size && text[end] != '\n') end++;
        if (end - line >= 4 && memcmp(text + line, "Pid:", 4) == 0) {
            size_t i = line + 4;
            while (i < end && (text[i] == ' ' || text[i] == '\t')) i++;
            const size_t digits = i;
            int64_t value = 0;
            while (i < end && text[i] >= '0' && text[i] <= '9') {
                value = value * 10 + (text[i] - '0');
                if (value > INT_MAX) return false;
                i++;
            }
            if (i == digits) return false;
            while (i < end && (text[i] == ' ' || text[i] == '\t' || text[i] == '\r')) i++;
            if (i != end || value <= 0) return false;
            *pid = static_cast<pid_t>(value);
            return true;
        }
        line = end + 1;
    }
    return false;
}

inline bool TrustedCaller(int64_t uid, const std::string& exe, int64_t ownUid, const std::vector<std::string>& executables) {
    if (uid < 0 || uid != ownUid || exe.empty()) return false;
    for (const std::string& trusted : executables) {
        if (exe == trusted) return true;
    }
    return false;
}

}
