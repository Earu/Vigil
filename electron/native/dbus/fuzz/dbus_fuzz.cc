#include <cassert>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <unistd.h>
#include <vector>

#include "../src/dbus_parse.h"

namespace {

void Must(bool ok) {
    if (!ok) abort();
}

class Reader {
public:
    Reader(const uint8_t* data, size_t size) : data_(data), size_(size) {}

    uint8_t Byte() { return pos_ < size_ ? data_[pos_++] : 0; }
    uint16_t U16() { return static_cast<uint16_t>(Byte() << 8 | Byte()); }
    uint32_t U32() { return static_cast<uint32_t>(U16()) << 16 | U16(); }
    uint64_t U64() { return static_cast<uint64_t>(U32()) << 32 | U32(); }

    std::string Text(size_t length) {
        const size_t left = size_ - pos_;
        std::string unit = left ? std::string(left, 'a') : std::string("a");
        for (size_t i = 0; i < left; ++i) unit[i] = static_cast<char>('!' + data_[pos_ + i] % 94);
        std::string text;
        text.reserve(length);
        while (text.size() + unit.size() <= length) text += unit;
        text.append(unit, 0, length - text.size());
        return text;
    }

    std::vector<uint8_t> Bytes(size_t length) {
        std::vector<uint8_t> bytes(length);
        const size_t left = size_ - pos_;
        for (size_t i = 0; i < length; ++i) bytes[i] = left ? data_[pos_ + i % left] : static_cast<uint8_t>(i);
        return bytes;
    }

    const uint8_t* Rest() const { return data_ + pos_; }
    size_t Left() const { return size_ - pos_; }

private:
    const uint8_t* data_;
    size_t size_;
    size_t pos_ = 0;
};

DBusMessage* NewCall() {
    DBusMessage* msg = dbus_message_new_method_call("earu.vigil.Fuzz", "/fuzz", "earu.vigil.Fuzz", "Call");
    Must(msg != nullptr);
    return msg;
}

void AppendString(DBusMessageIter* iter, const std::string& text) {
    const char* value = text.c_str();
    Must(dbus_message_iter_append_basic(iter, DBUS_TYPE_STRING, &value));
}

void AppendBytes(DBusMessageIter* iter, const std::vector<uint8_t>& bytes) {
    DBusMessageIter array;
    Must(dbus_message_iter_open_container(iter, DBUS_TYPE_ARRAY, "y", &array));
    const uint8_t* data = bytes.data();
    Must(dbus_message_iter_append_fixed_array(&array, DBUS_TYPE_BYTE, &data, static_cast<int>(bytes.size())));
    Must(dbus_message_iter_close_container(iter, &array));
}

void AppendOptions(DBusMessageIter* iter, bool withEntry) {
    DBusMessageIter dict;
    Must(dbus_message_iter_open_container(iter, DBUS_TYPE_ARRAY, "{sv}", &dict));
    if (withEntry) {
        DBusMessageIter entry;
        DBusMessageIter variant;
        const char* key = "user_consented";
        const dbus_bool_t value = TRUE;
        Must(dbus_message_iter_open_container(&dict, DBUS_TYPE_DICT_ENTRY, nullptr, &entry));
        Must(dbus_message_iter_append_basic(&entry, DBUS_TYPE_STRING, &key));
        Must(dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "b", &variant));
        Must(dbus_message_iter_append_basic(&variant, DBUS_TYPE_BOOLEAN, &value));
        Must(dbus_message_iter_close_container(&entry, &variant));
        Must(dbus_message_iter_close_container(&dict, &entry));
    }
    Must(dbus_message_iter_close_container(iter, &dict));
}

struct BuiltCall {
    DBusMessage* msg = nullptr;
    std::string signature;
    std::string json;
    std::vector<uint8_t> hash;
    std::string origin;
};

size_t Length(Reader& in, size_t limit, size_t spread, uint8_t odds) {
    const uint8_t pick = in.Byte() % odds;
    if (pick == 0) return limit;
    if (pick == 1) return limit + 1;
    return in.U16() % spread;
}

BuiltCall BuildCall(Reader& in, uint8_t shape) {
    BuiltCall built;
    const size_t jsonLength = Length(in, vigil_dbus::kMaxRequestJson, 2048, 64);
    const size_t hashLength = Length(in, vigil_dbus::kMaxClientDataHash, 80, 4);
    const size_t originLength = Length(in, vigil_dbus::kMaxOrigin, 5000, 4);
    built.json = in.Text(jsonLength);
    built.hash = in.Bytes(hashLength);
    built.origin = in.Text(originLength);
    built.msg = NewCall();

    DBusMessageIter iter;
    dbus_message_iter_init_append(built.msg, &iter);
    if (!(shape & 0x01)) {
        AppendString(&iter, built.json);
        built.signature += "s";
    }
    if (shape & 0x02) {
        AppendString(&iter, built.origin);
        built.signature += "s";
    } else if (!(shape & 0x04)) {
        AppendBytes(&iter, built.hash);
        built.signature += "ay";
    }
    if (!(shape & 0x08)) {
        AppendString(&iter, built.origin);
        built.signature += "s";
    }
    if (!(shape & 0x10)) {
        AppendOptions(&iter, shape & 0x40);
        built.signature += "a{sv}";
    }
    if (shape & 0x20) {
        const dbus_uint32_t extra = 7;
        Must(dbus_message_iter_append_basic(&iter, DBUS_TYPE_UINT32, &extra));
        built.signature += "u";
    }
    assert(built.signature == dbus_message_get_signature(built.msg) && "the harness built a different signature than it meant to");
    return built;
}

void CheckAccepted(const vigil_dbus::CallArgs& args) {
    assert(args.requestJson.size() <= vigil_dbus::kMaxRequestJson && "an oversized request was accepted");
    assert(args.clientDataHash.size() <= vigil_dbus::kMaxClientDataHash && "an oversized hash was accepted");
    assert(args.origin.size() <= vigil_dbus::kMaxOrigin && "an oversized origin was accepted");
    assert(args.requestJson.find('\0') == std::string::npos && "a request carries a NUL");
    assert(args.origin.find('\0') == std::string::npos && "an origin carries a NUL");
}

void FuzzCall(Reader& in) {
    const uint8_t shape = in.Byte();
    BuiltCall built = BuildCall(in, shape);
    vigil_dbus::CallArgs args;
    const bool parsed = vigil_dbus::ParseCall(built.msg, &args);
    const bool expected = built.signature == vigil_dbus::kCallSignature &&
        built.json.size() <= vigil_dbus::kMaxRequestJson &&
        built.hash.size() <= vigil_dbus::kMaxClientDataHash &&
        built.origin.size() <= vigil_dbus::kMaxOrigin;
    assert(parsed == expected && "the call parser disagrees with the signature and limits");
    if (parsed) {
        CheckAccepted(args);
        assert(args.requestJson == built.json && "the request did not round-trip");
        assert(args.clientDataHash == built.hash && "the hash did not round-trip");
        assert(args.origin == built.origin && "the origin did not round-trip");
    }
    dbus_message_unref(built.msg);
}

void FuzzWire(Reader& in) {
    const uint8_t shape = in.Byte() & 0x7f;
    BuiltCall built = BuildCall(in, shape);
    dbus_message_set_serial(built.msg, 1);
    char* wire = nullptr;
    int length = 0;
    Must(dbus_message_marshal(built.msg, &wire, &length) && length > 0);
    dbus_message_unref(built.msg);

    const int mutations = in.Byte() % 16;
    for (int i = 0; i < mutations; ++i) {
        const size_t offset = in.U16() % static_cast<size_t>(length);
        wire[offset] = static_cast<char>(in.Byte());
    }
    const int cut = in.Byte() % 4 == 0 ? in.U16() % length : length;

    DBusError error;
    dbus_error_init(&error);
    DBusMessage* msg = dbus_message_demarshal(wire, cut, &error);
    dbus_free(wire);
    if (!msg) {
        dbus_error_free(&error);
        return;
    }
    vigil_dbus::CallArgs args;
    if (vigil_dbus::ParseCall(msg, &args)) {
        assert(dbus_message_has_signature(msg, vigil_dbus::kCallSignature) && "a call with another signature was accepted");
        CheckAccepted(args);
    }
    vigil_dbus::PeerCredentials creds;
    vigil_dbus::ParseCredentials(msg, &creds);
    if (creds.pidfd >= 0) close(creds.pidfd);
    dbus_message_unref(msg);
}

int DevNull() {
    static const int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    Must(fd >= 0);
    return fd;
}

void FuzzCredentials(Reader& in) {
    const uint8_t shape = in.Byte();
    DBusMessage* msg = NewCall();
    DBusMessageIter iter;
    dbus_message_iter_init_append(msg, &iter);
    if (shape & 0x01) {
        AppendString(&iter, "a{sv}");
        vigil_dbus::PeerCredentials creds;
        assert(!vigil_dbus::ParseCredentials(msg, &creds) && "a reply with another signature was parsed");
        assert(creds.uid == -1 && creds.pid == -1 && creds.pidfd == -1 && "a refused reply changed the credentials");
        dbus_message_unref(msg);
        return;
    }

    int64_t uid = -1;
    int64_t pid = -1;
    bool pidfd = false;
    DBusMessageIter dict;
    Must(dbus_message_iter_open_container(&iter, DBUS_TYPE_ARRAY, "{sv}", &dict));
    const int entries = in.Byte() % 8;
    for (int i = 0; i < entries; ++i) {
        static const char* const kKeys[] = {"UnixUserID", "ProcessID", "ProcessFD", "LinuxSecurityLabel"};
        const uint8_t keyChoice = in.Byte() % 5;
        const std::string key = keyChoice < 4 ? kKeys[keyChoice] : in.Text(in.Byte() % 16);
        const uint8_t type = in.Byte() % 5;

        DBusMessageIter entry;
        DBusMessageIter variant;
        Must(dbus_message_iter_open_container(&dict, DBUS_TYPE_DICT_ENTRY, nullptr, &entry));
        AppendString(&entry, key);
        if (type == 0) {
            const dbus_uint32_t value = in.U32();
            Must(dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "u", &variant));
            Must(dbus_message_iter_append_basic(&variant, DBUS_TYPE_UINT32, &value));
            if (key == "UnixUserID") uid = value;
            if (key == "ProcessID") pid = value;
        } else if (type == 1) {
            const dbus_int32_t value = static_cast<dbus_int32_t>(in.U32());
            Must(dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "i", &variant));
            Must(dbus_message_iter_append_basic(&variant, DBUS_TYPE_INT32, &value));
        } else if (type == 2) {
            const dbus_uint64_t value = in.U64();
            Must(dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "t", &variant));
            Must(dbus_message_iter_append_basic(&variant, DBUS_TYPE_UINT64, &value));
        } else if (type == 3) {
            Must(dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "s", &variant));
            AppendString(&variant, in.Text(in.Byte() % 32));
        } else {
            const int fd = DevNull();
            Must(dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "h", &variant));
            Must(dbus_message_iter_append_basic(&variant, DBUS_TYPE_UNIX_FD, &fd));
            if (key == "ProcessFD") pidfd = true;
        }
        Must(dbus_message_iter_close_container(&entry, &variant));
        Must(dbus_message_iter_close_container(&dict, &entry));
    }
    Must(dbus_message_iter_close_container(&iter, &dict));

    vigil_dbus::PeerCredentials creds;
    assert(vigil_dbus::ParseCredentials(msg, &creds) && "a well-formed reply was refused");
    assert(creds.uid == uid && "the uid disagrees with the reference");
    assert(creds.pid == pid && "the pid disagrees with the reference");
    assert((creds.pidfd >= 0) == pidfd && "the pidfd disagrees with the reference");
    if (creds.pidfd >= 0) {
        assert(creds.pidfd != DevNull() && "the pidfd was not duplicated");
        close(creds.pidfd);
    }
    dbus_message_unref(msg);
}

bool ReferencePid(const std::string& text, pid_t* pid) {
    size_t start = 0;
    while (start <= text.size()) {
        size_t end = text.find('\n', start);
        if (end == std::string::npos) end = text.size();
        const std::string line = text.substr(start, end - start);
        if (line.rfind("Pid:", 0) == 0) {
            std::string value = line.substr(4);
            const size_t first = value.find_first_not_of(" \t");
            if (first == std::string::npos) return false;
            const size_t last = value.find_last_not_of(" \t\r");
            value = value.substr(first, last - first + 1);
            if (value.empty() || value.find_first_not_of("0123456789") != std::string::npos) return false;
            const long long number = std::strtoll(value.c_str(), nullptr, 10);
            if (number <= 0 || number > INT_MAX) return false;
            *pid = static_cast<pid_t>(number);
            return true;
        }
        if (end == text.size()) break;
        start = end + 1;
    }
    return false;
}

void FuzzFdinfo(Reader& in) {
    const std::string text(reinterpret_cast<const char*>(in.Rest()), in.Left());
    pid_t parsed = 0;
    pid_t expected = 0;
    const bool accepted = vigil_dbus::ParseFdinfoPid(text.data(), text.size(), &parsed);
    assert(accepted == ReferencePid(text, &expected) && "the fdinfo parser disagrees with the reference");
    if (accepted) assert(parsed == expected && parsed > 0 && "the fdinfo parser read another pid");
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    Reader in(data + 1, size - 1);
    switch (data[0] % 4) {
        case 0: FuzzCall(in); break;
        case 1: FuzzWire(in); break;
        case 2: FuzzCredentials(in); break;
        default: FuzzFdinfo(in); break;
    }
    return 0;
}
