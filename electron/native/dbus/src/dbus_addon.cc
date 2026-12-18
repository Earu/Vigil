#include <napi.h>
#include <dbus/dbus.h>

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <poll.h>
#include <string>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "dbus_parse.h"

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

namespace {

constexpr size_t kMaxPending = 16;
constexpr int kMaxRefusedNotices = 4;
constexpr int kCredentialsTimeoutMs = 2000;

const char* const kCreateMethod = "CreatePublicKeyCredential";
const char* const kGetMethod = "GetPublicKeyCredential";
const char* const kInvalidArgs = "org.freedesktop.DBus.Error.InvalidArgs";
const char* const kUnknownMethod = "org.freedesktop.DBus.Error.UnknownMethod";
const char* const kLimitsExceeded = "org.freedesktop.DBus.Error.LimitsExceeded";

struct Call {
    uint32_t id = 0;
    std::string method;
    std::string requestJson;
    std::vector<uint8_t> clientDataHash;
    std::string origin;
    int64_t uid = -1;
    std::string exe;
    std::string path;
};

struct Watch {
    bool active = false;
    std::string sender;
    std::string iface;
    std::string member;
    std::string pathPrefix;
};

struct Server {
    DBusConnection* conn = nullptr;
    std::string path;
    std::string iface;
    Watch watch;
    std::vector<std::string> trusted;
    int wake[2] = {-1, -1};
    std::thread thread;
    std::atomic<bool> running{false};
    Napi::ThreadSafeFunction tsfn;
    std::mutex mutex;
    std::map<uint32_t, DBusMessage*> pending;
    std::deque<DBusMessage*> outbox;
};

Server* g_server = nullptr;
std::atomic<uint32_t> g_nextId{1};
std::atomic<int> g_refusedQueued{0};

bool StillPending(uint32_t id) {
    if (!g_server) return false;
    std::lock_guard<std::mutex> lock(g_server->mutex);
    return g_server->pending.count(id) > 0;
}

void Wake(Server* s) {
    const char byte = 1;
    ssize_t ignored = write(s->wake[1], &byte, 1);
    (void)ignored;
}

void Drain(int fd) {
    char buffer[64];
    while (read(fd, buffer, sizeof buffer) > 0) {
    }
}

void SendError(DBusConnection* conn, DBusMessage* call, const char* name, const char* message) {
    if (dbus_message_get_no_reply(call)) return;
    DBusMessage* reply = dbus_message_new_error(call, name, message);
    if (!reply) return;
    dbus_connection_send(conn, reply, nullptr);
    dbus_message_unref(reply);
}

std::string IntrospectXml(const std::string& iface) {
    const std::string method =
        "<arg type=\"s\" direction=\"in\"/><arg type=\"ay\" direction=\"in\"/>"
        "<arg type=\"s\" direction=\"in\"/><arg type=\"a{sv}\" direction=\"in\"/>"
        "<arg type=\"a{sv}\" direction=\"out\"/>";
    return std::string(DBUS_INTROSPECT_1_0_XML_DOCTYPE_DECL_NODE) +
        "<node><interface name=\"" + iface + "\">"
        "<method name=\"" + kCreateMethod + "\">" + method + "</method>"
        "<method name=\"" + kGetMethod + "\">" + method + "</method>"
        "</interface></node>";
}

void SendIntrospection(Server* s, DBusMessage* call) {
    DBusMessage* reply = dbus_message_new_method_return(call);
    if (!reply) return;
    const std::string xml = IntrospectXml(s->iface);
    const char* text = xml.c_str();
    if (dbus_message_append_args(reply, DBUS_TYPE_STRING, &text, DBUS_TYPE_INVALID)) {
        dbus_connection_send(s->conn, reply, nullptr);
    }
    dbus_message_unref(reply);
}

bool ParseCall(DBusMessage* msg, Call* call) {
    vigil_dbus::CallArgs args;
    if (!vigil_dbus::ParseCall(msg, &args)) return false;
    call->requestJson = std::move(args.requestJson);
    call->clientDataHash = std::move(args.clientDataHash);
    call->origin = std::move(args.origin);
    return true;
}

bool ReadPidFromPidfd(int pidfd, pid_t* pid) {
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fdinfo/%d", pidfd);
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char text[4096];
    size_t size = 0;
    while (size < sizeof text) {
        const ssize_t got = read(fd, text + size, sizeof text - size);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        size += static_cast<size_t>(got);
    }
    close(fd);
    return vigil_dbus::ParseFdinfoPid(text, size, pid);
}

int OpenPidfd(pid_t pid) {
    return static_cast<int>(syscall(SYS_pidfd_open, pid, 0));
}

bool PidfdAlive(int pidfd) {
    struct pollfd entry = {pidfd, POLLIN, 0};
    return poll(&entry, 1, 0) == 0;
}

std::string ExecutableOf(pid_t pid) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/exe", static_cast<int>(pid));
    char target[PATH_MAX];
    ssize_t length = readlink(path, target, sizeof target - 1);
    if (length <= 0) return "";
    return std::string(target, static_cast<size_t>(length));
}

bool QueryCredentials(Server* s, const char* sender, vigil_dbus::PeerCredentials* creds) {
    DBusMessage* query = dbus_message_new_method_call(
        DBUS_SERVICE_DBUS, DBUS_PATH_DBUS, DBUS_INTERFACE_DBUS, "GetConnectionCredentials");
    if (!query) return false;
    if (!dbus_message_append_args(query, DBUS_TYPE_STRING, &sender, DBUS_TYPE_INVALID)) {
        dbus_message_unref(query);
        return false;
    }
    DBusError error;
    dbus_error_init(&error);
    DBusMessage* reply = dbus_connection_send_with_reply_and_block(s->conn, query, kCredentialsTimeoutMs, &error);
    dbus_message_unref(query);
    if (!reply) {
        dbus_error_free(&error);
        return false;
    }
    const bool parsed = vigil_dbus::ParseCredentials(reply, creds);
    dbus_message_unref(reply);
    return parsed;
}

void IdentifySender(Server* s, const char* sender, Call* call) {
    vigil_dbus::PeerCredentials first;
    if (!QueryCredentials(s, sender, &first)) {
        if (first.pidfd >= 0) close(first.pidfd);
        return;
    }
    call->uid = first.uid;

    if (first.pidfd >= 0) {
        pid_t fromFd = 0;
        if (ReadPidFromPidfd(first.pidfd, &fromFd)) {
            std::string exe = ExecutableOf(fromFd);
            if (PidfdAlive(first.pidfd)) call->exe = exe;
        }
        close(first.pidfd);
        return;
    }

    if (first.pid <= 0 || first.pid > INT_MAX) return;
    const pid_t pid = static_cast<pid_t>(first.pid);
    const int pidfd = OpenPidfd(pid);
    if (pidfd < 0) return;
    std::string exe = ExecutableOf(pid);
    vigil_dbus::PeerCredentials again;
    const bool unchanged = QueryCredentials(s, sender, &again) && again.pid == first.pid && again.uid == first.uid;
    if (again.pidfd >= 0) close(again.pidfd);
    if (unchanged && PidfdAlive(pidfd)) call->exe = exe;
    close(pidfd);
}

void Deliver(Napi::Env env, Napi::Function callback, Call* call) {
    const bool event = call->method == "signal" || call->method == "refused";
    if (call->method == "refused") g_refusedQueued--;
    const bool current = event ? g_server != nullptr : StillPending(call->id);
    if (env != nullptr && callback != nullptr && current) {
        Napi::Object object = Napi::Object::New(env);
        object.Set("method", Napi::String::New(env, call->method));
        if (call->method == "signal") {
            object.Set("path", Napi::String::New(env, call->path));
        } else if (call->method == "refused") {
            object.Set("exe", Napi::String::New(env, call->exe));
        } else {
            object.Set("id", Napi::Number::New(env, call->id));
            object.Set("requestJson", Napi::String::New(env, call->requestJson));
            object.Set("clientDataHash", Napi::Buffer<uint8_t>::Copy(env, call->clientDataHash.data(), call->clientDataHash.size()));
            object.Set("origin", Napi::String::New(env, call->origin));
            object.Set("uid", Napi::Number::New(env, static_cast<double>(call->uid)));
            object.Set("exe", Napi::String::New(env, call->exe));
        }
        callback.Call({object});
    }
    delete call;
}

std::string NameOwner(Server* s, const std::string& name) {
    DBusMessage* query = dbus_message_new_method_call(
        DBUS_SERVICE_DBUS, DBUS_PATH_DBUS, DBUS_INTERFACE_DBUS, "GetNameOwner");
    if (!query) return "";
    const char* text = name.c_str();
    if (!dbus_message_append_args(query, DBUS_TYPE_STRING, &text, DBUS_TYPE_INVALID)) {
        dbus_message_unref(query);
        return "";
    }
    DBusError error;
    dbus_error_init(&error);
    DBusMessage* reply = dbus_connection_send_with_reply_and_block(s->conn, query, kCredentialsTimeoutMs, &error);
    dbus_message_unref(query);
    if (!reply) {
        dbus_error_free(&error);
        return "";
    }
    const char* owner = nullptr;
    std::string result;
    if (dbus_message_get_args(reply, &error, DBUS_TYPE_STRING, &owner, DBUS_TYPE_INVALID) && owner) result = owner;
    dbus_error_free(&error);
    dbus_message_unref(reply);
    return result;
}

void HandleSignal(Server* s, DBusMessage* msg) {
    const Watch& watch = s->watch;
    if (!watch.active || !dbus_message_is_signal(msg, watch.iface.c_str(), watch.member.c_str())) return;
    const char* path = dbus_message_get_path(msg);
    const char* sender = dbus_message_get_sender(msg);
    if (!path || !sender || strncmp(path, watch.pathPrefix.c_str(), watch.pathPrefix.size()) != 0) return;
    if (NameOwner(s, watch.sender) != sender) return;
    auto* call = new Call();
    call->method = "signal";
    call->path = path;
    if (s->tsfn.NonBlockingCall(call, Deliver) != napi_ok) delete call;
}

void HandleMessage(Server* s, DBusMessage* msg) {
    const int type = dbus_message_get_type(msg);
    if (type == DBUS_MESSAGE_TYPE_SIGNAL) {
        HandleSignal(s, msg);
        return;
    }
    if (type != DBUS_MESSAGE_TYPE_METHOD_CALL) return;
    const char* path = dbus_message_get_path(msg);
    const char* iface = dbus_message_get_interface(msg);
    const char* member = dbus_message_get_member(msg);
    const char* sender = dbus_message_get_sender(msg);
    if (!path || !member || !sender || s->path != path) {
        SendError(s->conn, msg, kUnknownMethod, "No such object");
        return;
    }
    if (iface && strcmp(iface, DBUS_INTERFACE_INTROSPECTABLE) == 0 && strcmp(member, "Introspect") == 0) {
        SendIntrospection(s, msg);
        return;
    }
    if (!iface || s->iface != iface || (strcmp(member, kCreateMethod) != 0 && strcmp(member, kGetMethod) != 0)) {
        SendError(s->conn, msg, kUnknownMethod, "No such method");
        return;
    }

    auto* call = new Call();
    call->method = strcmp(member, kCreateMethod) == 0 ? "create" : "get";
    if (!ParseCall(msg, call)) {
        delete call;
        SendError(s->conn, msg, kInvalidArgs, "Malformed request");
        return;
    }
    IdentifySender(s, sender, call);
    if (!vigil_dbus::TrustedCaller(call->uid, call->exe, static_cast<int64_t>(getuid()), s->trusted)) {
        SendError(s->conn, msg, DBUS_ERROR_ACCESS_DENIED, "Caller not trusted");
        call->method = "refused";
        if (g_refusedQueued.fetch_add(1) >= kMaxRefusedNotices) {
            g_refusedQueued--;
            delete call;
        } else if (s->tsfn.NonBlockingCall(call, Deliver) != napi_ok) {
            g_refusedQueued--;
            delete call;
        }
        return;
    }
    {
        std::lock_guard<std::mutex> lock(s->mutex);
        if (s->pending.size() >= kMaxPending) {
            delete call;
            SendError(s->conn, msg, kLimitsExceeded, "Too many requests");
            return;
        }
        call->id = g_nextId++;
        if (call->id == 0) call->id = g_nextId++;
        dbus_message_ref(msg);
        s->pending[call->id] = msg;
    }
    if (s->tsfn.NonBlockingCall(call, Deliver) != napi_ok) {
        std::lock_guard<std::mutex> lock(s->mutex);
        auto it = s->pending.find(call->id);
        if (it != s->pending.end()) {
            SendError(s->conn, it->second, DBUS_ERROR_FAILED, "Unavailable");
            dbus_message_unref(it->second);
            s->pending.erase(it);
        }
        delete call;
    }
}

void FlushOutbox(Server* s) {
    std::deque<DBusMessage*> ready;
    {
        std::lock_guard<std::mutex> lock(s->mutex);
        ready.swap(s->outbox);
    }
    for (DBusMessage* reply : ready) {
        dbus_connection_send(s->conn, reply, nullptr);
        dbus_message_unref(reply);
    }
    if (!ready.empty()) dbus_connection_flush(s->conn);
}

void Loop(Server* s) {
    int busFd = -1;
    dbus_connection_get_unix_fd(s->conn, &busFd);
    while (s->running.load()) {
        FlushOutbox(s);
        DBusMessage* msg = nullptr;
        while ((msg = dbus_connection_pop_message(s->conn)) != nullptr) {
            HandleMessage(s, msg);
            dbus_message_unref(msg);
        }
        if (dbus_connection_has_messages_to_send(s->conn)) dbus_connection_flush(s->conn);
        if (!dbus_connection_get_is_connected(s->conn)) break;

        struct pollfd fds[2] = {{busFd, POLLIN, 0}, {s->wake[0], POLLIN, 0}};
        int ready = poll(fds, 2, 1000);
        if (ready < 0 && errno != EINTR) break;
        if (fds[1].revents & POLLIN) Drain(s->wake[0]);
        if (!dbus_connection_read_write(s->conn, 0)) break;
    }
    s->running.store(false);
}

bool ValidUtf8(const std::string& text) {
    DBusError error;
    dbus_error_init(&error);
    const bool valid = dbus_validate_utf8(text.c_str(), &error) == TRUE;
    dbus_error_free(&error);
    return valid;
}

bool AppendDict(DBusMessage* reply, Napi::Array fields) {
    DBusMessageIter iter;
    DBusMessageIter dict;
    dbus_message_iter_init_append(reply, &iter);
    if (!dbus_message_iter_open_container(&iter, DBUS_TYPE_ARRAY, "{sv}", &dict)) return false;
    for (uint32_t i = 0; i < fields.Length(); i++) {
        Napi::Value item = fields.Get(i);
        if (!item.IsArray()) return false;
        Napi::Array pair = item.As<Napi::Array>();
        if (pair.Length() != 2 || !pair.Get(0u).IsString()) return false;
        const std::string key = pair.Get(0u).As<Napi::String>().Utf8Value();
        Napi::Value value = pair.Get(1u);
        const char* keyText = key.c_str();

        DBusMessageIter entry;
        DBusMessageIter variant;
        if (!ValidUtf8(key)) return false;
        if (!dbus_message_iter_open_container(&dict, DBUS_TYPE_DICT_ENTRY, nullptr, &entry)) return false;
        if (!dbus_message_iter_append_basic(&entry, DBUS_TYPE_STRING, &keyText)) return false;
        if (value.IsBuffer()) {
            Napi::Buffer<uint8_t> buffer = value.As<Napi::Buffer<uint8_t>>();
            DBusMessageIter array;
            const uint8_t* data = buffer.Data();
            if (!dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "ay", &variant)) return false;
            if (!dbus_message_iter_open_container(&variant, DBUS_TYPE_ARRAY, "y", &array)) return false;
            if (!dbus_message_iter_append_fixed_array(&array, DBUS_TYPE_BYTE, &data, static_cast<int>(buffer.Length()))) return false;
            if (!dbus_message_iter_close_container(&variant, &array)) return false;
        } else if (value.IsString()) {
            const std::string text = value.As<Napi::String>().Utf8Value();
            if (!ValidUtf8(text)) return false;
            const char* textPtr = text.c_str();
            if (!dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "s", &variant)) return false;
            if (!dbus_message_iter_append_basic(&variant, DBUS_TYPE_STRING, &textPtr)) return false;
        } else {
            return false;
        }
        if (!dbus_message_iter_close_container(&entry, &variant)) return false;
        if (!dbus_message_iter_close_container(&dict, &entry)) return false;
    }
    return dbus_message_iter_close_container(&iter, &dict) == TRUE;
}

DBusMessage* TakePending(Server* s, uint32_t id) {
    std::lock_guard<std::mutex> lock(s->mutex);
    auto it = s->pending.find(id);
    if (it == s->pending.end()) return nullptr;
    DBusMessage* call = it->second;
    s->pending.erase(it);
    return call;
}

void Queue(Server* s, DBusMessage* reply) {
    {
        std::lock_guard<std::mutex> lock(s->mutex);
        s->outbox.push_back(reply);
    }
    Wake(s);
}

void Shutdown(Server* s) {
    s->running.store(false);
    if (s->wake[1] >= 0) Wake(s);
    if (s->thread.joinable()) s->thread.join();
    for (auto& entry : s->pending) dbus_message_unref(entry.second);
    s->pending.clear();
    for (DBusMessage* reply : s->outbox) dbus_message_unref(reply);
    s->outbox.clear();
    if (s->conn) {
        dbus_connection_close(s->conn);
        dbus_connection_unref(s->conn);
        s->conn = nullptr;
    }
    for (int& fd : s->wake) {
        if (fd >= 0) close(fd);
        fd = -1;
    }
    if (s->tsfn) s->tsfn.Release();
}

Napi::Value Fail(Napi::Env env, const std::string& message, bool nameTaken = false) {
    Napi::Object result = Napi::Object::New(env);
    result.Set("error", Napi::String::New(env, message));
    if (nameTaken) result.Set("nameTaken", Napi::Boolean::New(env, true));
    return result;
}

bool ReadWatch(Napi::Value value, Watch* watch) {
    if (!value.IsObject()) return false;
    Napi::Object object = value.As<Napi::Object>();
    const char* keys[] = {"sender", "interface", "member", "pathPrefix"};
    std::string* fields[] = {&watch->sender, &watch->iface, &watch->member, &watch->pathPrefix};
    for (size_t i = 0; i < 4; i++) {
        Napi::Value field = object.Get(keys[i]);
        if (!field.IsString()) return false;
        *fields[i] = field.As<Napi::String>().Utf8Value();
    }
    DBusError error;
    dbus_error_init(&error);
    const bool valid = dbus_validate_bus_name(watch->sender.c_str(), &error) &&
        dbus_validate_interface(watch->iface.c_str(), &error) &&
        dbus_validate_member(watch->member.c_str(), &error) &&
        watch->pathPrefix.size() > 1 && watch->pathPrefix.size() < 256 && watch->pathPrefix[0] == '/' &&
        watch->pathPrefix.find_first_not_of(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_/") == std::string::npos;
    dbus_error_free(&error);
    return valid;
}

bool AddWatch(Server* s, Watch watch) {
    std::string space = watch.pathPrefix.substr(0, watch.pathPrefix.rfind('/'));
    if (space.empty()) space = "/";
    DBusError error;
    dbus_error_init(&error);
    if (!dbus_validate_path(space.c_str(), &error)) {
        dbus_error_free(&error);
        return false;
    }
    const std::string rule = "type='signal',sender='" + watch.sender + "',interface='" + watch.iface +
        "',member='" + watch.member + "',path_namespace='" + space + "'";
    dbus_bus_add_match(s->conn, rule.c_str(), &error);
    const bool added = !dbus_error_is_set(&error);
    dbus_error_free(&error);
    if (!added) return false;
    watch.active = true;
    s->watch = watch;
    return true;
}

Napi::Value Start(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (g_server) return Fail(env, "already started");
    if (info.Length() < 5 || !info[0].IsString() || !info[1].IsString() || !info[2].IsString() || !info[3].IsArray() ||
        !info[4].IsFunction()) {
        return Fail(env, "bad arguments");
    }
    const std::string name = info[0].As<Napi::String>().Utf8Value();
    const std::string path = info[1].As<Napi::String>().Utf8Value();
    const std::string iface = info[2].As<Napi::String>().Utf8Value();
    std::vector<std::string> trusted;
    Napi::Array callers = info[3].As<Napi::Array>();
    for (uint32_t i = 0; i < callers.Length(); i++) {
        Napi::Value caller = callers.Get(i);
        if (!caller.IsString()) return Fail(env, "invalid trusted caller");
        std::string exe = caller.As<Napi::String>().Utf8Value();
        if (exe.empty() || exe[0] != '/') return Fail(env, "invalid trusted caller");
        trusted.push_back(std::move(exe));
    }
    if (trusted.empty()) return Fail(env, "no trusted callers");
    Watch watch;
    const bool wantsWatch = info.Length() > 5 && !info[5].IsUndefined();
    if (wantsWatch && !ReadWatch(info[5], &watch)) return Fail(env, "invalid watch");
    DBusError error;
    dbus_error_init(&error);
    if (!dbus_validate_bus_name(name.c_str(), &error) || !dbus_validate_path(path.c_str(), &error) ||
        !dbus_validate_interface(iface.c_str(), &error)) {
        dbus_error_free(&error);
        return Fail(env, "invalid name");
    }

    dbus_threads_init_default();
    auto* s = new Server();
    s->path = path;
    s->iface = iface;
    s->trusted = std::move(trusted);
    s->conn = dbus_bus_get_private(DBUS_BUS_SESSION, &error);
    if (!s->conn) {
        std::string message = error.message ? error.message : "no session bus";
        dbus_error_free(&error);
        delete s;
        return Fail(env, message);
    }
    dbus_connection_set_exit_on_disconnect(s->conn, FALSE);

    int owned = dbus_bus_request_name(s->conn, name.c_str(), DBUS_NAME_FLAG_DO_NOT_QUEUE, &error);
    if (owned != DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER) {
        const bool failed = dbus_error_is_set(&error);
        std::string message = failed && error.message ? error.message : "name is owned by another process";
        dbus_error_free(&error);
        Shutdown(s);
        delete s;
        return Fail(env, message, !failed && owned == DBUS_REQUEST_NAME_REPLY_EXISTS);
    }

    DBusMessage* reload = dbus_message_new_method_call(DBUS_SERVICE_DBUS, DBUS_PATH_DBUS, DBUS_INTERFACE_DBUS, "ReloadConfig");
    if (reload) {
        dbus_message_set_no_reply(reload, TRUE);
        dbus_connection_send(s->conn, reload, nullptr);
        dbus_message_unref(reload);
    }

    if (pipe2(s->wake, O_CLOEXEC | O_NONBLOCK) != 0) {
        Shutdown(s);
        delete s;
        return Fail(env, "pipe failed");
    }
    const bool watching = wantsWatch && AddWatch(s, watch);
    s->tsfn = Napi::ThreadSafeFunction::New(env, info[4].As<Napi::Function>(), "vigil_dbus", 0, 1);
    s->tsfn.Unref(env);
    s->running.store(true);
    s->thread = std::thread(Loop, s);
    g_server = s;

    Napi::Object result = Napi::Object::New(env);
    result.Set("ok", Napi::Boolean::New(env, true));
    result.Set("watching", Napi::Boolean::New(env, watching));
    return result;
}

Napi::Value Reply(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (!g_server || info.Length() < 2 || !info[0].IsNumber() || !info[1].IsArray()) return Napi::Boolean::New(env, false);
    DBusMessage* call = TakePending(g_server, info[0].As<Napi::Number>().Uint32Value());
    if (!call) return Napi::Boolean::New(env, false);
    DBusMessage* reply = dbus_message_new_method_return(call);
    bool ok = reply && AppendDict(reply, info[1].As<Napi::Array>());
    if (!ok) {
        if (reply) dbus_message_unref(reply);
        reply = dbus_message_new_error(call, DBUS_ERROR_FAILED, "Reply could not be built");
    }
    dbus_message_unref(call);
    if (!reply) return Napi::Boolean::New(env, false);
    Queue(g_server, reply);
    return Napi::Boolean::New(env, ok);
}

Napi::Value ReplyError(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (!g_server || info.Length() < 3 || !info[0].IsNumber() || !info[1].IsString() || !info[2].IsString()) {
        return Napi::Boolean::New(env, false);
    }
    const std::string name = info[1].As<Napi::String>().Utf8Value();
    const std::string message = info[2].As<Napi::String>().Utf8Value();
    DBusError error;
    dbus_error_init(&error);
    const bool validName = dbus_validate_error_name(name.c_str(), &error);
    dbus_error_free(&error);
    DBusMessage* call = TakePending(g_server, info[0].As<Napi::Number>().Uint32Value());
    if (!call) return Napi::Boolean::New(env, false);
    DBusMessage* reply = dbus_message_new_error(
        call, validName ? name.c_str() : DBUS_ERROR_FAILED, ValidUtf8(message) ? message.c_str() : "");
    dbus_message_unref(call);
    if (!reply) return Napi::Boolean::New(env, false);
    Queue(g_server, reply);
    return Napi::Boolean::New(env, true);
}

Napi::Value Stop(const Napi::CallbackInfo& info) {
    if (g_server) {
        Shutdown(g_server);
        delete g_server;
        g_server = nullptr;
    }
    return info.Env().Undefined();
}

Napi::Value IsRunning(const Napi::CallbackInfo& info) {
    return Napi::Boolean::New(info.Env(), g_server != nullptr && g_server->running.load());
}

Napi::Object Init(Napi::Env env, Napi::Object exports) {
    exports.Set("start", Napi::Function::New(env, Start));
    exports.Set("reply", Napi::Function::New(env, Reply));
    exports.Set("replyError", Napi::Function::New(env, ReplyError));
    exports.Set("stop", Napi::Function::New(env, Stop));
    exports.Set("isRunning", Napi::Function::New(env, IsRunning));
    return exports;
}

}

NODE_API_MODULE(vigil_dbus, Init)
