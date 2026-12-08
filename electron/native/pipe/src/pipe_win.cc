#include <napi.h>

#include <windows.h>
#include <aclapi.h>

#include <string>
#include <vector>

namespace {

struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~Handle() {
        if (value != INVALID_HANDLE_VALUE && value != nullptr) CloseHandle(value);
    }
};

struct Descriptor {
    PSECURITY_DESCRIPTOR value = nullptr;
    ~Descriptor() {
        if (value) LocalFree(value);
    }
};

std::wstring Wide(const std::string& utf8) {
    if (utf8.empty()) return std::wstring();
    int length = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (length <= 0) return std::wstring();
    std::wstring wide(static_cast<size_t>(length), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), length);
    return wide;
}

bool IsCurrentUser(PSID sid) {
    Handle token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value)) return false;
    DWORD size = 0;
    GetTokenInformation(token.value, TokenUser, nullptr, 0, &size);
    if (size == 0) return false;
    std::vector<BYTE> buffer(size);
    if (!GetTokenInformation(token.value, TokenUser, buffer.data(), size, &size)) return false;
    return EqualSid(sid, reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid) != FALSE;
}

HANDLE OpenPipe(const std::wstring& path) {
    HANDLE pipe = CreateFileW(path.c_str(), READ_CONTROL, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (pipe == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY && WaitNamedPipeW(path.c_str(), 1000)) {
        pipe = CreateFileW(path.c_str(), READ_CONTROL, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    }
    return pipe;
}

std::string PipeOwner(const std::wstring& path) {
    Handle pipe;
    pipe.value = OpenPipe(path);
    if (pipe.value == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND ? "absent" : "error";
    }
    PSID owner = nullptr;
    Descriptor descriptor;
    if (GetSecurityInfo(pipe.value, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr, &descriptor.value) != ERROR_SUCCESS || !owner) {
        return "error";
    }
    if (IsWellKnownSid(owner, WinLocalSystemSid)) return "system";
    if (IsWellKnownSid(owner, WinBuiltinAdministratorsSid)) return "administrators";
    if (IsCurrentUser(owner)) return "user";
    return "other";
}

Napi::Value JsPipeOwner(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() < 1 || !info[0].IsString()) return Napi::String::New(env, "error");
    return Napi::String::New(env, PipeOwner(Wide(info[0].As<Napi::String>().Utf8Value())));
}

Napi::Object Init(Napi::Env env, Napi::Object exports) {
    exports.Set("pipeOwner", Napi::Function::New(env, JsPipeOwner));
    return exports;
}

}

NODE_API_MODULE(vigil_pipe, Init)
