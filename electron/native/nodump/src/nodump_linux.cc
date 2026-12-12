#include <napi.h>

#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/types.h>

namespace {

const struct rlimit kNoCore = {0, 0};

double LimitValue(rlim_t value) {
    return value == RLIM_INFINITY ? -1 : static_cast<double>(value);
}

Napi::Value JsDisableSelf(const Napi::CallbackInfo& info) {
    bool limited = setrlimit(RLIMIT_CORE, &kNoCore) == 0;
    bool undumpable = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
    return Napi::Boolean::New(info.Env(), limited && undumpable);
}

Napi::Value JsDisableFor(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() < 1 || !info[0].IsNumber()) return Napi::Boolean::New(env, false);
    int64_t pid = info[0].As<Napi::Number>().Int64Value();
    if (pid <= 0) return Napi::Boolean::New(env, false);
    return Napi::Boolean::New(env, prlimit(static_cast<pid_t>(pid), RLIMIT_CORE, &kNoCore, nullptr) == 0);
}

Napi::Value JsCoreLimit(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    struct rlimit current;
    if (getrlimit(RLIMIT_CORE, &current) != 0) return env.Null();
    Napi::Array result = Napi::Array::New(env, 2);
    result.Set(0u, Napi::Number::New(env, LimitValue(current.rlim_cur)));
    result.Set(1u, Napi::Number::New(env, LimitValue(current.rlim_max)));
    return result;
}

Napi::Object Init(Napi::Env env, Napi::Object exports) {
    exports.Set("disableSelf", Napi::Function::New(env, JsDisableSelf));
    exports.Set("disableFor", Napi::Function::New(env, JsDisableFor));
    exports.Set("coreLimit", Napi::Function::New(env, JsCoreLimit));
    return exports;
}

}

NODE_API_MODULE(vigil_nodump, Init)
