#include <napi.h>

#include <sys/resource.h>

namespace {

const struct rlimit kNoCore = {0, 0};

double LimitValue(rlim_t value) {
    return value == RLIM_INFINITY ? -1 : static_cast<double>(value);
}

Napi::Value JsDisableSelf(const Napi::CallbackInfo& info) {
    return Napi::Boolean::New(info.Env(), setrlimit(RLIMIT_CORE, &kNoCore) == 0);
}

Napi::Value JsDisableFor(const Napi::CallbackInfo& info) {
    return Napi::Boolean::New(info.Env(), false);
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
