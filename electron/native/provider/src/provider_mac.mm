#import <Foundation/Foundation.h>
#include <Security/Security.h>
#include <bsm/libbsm.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <napi.h>

#include <string>

static Napi::Value GroupContainerPath(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() < 1 || !info[0].IsString()) return env.Null();
    std::string group = info[0].As<Napi::String>().Utf8Value();
    @autoreleasepool {
        NSString* identifier = [[NSString alloc] initWithBytes:group.data()
                                                        length:group.size()
                                                      encoding:NSUTF8StringEncoding];
        if (identifier == nil) return env.Null();
        NSURL* url = [[NSFileManager defaultManager] containerURLForSecurityApplicationGroupIdentifier:identifier];
        if (url == nil || !url.isFileURL) return env.Null();
        return Napi::String::New(env, url.fileSystemRepresentation);
    }
}

// Whether the process on the other end of a connected Unix socket satisfies
// a code requirement. The audit token names the process as it was when it
// connected, so a pid recycled since cannot stand in for it
static Napi::Value PeerMatches(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() < 2 || !info[0].IsNumber() || !info[1].IsString()) return Napi::Boolean::New(env, false);
    int fd = info[0].As<Napi::Number>().Int32Value();
    std::string requirementText = info[1].As<Napi::String>().Utf8Value();

    audit_token_t token;
    socklen_t length = sizeof(token);
    if (fd < 0 || getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) != 0 || length != sizeof(token)) {
        return Napi::Boolean::New(env, false);
    }

    bool matches = false;
    @autoreleasepool {
        NSDictionary* attributes = @{
            (__bridge NSString*)kSecGuestAttributeAudit: [NSData dataWithBytes:&token length:sizeof(token)],
        };
        NSString* text = [[NSString alloc] initWithBytes:requirementText.data()
                                                  length:requirementText.size()
                                                encoding:NSUTF8StringEncoding];
        SecCodeRef code = NULL;
        SecRequirementRef requirement = NULL;
        if (text != nil
            && SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attributes, kSecCSDefaultFlags, &code) == errSecSuccess
            && SecRequirementCreateWithString((__bridge CFStringRef)text, kSecCSDefaultFlags, &requirement) == errSecSuccess) {
            matches = SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement) == errSecSuccess;
        }
        if (requirement != NULL) CFRelease(requirement);
        if (code != NULL) CFRelease(code);
    }
    return Napi::Boolean::New(env, matches);
}

static Napi::Object Init(Napi::Env env, Napi::Object exports) {
    exports.Set("groupContainerPath", Napi::Function::New(env, GroupContainerPath));
    exports.Set("peerMatches", Napi::Function::New(env, PeerMatches));
    return exports;
}

NODE_API_MODULE(vigil_provider, Init)
