{
  "targets": [
    {
      "target_name": "vigil_provider",
      "include_dirs": ["<!@(node -p \"require('node-addon-api').include\")"],
      "defines": ["NAPI_DISABLE_CPP_EXCEPTIONS", "NODE_API_SWALLOW_UNTHROWABLE_EXCEPTIONS"],
      "conditions": [
        ["OS=='mac'", {
          "sources": ["src/provider_mac.mm"],
          "xcode_settings": {
            "CLANG_ENABLE_OBJC_ARC": "YES",
            "MACOSX_DEPLOYMENT_TARGET": "12.0",
            "OTHER_CPLUSPLUSFLAGS": ["-std=c++17"]
          },
          "link_settings": {
            "libraries": [
              "-framework Security",
              "-framework Foundation"
            ]
          }
        }]
      ]
    }
  ]
}
