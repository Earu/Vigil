{
  "targets": [
    {
      "target_name": "vigil_dbus",
      "include_dirs": ["<!@(node -p \"require('node-addon-api').include\")"],
      "defines": ["NAPI_DISABLE_CPP_EXCEPTIONS", "NODE_API_SWALLOW_UNTHROWABLE_EXCEPTIONS"],
      "conditions": [
        ["OS=='linux'", {
          "sources": ["src/dbus_addon.cc"],
          "cflags_cc": ["-std=c++17", "<!@(pkg-config --cflags dbus-1)"],
          "libraries": ["<!@(pkg-config --libs dbus-1)"]
        }]
      ]
    }
  ]
}
