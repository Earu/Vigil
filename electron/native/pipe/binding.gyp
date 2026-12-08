{
  "targets": [
    {
      "target_name": "vigil_pipe",
      "include_dirs": ["<!@(node -p \"require('node-addon-api').include\")"],
      "defines": ["NAPI_DISABLE_CPP_EXCEPTIONS", "NODE_API_SWALLOW_UNTHROWABLE_EXCEPTIONS"],
      "conditions": [
        ["OS=='win'", {
          "sources": ["src/pipe_win.cc"],
          "defines": ["UNICODE", "_UNICODE"],
          "link_settings": {
            "libraries": ["advapi32.lib"]
          }
        }]
      ]
    }
  ]
}
