{
  "target_defaults": {
    "msvs_toolset": "v143"
  },
  "targets": [
    {
      "target_name": "personal_safer",
      "msvs_toolset": "v143",
      "sources": [
        "src/native_entry.cpp",
        "src/monitor/cpu_monitor.cpp",
        "src/monitor/memory_monitor.cpp",
        "src/monitor/network_monitor.cpp",
        "src/monitor/disk_monitor.cpp",
        "src/monitor/registry_monitor.cpp",
        "src/dlp/kernel_comm.cpp",
        "src/dlp/outbound_delivery.cpp",
        "src/dlp/driver_loader.cpp",
        "src/dlp/file_filter_handler.cpp",
        "src/dlp/net_filter_handler.cpp",
        "src/dlp/policy_manager.cpp",
        "src/dlp/identity_resolver.cpp",
        "src/dlp/endpoint_control.cpp",
        "src/edr/process_sensor.cpp",
        "src/edr/event_reader.cpp",
        "src/edr/local_sensor.cpp",
        "src/edr/response_executor.cpp",
        "src/edr/response_channel.cpp",
        "src/edr/malware_engine.cpp",
        "src/edr/usn_journal.cpp",
        "src/broker/client_autostart.cpp",
        "src/broker/cleanup_roots.cpp",
        "src/broker/device_identity.cpp",
        "src/broker/management_transport.cpp",
        "src/im_text/im_shared_cache.cpp",
        "src/im_text/im_hook_host.cpp",
        "src/im_text/im_uia_provider.cpp",
        "src/audit/file_audit.cpp",
        "src/audit/net_audit.cpp",
        "src/common/event_buffer.cpp",
        "src/common/utils.cpp"
      ],
      "include_dirs": [
        "<!@(node -p \"require('node-addon-api').include\")",
        "src",
        "../shared"
      ],
      "defines": [
        "NAPI_DISABLE_CPP_EXCEPTIONS",
        "NAPI_VERSION=6",
        "NOMINMAX"
      ],
      "conditions": [
        ["OS=='win'", {
          "libraries": [
            "-lkernel32.lib",
            "-lntdll.lib",
            "-lpsapi.lib",
            "-lws2_32.lib",
            "-liphlpapi.lib",
            "-lpdh.lib",
            "-lfwpuclnt.lib"
            ,"-lwtsapi32.lib"
            ,"-luserenv.lib"
            ,"-ladvapi32.lib"
            ,"-lcrypt32.lib"
            ,"-lncrypt.lib"
            ,"-lwinhttp.lib"
            ,"-lwintrust.lib"
            ,"-lsetupapi.lib"
            ,"-lcfgmgr32.lib"
            ,"-lwinspool.lib"
            ,"-lbcrypt.lib"
            ,"-lshell32.lib"
            ,"-ltaskschd.lib"
            ,"-lwbemuuid.lib"
            ,"-lnetapi32.lib"
            ,"-lole32.lib"
            ,"-loleaut32.lib"
            ,"-luiautomationcore.lib"
            ,"-lwevtapi.lib"
          ],
          "msvs_settings": {
            "VCCLCompilerTool": {
              "AdditionalOptions": ["/std:c++17", "/utf-8"]
            }
          }
        }]
      ]
    },
    {
      "target_name": "PersonalSaferBroker",
      "msvs_toolset": "v143",
      "type": "executable",
      "sources": ["src/broker/service_main.cpp", "src/broker/client_autostart.cpp", "src/broker/uninstall_authorization.cpp"],
      "include_dirs": ["../shared"],
      "defines": ["<!(node scripts/upgrade-signer-define.js)"],
      "conditions": [
        ["OS=='win'", {
          "libraries": ["-ladvapi32.lib", "-lbcrypt.lib", "-lcrypt32.lib", "-lwintrust.lib", "-lfltlib.lib", "-ltaskschd.lib", "-lole32.lib", "-loleaut32.lib", "-lwtsapi32.lib", "-luserenv.lib"],
          "msvs_settings": {
            "VCCLCompilerTool": {
              "AdditionalOptions": ["/std:c++17", "/utf-8"]
            },
            "VCLinkerTool": {
              "SubSystem": "1",
              "EntryPointSymbol": "wmainCRTStartup"
            }
          }
        }]
      ]
    }
  ]
}
