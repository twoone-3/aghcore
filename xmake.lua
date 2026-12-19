add_rules("mode.release")

local root = os.projectdir()
local native_dir = path.join(root, "native")
local out_arch = "armv8"
local out_dir = path.join(root, "build", "native", out_arch)

local function add_common_cxx_flags()
    add_cxflags("-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra", "-pthread")
end

local function add_common_cxx_link_flags()
    add_ldflags("-static-libstdc++", "-Wl,--gc-sections", "-pthread", "-s", {force = true})
end

target("mbedtls")
    set_kind("static")
    set_languages("c11")
    set_optimize("faster")
    add_files(path.join(native_dir, "third_party/mbedtls/library/*.c"))
    add_includedirs(
        path.join(native_dir, "third_party/mbedtls/include"),
        path.join(native_dir, "third_party/mbedtls/config")
    )
    add_defines('MBEDTLS_CONFIG_FILE="agh_mbedtls_config.h"', "_FILE_OFFSET_BITS=64")
    add_cflags("-ffunction-sections", "-fdata-sections")
    set_targetdir(out_dir)

target("nghttp2")
    set_kind("static")
    set_languages("c11")
    set_optimize("faster")
    add_files(path.join(native_dir, "third_party/nghttp2/lib/*.c"))
    add_includedirs(
        path.join(native_dir, "third_party/nghttp2/lib"),
        path.join(native_dir, "third_party/nghttp2/lib/includes")
    )
    add_defines("HAVE_CONFIG_H")
    add_cflags("-ffunction-sections", "-fdata-sections")
    set_targetdir(out_dir)

target("json")
    set_kind("static")
    set_languages("cxx23")
    set_optimize("faster")
    add_files(path.join(native_dir, "third_party/json/json.cpp"))
    add_cxxflags("-ffunction-sections", "-fdata-sections")
    set_targetdir(out_dir)

target("aghctl")
    set_kind("binary")
    set_languages("cxx23")
    set_optimize("faster")
    add_files(
        path.join(native_dir, "src/main.cpp"),
        path.join(native_dir, "src/aghctl.cpp"),
        path.join(native_dir, "src/config.cpp"),
        path.join(native_dir, "src/runtime.cpp"),
        path.join(native_dir, "src/iptables.cpp"),
        path.join(native_dir, "src/debug.cpp"),
        path.join(native_dir, "src/daemon.cpp"),
        path.join(native_dir, "src/history.cpp")
    )
    add_deps("json")
    add_defines("_FILE_OFFSET_BITS=64")
    add_common_cxx_flags()
    add_common_cxx_link_flags()
    set_targetdir(out_dir)

target("aghcore")
    set_kind("binary")
    set_languages("cxx23")
    set_optimize("faster")
    add_files(
        path.join(native_dir, "src/dns_wire.cpp"),
        path.join(native_dir, "src/rules.cpp"),
        path.join(native_dir, "src/cache.cpp"),
        path.join(native_dir, "src/options.cpp"),
        path.join(native_dir, "src/server.cpp"),
        path.join(native_dir, "src/config.cpp"),
        path.join(native_dir, "src/upstream_tls.cpp")
    )
    add_deps("json", "mbedtls", "nghttp2")
    add_includedirs(
        path.join(native_dir, "third_party/mbedtls/include"),
        path.join(native_dir, "third_party/mbedtls/config"),
        path.join(native_dir, "third_party/nghttp2/lib/includes")
    )
    add_defines('MBEDTLS_CONFIG_FILE="agh_mbedtls_config.h"', "_FILE_OFFSET_BITS=64")
    add_common_cxx_flags()
    add_common_cxx_link_flags()
    set_targetdir(out_dir)
