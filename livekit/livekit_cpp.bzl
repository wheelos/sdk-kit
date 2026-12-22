"""Expose the SDK's C++ headers and library separately from its bundled Rust FFI."""

def _livekit_cpp_impl(ctx):
    libs = [f for f in ctx.files.runtime_libs if f.basename == "liblivekit.so"]
    if len(libs) != 1:
        fail("Expected one liblivekit.so from the platform SDK, got %s" % libs)
    return [
        DefaultInfo(files = depset(libs)),
        CcInfo(compilation_context = ctx.attr.sdk[CcInfo].compilation_context),
    ]

livekit_cpp = rule(
    implementation = _livekit_cpp_impl,
    attrs = {
        "runtime_libs": attr.label(mandatory = True),
        "sdk": attr.label(mandatory = True, providers = [CcInfo]),
    },
)
