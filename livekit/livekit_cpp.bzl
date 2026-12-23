"""Use platform SDK headers without linking its prebuilt shared libraries."""

def _livekit_cpp_impl(ctx):
    return [CcInfo(compilation_context = ctx.attr.sdk[CcInfo].compilation_context)]

livekit_cpp = rule(
    implementation = _livekit_cpp_impl,
    attrs = {
        "sdk": attr.label(mandatory = True, providers = [CcInfo]),
    },
)
