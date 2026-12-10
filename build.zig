const std = @import("std");

// Although this function looks imperative, it does not perform the build
// directly and instead it mutates the build graph (`b`) that will be then
// executed by an external runner. The functions in `std.Build` implement a DSL
// for defining build steps and express dependencies between them, allowing the
// build runner to parallelize the build automatically (and the cache system to
// know when a step doesn't need to be re-run).
pub fn build(b: *std.Build) void {
    // Standard target options allow the person running `zig build` to choose
    // what target to build for. Here we do not override the defaults, which
    // means any target is allowed, and the default is native. Other options
    // for restricting supported target set are available.
    const target = b.standardTargetOptions(.{});
    // Standard optimization options allow the person running `zig build` to select
    // between Debug, ReleaseSafe, ReleaseFast, and ReleaseSmall. Here we do not
    // set a preferred release mode, allowing the user to decide how to optimize.
    const optimize = b.standardOptimizeOption(.{});
    const with_ghostty = b.option(bool, "with-ghostty", "Build with high-fidelity Ghostty VT (requires Linux or stable Ghostty version)") orelse true;
    const options = b.addOptions();
    options.addOption(bool, "with_ghostty", with_ghostty);

    // Real-time compliance gate (src/runtime/policy.zig) is backed by the
    // Rust predicate-evaluation crate, built as a static library here so the
    // final VAR/VAR-gateway binaries stay self-contained (Dockerfile.nitro
    // just copies zig-out/bin/* — no separate .so to ship into the enclave
    // image). Requires `cargo` on PATH; always built, since the gate itself
    // is not optional — an unconfigured VAR_POLICY_PATH simply runs
    // unconstrained at runtime (see policy.zig), so there is no "disabled"
    // build variant to offer here.
    const cargo_build_ffi = b.addSystemCommand(&.{
        "cargo", "build", "--release", "-p", "apex-predicate-ffi",
    });
    cargo_build_ffi.setName("cargo build apex-predicate-ffi (zk/ffi)");
    cargo_build_ffi.setCwd(b.path("zk"));
    const apex_ffi_lib = b.path("zk/target/release/libapex_predicate_ffi.a");

    // Links the Rust static library (and the system libs it needs) into a
    // Zig compile step, and orders the cargo build before it.
    const linkPolicyGate = struct {
        fn apply(step: *std.Build.Step.Compile, tgt: std.Build.ResolvedTarget, lib_path: std.Build.LazyPath, cargo_step: *std.Build.Step) void {
            step.step.dependOn(cargo_step);
            step.addObjectFile(lib_path);
            if (tgt.result.os.tag == .linux) {
                // Rust's std runtime needs these on glibc/musl Linux; macOS
                // needs nothing beyond libSystem, which linkLibC already
                // provides (confirmed by linking the same archive directly
                // with `cc` during development of zk/ffi).
                step.linkSystemLibrary("pthread");
                step.linkSystemLibrary("dl");
                step.linkSystemLibrary("m");
                // catch_unwind in the FFI bridge needs libgcc_s for the
                // _Unwind_* personality symbols on glibc Linux.
                step.linkSystemLibrary("gcc_s");
            }
        }
    }.apply;

    // This creates a module, which represents a collection of source files alongside
    // some compilation options, such as optimization mode and linked system libraries.
    // Zig modules are the preferred way of making Zig code available to consumers.
    // addModule defines a module that we intend to make available for importing
    // to our consumers. We must give it a name because a Zig package can expose
    // multiple modules and consumers will need to be able to specify which
    // module they want to access.
    const mod = b.addModule("VAR", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
    });
    mod.addOptions("build_options", options);

    // Here we define an executable. An executable needs to have a root module
    // which needs to expose a `main` function. While we could add a main function
    // to the module defined above, it's sometimes preferable to split business
    // logic and the CLI into two separate modules.
    //
    // If your goal is to create a Zig library for others to use, consider if
    // it might benefit from also exposing a CLI tool. A parser library for a
    // data serialization format could also bundle a CLI syntax checker, for example.
    //
    // If instead your goal is to create an executable, consider if users might
    // be interested in also being able to embed the core functionality of your
    // program in their own executable in order to avoid the overhead involved in
    // subprocessing your CLI tool.
    //
    // If neither case applies to you, feel free to delete the declaration you
    // don't need and to put everything under a single module.
    const exe = b.addExecutable(.{
        .name = "VAR",
        .root_module = b.createModule(.{
            // b.createModule defines a new module just like b.addModule but,
            // unlike b.addModule, it does not expose the module to consumers of
            // this package, which is why in this case we don't have to give it a name.
            .root_source_file = b.path("src/main.zig"),
            // Target and optimization levels must be explicitly wired in when
            // defining an executable or library (in the root module), and you
            // can also hardcode a specific target for an executable or library
            // definition if desireable (e.g. firmware for embedded devices).
            .target = target,
            .optimize = optimize,
            // List of modules available for import in source files part of the
            // root module.
            .imports = &.{
                .{ .name = "VAR", .module = mod },
            },
        }),
    });
    exe.root_module.addOptions("build_options", options);

    // rsa_recipient.zig uses libcrypto (OpenSSL) for RSA-2048 keygen and
    // RSAES-OAEP-SHA256 decryption in the KMS recipient flow.
    // libC is required as a transitive dependency of libcrypto.
    exe.linkSystemLibrary("crypto");
    exe.linkLibC();
    linkPolicyGate(exe, target, apex_ffi_lib, &cargo_build_ffi.step);

    var ghostty_vt: ?*std.Build.Module = null;
    if (with_ghostty) {
        // Add ghostty-vt dependency.
        // When the user targets Linux (e.g. cross-compiling for the enclave), pass
        // the resolved target through unchanged. On non-Linux hosts building natively
        // we still honour the requested target rather than forcing .linux, which would
        // break a native macOS/Windows dev build.
        const ghostty_target = if (target.result.os.tag == .linux)
            target
        else
            b.resolveTargetQuery(target.query);
        const ghostty_dep = b.dependency("ghostty", .{
            .target = ghostty_target,
            .optimize = optimize,
            .@"app-runtime" = .none,
        });
        ghostty_vt = ghostty_dep.module("ghostty-vt");
        exe.root_module.addImport("ghostty-vt", ghostty_vt.?);
        mod.addImport("ghostty-vt", ghostty_vt.?);
    }

    // HTTP gateway executable — same session bootstrap as VAR but exposes a
    // REST-ish API on loopback so any co-located skill (Python, JS, …) can
    // participate in the verifiable evidence chain without speaking the custom
    // vsock line protocol.
    const gateway_exe = b.addExecutable(.{
        .name = "VAR-gateway",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/http_main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "VAR", .module = mod },
            },
        }),
    });
    gateway_exe.root_module.addOptions("build_options", options);
    // http_main.zig → sealed_state.zig → rsa_recipient.zig uses libcrypto.
    gateway_exe.linkSystemLibrary("crypto");
    gateway_exe.linkLibC();
    linkPolicyGate(gateway_exe, target, apex_ffi_lib, &cargo_build_ffi.step);
    if (with_ghostty) {
        const ghostty_dep = b.dependency("ghostty", .{
            .target = target,
            .optimize = optimize,
            .@"app-runtime" = .none,
        });
        gateway_exe.root_module.addImport("ghostty-vt", ghostty_dep.module("ghostty-vt"));
    }
    b.installArtifact(gateway_exe);

    const run_gateway_cmd = b.addRunArtifact(gateway_exe);
    run_gateway_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| run_gateway_cmd.addArgs(args);
    const run_gateway_step = b.step("run-gateway", "Run the HTTP gateway");
    run_gateway_step.dependOn(&run_gateway_cmd.step);

    // This declares intent for the executable to be installed into the
    // install prefix when running `zig build` (i.e. when executing the default
    // step). By default the install prefix is `zig-out/` but can be overridden
    // by passing `--prefix` or `-p`.
    b.installArtifact(exe);

    // This creates a top level step. Top level steps have a name and can be
    // invoked by name when running `zig build` (e.g. `zig build run`).
    // This will evaluate the `run` step rather than the default step.
    // For a top level step to actually do something, it must depend on other
    // steps (e.g. a Run step, as we will see in a moment).
    const run_step = b.step("run", "Run the app");

    // This creates a RunArtifact step in the build graph. A RunArtifact step
    // invokes an executable compiled by Zig. Steps will only be executed by the
    // runner if invoked directly by the user (in the case of top level steps)
    // or if another step depends on it, so it's up to you to define when and
    // how this Run step will be executed. In our case we want to run it when
    // the user runs `zig build run`, so we create a dependency link.
    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);

    // By making the run step depend on the default step, it will be run from the
    // installation directory rather than directly from within the cache directory.
    run_cmd.step.dependOn(b.getInstallStep());

    // This allows the user to pass arguments to the application in the build
    // command itself, like this: `zig build run -- arg1 arg2 etc`
    if (b.args) |args| {
        run_cmd.addArgs(args);
    }

    // Creates an executable that will run `test` blocks from the provided module.
    // Here `mod` needs to define a target, which is why earlier we made sure to
    // set the releative field.
    const mod_tests = b.addTest(.{
        .root_module = mod,
    });

    // A run step that will run the test executable.
    const run_mod_tests = b.addRunArtifact(mod_tests);

    // Creates an executable that will run `test` blocks from the executable's
    // root module. Note that test executables only test one module at a time,
    // hence why we have to create two separate ones.
    const exe_tests = b.addTest(.{
        .root_module = exe.root_module,
    });

    // exe_tests compiles main.zig → sealed_state.zig → rsa_recipient.zig.
    exe_tests.linkSystemLibrary("crypto");
    exe_tests.linkLibC();
    linkPolicyGate(exe_tests, target, apex_ffi_lib, &cargo_build_ffi.step);

    // A run step that will run the second test executable.
    const run_exe_tests = b.addRunArtifact(exe_tests);

    // Test executable for the HTTP gateway (http_main.zig → http.zig tests).
    // http_main.zig → sealed_state.zig → rsa_recipient.zig requires libcrypto.
    // build_options is required because http_main.zig → shell.zig → vt.zig
    // imports @import("build_options") at the top level.
    const gateway_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/http_main.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    gateway_tests.root_module.addOptions("build_options", options);
    gateway_tests.linkSystemLibrary("crypto");
    gateway_tests.linkLibC();
    linkPolicyGate(gateway_tests, target, apex_ffi_lib, &cargo_build_ffi.step);
    if (ghostty_vt) |vt_mod| {
        gateway_tests.root_module.addImport("ghostty-vt", vt_mod);
    }
    const run_gateway_tests = b.addRunArtifact(gateway_tests);

    // Argon2id benchmark — small standalone binary used to measure kdf latency
    // inside the Nitro enclave. No libcrypto or ghostty dependency; pure Zig std.
    const bench_exe = b.addExecutable(.{
        .name = "var-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/bench/argon2id_bench.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    b.installArtifact(bench_exe);

    // A top level step for running all tests. dependOn can be called multiple
    // times and since the two run steps do not depend on one another, this will
    // make the two of them run in parallel.
    const test_step = b.step("test", "Run tests");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_exe_tests.step);
    test_step.dependOn(&run_gateway_tests.step);

    // Just like flags, top level steps are also listed in the `--help` menu.
    //
    // The Zig build system is entirely implemented in userland, which means
    // that it cannot hook into private compiler APIs. All compilation work
    // orchestrated by the build system will result in other Zig compiler
    // subcommands being invoked with the right flags defined. You can observe
    // these invocations when one fails (or you pass a flag to increase
    // verbosity) to validate assumptions and diagnose problems.
    //
    // Lastly, the Zig build system is relatively simple and self-contained,
    // and reading its source code will allow you to master it.
}
