#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host ASan/UBSan and arm64e packaging tests for libunixnu_lockscreen_fp.dylib."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
LOCKSCREEN_FP_DIR = ROOT / "scripts/lockscreen-fp"
PATCH = ROOT / "profiles/os/macos-27.3-26C5035r/patches/xnu-12377/owner-compat-inject.patch"

HARNESS_MM = r"""
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <objc/runtime.h>

#include <assert.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <atomic>

extern "C" int unixnu_lockscreen_fp_install_for_testing(void);
extern "C" void unixnu_lockscreen_fp_set_ipc_for_testing(const char *sockPath,
                                                         const char *ticketDir,
                                                         uid_t peerUid,
                                                         uid_t ticketDirUid,
                                                         uid_t consoleOwnerUid);
extern "C" void unixnu_lockscreen_fp_set_state_overrides_for_testing(int locked, int displayAwake, uint32_t settleMs);
extern "C" void unixnu_lockscreen_fp_notify_display_sleep_for_testing(void);
extern "C" int unixnu_lockscreen_fp_state_for_testing(void);
extern "C" uint32_t unixnu_lockscreen_fp_cancel_count_for_testing(void);

static std::atomic<int> g_authSuccessCalls{0};
static std::atomic<int> g_handleUnlockCalls{0};
static std::atomic<int> g_failCalls{0};
static std::atomic<int> g_lastFailAttempts{0};
static std::atomic<bool> g_authSuccessCallsHandler{false};

@interface LWDefaultScreenLockUI : NSObject
- (void)_screenLockWindowDidShow;
- (void)_raiseLockUI;
- (void)closeAuthAndReset:(id)sender;
- (void)_lowerLockUI;
- (void)authSuccess;
- (void)defaultScreenLockHandleUnlockResult:(BOOL)result resetAuthWindowLevel:(BOOL)reset;
- (void)authFailWithMessage:(NSString *)msg numFailedAttempts:(int)attempts;
@end

@implementation LWDefaultScreenLockUI
- (void)_screenLockWindowDidShow {}
- (void)_raiseLockUI {}
- (void)closeAuthAndReset:(id)sender { (void)sender; }
- (void)_lowerLockUI {}
- (void)authSuccess {
    g_authSuccessCalls.fetch_add(1, std::memory_order_relaxed);
    if (g_authSuccessCallsHandler.load(std::memory_order_relaxed)) {
        [self defaultScreenLockHandleUnlockResult:YES resetAuthWindowLevel:YES];
    }
}
- (void)defaultScreenLockHandleUnlockResult:(BOOL)result resetAuthWindowLevel:(BOOL)reset {
    (void)result; (void)reset;
    g_handleUnlockCalls.fetch_add(1, std::memory_order_relaxed);
}
- (void)authFailWithMessage:(NSString *)msg numFailedAttempts:(int)attempts {
    (void)msg;
    g_failCalls.fetch_add(1, std::memory_order_relaxed);
    g_lastFailAttempts.store(attempts, std::memory_order_relaxed);
}
@end

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

static char g_serverSock[104];
static char g_ticketDir[256];
static std::atomic<int> g_serverMode{0}; // 0=mismatch+ticket, 1=hold-until-cancel
static std::atomic<bool> g_stopServer{false};
static std::atomic<bool> g_serverReady{false};
static std::atomic<int> g_sawLockscreenReq{0};
static std::atomic<int> g_sawCancelReq{0};
static std::atomic<int> g_sawConsumeReq{0};

static void write_ticket(const char *nonce, const char *mode, uid_t owner, uint64_t expMs) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s.ticket", g_ticketDir, nonce);
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    assert(fd >= 0);
    char body[128];
    int len = snprintf(body, sizeof(body), "mode=%s\nowner=%u\nexpires_mono_ms=%llu\n",
                       mode, owner, static_cast<unsigned long long>(expMs));
    assert(write(fd, body, static_cast<size_t>(len)) == len);
    assert(fchmod(fd, 0600) == 0);
    close(fd);
}

static void send_line(int fd, const char *s) {
    size_t len = strlen(s);
    (void)write(fd, s, len);
    (void)write(fd, "\n", 1);
}

static void *mock_server(void *) {
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(srv >= 0);
    unlink(g_serverSock);
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    addr.sun_len = sizeof(addr);
    strlcpy(addr.sun_path, g_serverSock, sizeof(addr.sun_path));
    assert(bind(srv, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);
    assert(listen(srv, 8) == 0);
    g_serverReady.store(true, std::memory_order_release);

    const char *nonce = "0123456789abcdef0123456789abcdef";
    while (!g_stopServer.load(std::memory_order_acquire)) {
        struct pollfd pfd{srv, POLLIN, 0};
        if (poll(&pfd, 1, 10) <= 0) continue;
        int cli = accept(srv, nullptr, nullptr);
        if (cli < 0) continue;
        struct pollfd cpfd{cli, POLLIN, 0};
        char buf[1024] = {0};
        ssize_t n = (poll(&cpfd, 1, 200) > 0) ? read(cli, buf, sizeof(buf) - 1) : -1;
        if (n > 0) {
            if (strstr(buf, "auth-cancel")) {
                g_sawCancelReq.fetch_add(1, std::memory_order_relaxed);
                send_line(cli, "{\"result\":\"{\\\"cancelled\\\":true}\"}");
            } else if (strstr(buf, "auth-consume") && strstr(buf, nonce)) {
                g_sawConsumeReq.fetch_add(1, std::memory_order_relaxed);
                send_line(cli, "{\"result\":\"{\\\"consumed\\\":true}\"}");
            } else if (strstr(buf, "auth-identify") && strstr(buf, "lockscreen")) {
                g_sawLockscreenReq.fetch_add(1, std::memory_order_relaxed);
                if (g_serverMode.load() == 0) {
                    send_line(cli, "{\"activity\":true,\"mismatch\":1}");
                    usleep(10000);
                    write_ticket(nonce, "lockscreen", geteuid() >= 500 ? geteuid() : 501, mono_ms() + 8000);
                    send_line(cli, "{\"result\":\"{\\\"ticket\\\":\\\"0123456789abcdef0123456789abcdef\\\"}\"}");
                } else {
                    for (int k = 0; k < 20 && !g_stopServer.load(std::memory_order_acquire); ++k) {
                        struct pollfd hpfd{cli, POLLIN, 0};
                        int pr = poll(&hpfd, 1, 10);
                        if (pr > 0) {
                            char tmp = 0;
                            if (read(cli, &tmp, 1) <= 0) break;
                        }
                    }
                }
            }
        }
        close(cli);
    }
    close(srv);
    unlink(g_serverSock);
    return nullptr;
}

template <typename Pred>
static void pump_until(Pred pred, uint32_t maxMs) {
    const uint64_t end = mono_ms() + maxMs;
    while (!pred() && mono_ms() < end) {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.01, false);
        usleep(5000);
    }
}

int main() {
    @autoreleasepool {
        // +load must have stripped DYLD_INSERT_LIBRARIES even though UNIXNU_LOCKSCREEN_FP_DISABLE=1.
        assert(getenv("DYLD_INSERT_LIBRARIES") == nullptr);

        char tmpl[] = "/tmp/unixnu-lsfp-test.XXXXXX";
        char *dir = mkdtemp(tmpl);
        assert(dir != nullptr);
        assert(chmod(dir, 0700) == 0);
        snprintf(g_serverSock, sizeof(g_serverSock), "%s/fp.sock", dir);
        strlcpy(g_ticketDir, dir, sizeof(g_ticketDir));

        uid_t myUid = geteuid();
        uid_t ownerUid = myUid >= 500 ? myUid : 501;

        pthread_t th;
        assert(pthread_create(&th, nullptr, mock_server, nullptr) == 0);
        while (!g_serverReady.load(std::memory_order_acquire)) {
            usleep(1000);
        }

        unixnu_lockscreen_fp_set_ipc_for_testing(g_serverSock, g_ticketDir, myUid, myUid, ownerUid);
        unixnu_lockscreen_fp_set_state_overrides_for_testing(1, 1, 20);
        assert(unixnu_lockscreen_fp_install_for_testing() == 1);

        LWDefaultScreenLockUI *ui = [[LWDefaultScreenLockUI alloc] init];

        // 1. Direct unlock path where authSuccess does NOT call defaultScreenLockHandleUnlockResult: -> 50ms fallback fires.
        g_authSuccessCallsHandler.store(false);
        [ui _screenLockWindowDidShow];
        pump_until([] { return g_handleUnlockCalls.load() == 1; }, 2000);
        assert(g_sawLockscreenReq.load() == 1);
        assert(g_failCalls.load() == 1 && g_lastFailAttempts.load() == 1);
        assert(g_authSuccessCalls.load() == 1);
        assert(g_handleUnlockCalls.load() == 1);
        // Ticket must be unlinked after single-use consumption.
        char tpath[512];
        snprintf(tpath, sizeof(tpath), "%s/0123456789abcdef0123456789abcdef.ticket", g_ticketDir);
        struct stat st;
        assert(lstat(tpath, &st) != 0);

        // 2. Display-sleep quiesce cancels listening session.
        g_serverMode.store(1);
        [ui _screenLockWindowDidShow];
        pump_until([] { return g_sawLockscreenReq.load() >= 2; }, 2000);
        unixnu_lockscreen_fp_set_state_overrides_for_testing(1, 0, 20);
        unixnu_lockscreen_fp_notify_display_sleep_for_testing();
        pump_until([] { return unixnu_lockscreen_fp_cancel_count_for_testing() >= 1 && unixnu_lockscreen_fp_state_for_testing() == 1; }, 2000);
        assert(unixnu_lockscreen_fp_cancel_count_for_testing() >= 1);
        assert(unixnu_lockscreen_fp_state_for_testing() == 1); // LockedDisplayOff

        // 3. closeAuthAndReset cancels active session and clears weak UI.
        [ui closeAuthAndReset:nil];
        pump_until([] { return unixnu_lockscreen_fp_state_for_testing() == 0; }, 1000);
        assert(unixnu_lockscreen_fp_state_for_testing() == 0); // IdleUnlocked

        // 4. _raiseLockUI + UID-501 loginwindow ticket consumption via daemon auth-consume.
        g_serverMode.store(0);
        unixnu_lockscreen_fp_set_ipc_for_testing(g_serverSock, g_ticketDir, myUid, myUid + 1, ownerUid);
        unixnu_lockscreen_fp_set_state_overrides_for_testing(1, 1, 20);
        [ui _raiseLockUI];
        pump_until([] { return g_handleUnlockCalls.load() == 2; }, 2000);
        assert(g_sawConsumeReq.load() == 1);
        assert(g_authSuccessCalls.load() == 2);
        assert(g_handleUnlockCalls.load() == 2);
        (void)unlink(tpath);

        g_stopServer.store(true, std::memory_order_release);
        pthread_join(th, nullptr);
        rmdir(dir);
        printf("PASS: lockscreen-fp hooks, unsetenv, mismatch, single-use ticket, daemon auth-consume, _raiseLockUI, fallback unlock, sleep cancel\n");
    }
    return 0;
}
"""


def _check_unified_diff_hunks(text: str) -> None:
    lines = text.splitlines()
    i = 0
    hunks = 0
    while i < len(lines):
        m = re.match(r"^@@ -\d+,(\d+) \+\d+,(\d+) @@", lines[i])
        if not m:
            i += 1
            continue
        hunks += 1
        old_expected, new_expected = int(m.group(1)), int(m.group(2))
        old_count = 0
        new_count = 0
        i += 1
        while i < len(lines) and not lines[i].startswith(("@@ ", "diff --git ", "--- ", "+++ ")):
            ln = lines[i]
            if ln.startswith("+"):
                new_count += 1
            elif ln.startswith("-"):
                old_count += 1
            elif ln.startswith(" "):
                old_count += 1
                new_count += 1
            else:
                break
            i += 1
        if (old_count, new_count) != (old_expected, new_expected):
            raise AssertionError(
                f"hunk #{hunks} line count mismatch: header=({old_expected},{new_expected}) "
                f"actual=({old_count},{new_count})"
            )
    if hunks < 3:
        raise AssertionError(f"expected at least 3 diff hunks, saw {hunks}")


class LockscreenFpTests(unittest.TestCase):
    def test_kernel_inject_patch_contains_lockscreen_fp_rule(self) -> None:
        text = PATCH.read_text(encoding="utf-8")
        _check_unified_diff_hunks(text)
        for marker in (
            '"music-bridge"',
            '"ids-compat"',
            '"airdrop-compat"',
            '"lockscreen-fp"',
            '"/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"',
            '"DYLD_INSERT_LIBRARIES=/usr/lib/libunixnu_lockscreen_fp.dylib"',
            '"com.apple.loginwindow"',
            "compat_enabled[4]",
            "amfi_enabled[4]",
            "csblob_get_platform_binary(blob)",
        ):
            self.assertIn(marker, text)

    def test_arm64e_packaging_16k_signature_and_no_inits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "staged"
            subprocess.run(
                [sys.executable, str(LOCKSCREEN_FP_DIR / "build.py"), str(out), "macos27", "--pagesize", "16384"],
                check=True,
            )
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertTrue(report["built"])
            self.assertEqual(report["page_size"], 16384)
            self.assertRegex(report["cdhash"], r"^[0-9a-f]{40}$")
            dylib = out / "lib/libunixnu_lockscreen_fp.dylib"
            self.assertTrue(dylib.is_file())
            self.assertIn("lib/libunixnu_lockscreen_fp.dylib", report["files"])

            lipo = subprocess.check_output(["lipo", "-archs", str(dylib)], text=True).strip()
            self.assertEqual(lipo, "arm64e")
            otool = subprocess.check_output(["otool", "-l", str(dylib)], text=True)
            self.assertNotIn("__mod_init_func", otool)
            self.assertIn("/usr/lib/libunixnu_lockscreen_fp.dylib", otool)

    def test_lockscreen_fp_lifecycle_asan(self) -> None:
        sdk = subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip()
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            src = base / "harness.mm"
            exe = base / "harness"
            src.write_text(HARNESS_MM, encoding="utf-8")
            subprocess.run(
                [
                    "xcrun",
                    "--sdk",
                    "macosx",
                    "clang++",
                    "-std=c++17",
                    "-isysroot",
                    sdk,
                    "-O1",
                    "-g",
                    "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all",
                    "-fobjc-arc",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-framework",
                    "Foundation",
                    "-framework",
                    "CoreFoundation",
                    "-framework",
                    "IOKit",
                    "-framework",
                    "CoreGraphics",
                    str(LOCKSCREEN_FP_DIR / "LockscreenFp.mm"),
                    str(src),
                    "-o",
                    str(exe),
                ],
                check=True,
            )
            dummy_c = base / "dummy.c"
            dummy_dylib = base / "dummy.dylib"
            dummy_c.write_text("void unixnu_dummy(void) {}\n", encoding="utf-8")
            subprocess.run(
                ["xcrun", "--sdk", "macosx", "clang", "-isysroot", sdk, "-dynamiclib", str(dummy_c), "-o", str(dummy_dylib)],
                check=True,
            )
            env = dict(os.environ)
            env["UNIXNU_LOCKSCREEN_FP_DISABLE"] = "1"
            env["DYLD_INSERT_LIBRARIES"] = str(dummy_dylib)
            res = subprocess.run([str(exe)], env=env, capture_output=True, text=True, timeout=30.0)
            self.assertEqual(res.returncode, 0, f"rc={res.returncode}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}")
            self.assertIn("PASS: lockscreen-fp hooks", res.stdout, res.stdout)


if __name__ == "__main__":
    unittest.main()
