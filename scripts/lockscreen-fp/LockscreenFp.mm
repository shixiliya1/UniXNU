// SPDX-License-Identifier: BSD-2-Clause-Patent
// Owner runtime compatibility dylib for Apple's signed loginwindow on macOS boards
// with a side capacitive fingerprint sensor (e.g. FPC1020) and no Apple SEP/Touch ID.
// Keeps system.login.screensaver 100% stock (["use-login-window-ui"], Wallpaper + Big Clock
// + inline password pill) while coordinating root sheng-fp-manager authentication sessions:
//   - Never reads, prompts for, intercepts, or caches user passwords.
//   - Never overrides AKS soft screen-lock selector 9 (aks-sls=3 stays stock).
//   - Immediately strips DYLD_INSERT_LIBRARIES in +load so child processes never inherit it.
//   - Consumes a root-minted single-use short-TTL "lockscreen" ticket before invoking
//     LWDefaultScreenLockUI's own post-auth unlock completion on the main queue.

#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <IOKit/IOMessage.h>
#import <IOKit/pwr_mgt/IOPMLib.h>
#import <dispatch/dispatch.h>
#import <mach-o/dyld.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <os/lock.h>
#import <os/log.h>

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <atomic>

namespace {

constexpr char kDefaultSocketPath[] = "/var/run/org.unixnu.sheng-fingerprint.sock";
constexpr char kDefaultTicketDir[] = "/var/run/sheng-fp-tickets";
constexpr char kExpectedMode[] = "lockscreen";
constexpr size_t kTicketHexLen = 32u;
constexpr uint64_t kTicketTtlMs = 8000ULL;
constexpr size_t kTicketMaxBytes = 128u;
constexpr uint32_t kDefaultSettleMs = 500u;
constexpr int kMaxLockoutStrikes = 5;

enum class SessionState : int {
    IdleUnlocked = 0,
    LockedDisplayOff = 1,
    LockedSettling = 2,
    LockedListening = 3,
    LockedLockout = 4,
};

using VoidNoArgFn = void (*)(id, SEL);
using VoidOneObjFn = void (*)(id, SEL, id);
using HandleUnlockFn = void (*)(id, SEL, BOOL, BOOL);

VoidNoArgFn g_origScreenLockDidShow = nullptr;
VoidNoArgFn g_origRaiseLockUI = nullptr;
VoidOneObjFn g_origCloseAuthAndReset = nullptr;
VoidNoArgFn g_origLowerLockUI = nullptr;
VoidNoArgFn g_origAuthSuccess = nullptr;
HandleUnlockFn g_origHandleUnlockResult = nullptr;

__weak id g_activeLockUI = nil;
std::atomic<bool> g_hooksInstalled{false};
std::atomic<bool> g_monitorStarted{false};
std::atomic<int> g_state{static_cast<int>(SessionState::IdleUnlocked)};
std::atomic<uint64_t> g_sessionEpoch{0};
std::atomic<int> g_activeFd{-1};
std::atomic<uint64_t> g_handleUnlockCalls{0};
std::atomic<int> g_displayAwakeOverride{-1};   // -1 = real CGDisplay, 0 = asleep, 1 = awake
std::atomic<int> g_lockedOverride{-1};         // -1 = real IORegistry, 0 = unlocked, 1 = locked
std::atomic<uint32_t> g_settleMs{kDefaultSettleMs};
std::atomic<uid_t> g_expectedPeerUid{0};
std::atomic<uid_t> g_expectedTicketDirUid{0};
std::atomic<uid_t> g_consoleOwnerOverride{0};  // 0 = stat("/dev/console")
std::atomic<uint32_t> g_authCancelCount{0};

char g_socketPath[sizeof(sockaddr_un::sun_path)] = {0};
char g_ticketDir[256] = {0};
os_unfair_lock g_reqLock = OS_UNFAIR_LOCK_INIT;
char g_activeRequestUUID[64] = {0};
io_connect_t g_powerConn = IO_OBJECT_NULL;
io_object_t g_powerNotifier = IO_OBJECT_NULL;
IONotificationPortRef g_powerNotifyPort = nullptr;
io_object_t g_wranglerNotifier = IO_OBJECT_NULL;
IONotificationPortRef g_wranglerNotifyPort = nullptr;
io_object_t g_backlightNotifier = IO_OBJECT_NULL;
IONotificationPortRef g_backlightNotifyPort = nullptr;
dispatch_source_t g_wakeWatchdog = nil;

os_log_t lockFpLog(void) {
    static os_log_t log = nullptr;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        log = os_log_create("org.unixnu.lockscreen-fp", "unlock");
    });
    return log;
}

dispatch_queue_t monitorQueue(void) {
    static dispatch_queue_t queue = nullptr;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        queue = dispatch_queue_create("org.unixnu.lockscreen-fp.monitor", DISPATCH_QUEUE_SERIAL);
    });
    return queue;
}

const char *activeSocketPath(void) {
    return g_socketPath[0] != '\0' ? g_socketPath : kDefaultSocketPath;
}

const char *activeTicketDir(void) {
    return g_ticketDir[0] != '\0' ? g_ticketDir : kDefaultTicketDir;
}

uint64_t monoMs(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

bool isTicketNonceValid(const char *nonce, size_t len) {
    if (!nonce || len != kTicketHexLen) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        const char c = nonce[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

bool consumeLockscreenTicket(const char *nonce, size_t nonceLen, uid_t expectedOwner, int *outErrno) {
    if (outErrno) {
        *outErrno = 0;
    }
    if (!isTicketNonceValid(nonce, nonceLen) || expectedOwner < 500 || expectedOwner >= 65534) {
        return false;
    }
    const uint64_t nowMs = monoMs();
    if (nowMs == 0) {
        return false;
    }
    const char *dir = activeTicketDir();
    const uid_t dirUid = g_expectedTicketDirUid.load(std::memory_order_acquire);
    struct stat dirSt;
    if (lstat(dir, &dirSt) != 0) {
        if (outErrno) {
            *outErrno = errno;
        }
        return false;
    }
    if (!S_ISDIR(dirSt.st_mode) || dirSt.st_uid != dirUid || (dirSt.st_mode & 077) != 0) {
        return false;
    }
    char path[512];
    const int n = snprintf(path, sizeof(path), "%s/%.*s.ticket", dir, static_cast<int>(nonceLen), nonce);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(path)) {
        return false;
    }
    const int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (outErrno) {
            *outErrno = errno;
        }
        return false;
    }
    struct stat st;
    const bool validMeta = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == dirUid &&
                            (st.st_mode & 077) == 0 && st.st_nlink == 1 && st.st_size > 0 &&
                            static_cast<uint64_t>(st.st_size) <= kTicketMaxBytes);
    char buf[kTicketMaxBytes + 1];
    ssize_t r = 0;
    if (validMeta) {
        r = read(fd, buf, kTicketMaxBytes);
    }
    close(fd);
    if (validMeta) {
        (void)unlink(path);
    }
    if (!validMeta || r <= 0 || static_cast<size_t>(r) > kTicketMaxBytes) {
        return false;
    }
    buf[r] = '\0';
    char modeBuf[16] = {0};
    unsigned long ownerVal = 0;
    unsigned long long expiresVal = 0;
    char extra = 0;
    if (sscanf(buf, "mode=%15s\nowner=%lu\nexpires_mono_ms=%llu\n%c", modeBuf, &ownerVal, &expiresVal, &extra) != 3) {
        return false;
    }
    if (strcmp(modeBuf, kExpectedMode) != 0) {
        return false;
    }
    if (ownerVal < 500UL || ownerVal >= 65534UL || static_cast<uid_t>(ownerVal) != expectedOwner) {
        return false;
    }
    if (expiresVal == 0ULL || nowMs > static_cast<uint64_t>(expiresVal)) {
        return false;
    }
    if (static_cast<uint64_t>(expiresVal) - nowMs > kTicketTtlMs * 2ULL) {
        return false;
    }
    return true;
}

bool consoleOwnerUid(uid_t *outUid) {
    const uid_t ov = g_consoleOwnerOverride.load(std::memory_order_acquire);
    if (ov >= 500 && ov < 65534) {
        *outUid = ov;
        return true;
    }
    struct stat st;
    if (stat("/dev/console", &st) != 0 || st.st_uid < 500 || st.st_uid >= 65534) {
        return false;
    }
    *outUid = st.st_uid;
    return true;
}

int queryIOConsoleLocked(void) {
    io_registry_entry_t root = IORegistryEntryFromPath(kIOMainPortDefault, "IOService:/");
    if (!root) {
        return -1;
    }
    CFTypeRef value = IORegistryEntryCreateCFProperty(root, CFSTR("IOConsoleLocked"), kCFAllocatorDefault, 0);
    IOObjectRelease(root);
    int result = -1;
    if (value && CFGetTypeID(value) == CFBooleanGetTypeID()) {
        result = CFBooleanGetValue(static_cast<CFBooleanRef>(value)) ? 1 : 0;
    }
    if (value) {
        CFRelease(value);
    }
    return result;
}

bool isConsoleLocked(void) {
    const int ov = g_lockedOverride.load(std::memory_order_acquire);
    if (ov >= 0) {
        return ov != 0;
    }
    const int prop = queryIOConsoleLocked();
    if (prop >= 0) {
        return prop != 0;
    }
    return g_activeLockUI != nil;
}

int queryBacklightPanelAwake(void) {
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleARMBacklight"));
    if (svc == IO_OBJECT_NULL) {
        return -1;
    }
    CFTypeRef value = IORegistryEntryCreateCFProperty(svc, CFSTR("ShengPanelAwake"), kCFAllocatorDefault, 0);
    IOObjectRelease(svc);
    int result = -1;
    if (value && CFGetTypeID(value) == CFBooleanGetTypeID()) {
        result = CFBooleanGetValue(static_cast<CFBooleanRef>(value)) ? 1 : 0;
    }
    if (value) {
        CFRelease(value);
    }
    return result;
}

bool anyDisplayAwake(void) {
    const int ov = g_displayAwakeOverride.load(std::memory_order_acquire);
    if (ov >= 0) {
        return ov != 0;
    }
    if (queryBacklightPanelAwake() == 0) {
        return false;
    }
    CGDirectDisplayID ids[16];
    uint32_t count = 0;
    if (CGGetActiveDisplayList(16, ids, &count) != kCGErrorSuccess || count == 0) {
        return !CGDisplayIsAsleep(CGMainDisplayID());
    }
    for (uint32_t i = 0; i < count; ++i) {
        if (!CGDisplayIsAsleep(ids[i])) {
            return true;
        }
    }
    return false;
}

int connectDaemon(int timeoutSec) {
    const char *path = activeSocketPath();
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(path) >= sizeof(addr.sun_path)) {
        return -1;
    }
    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct timeval tv;
    tv.tv_sec = timeoutSec;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int yes = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
    addr.sun_family = AF_UNIX;
    addr.sun_len = static_cast<unsigned char>(sizeof(addr));
    strlcpy(addr.sun_path, path, sizeof(addr.sun_path));
    if (connect(fd, reinterpret_cast<struct sockaddr *>(&addr), static_cast<socklen_t>(sizeof(addr))) != 0) {
        close(fd);
        return -1;
    }
    uid_t peer = static_cast<uid_t>(-1);
    gid_t gid = static_cast<gid_t>(-1);
    if (getpeereid(fd, &peer, &gid) != 0 || peer != g_expectedPeerUid.load(std::memory_order_acquire)) {
        os_log_error(lockFpLog(), "rejecting untrusted fingerprint socket peer uid=%u", peer);
        close(fd);
        return -1;
    }
    return fd;
}

bool writeLine(int fd, NSData *jsonData) {
    if (!jsonData) {
        return false;
    }
    NSMutableData *framed = [NSMutableData dataWithData:jsonData];
    const uint8_t nl = '\n';
    [framed appendBytes:&nl length:1];
    const auto *bytes = static_cast<const uint8_t *>(framed.bytes);
    size_t off = 0;
    while (off < framed.length) {
        const ssize_t n = write(fd, bytes + off, framed.length - off);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

NSData *readLine(int fd) {
    NSMutableData *buf = [NSMutableData dataWithCapacity:256];
    uint8_t byte = 0;
    while (buf.length < 16384) {
        const ssize_t n = read(fd, &byte, 1);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n != 1) {
            return nil;
        }
        if (byte == '\n') {
            return buf;
        }
        [buf appendBytes:&byte length:1];
    }
    return nil;
}

void sendCancelAsync(NSString *reqUUID) {
    if (!reqUUID.length) {
        return;
    }
    g_authCancelCount.fetch_add(1, std::memory_order_relaxed);
    NSArray *args = @[@"auth-cancel", @"--request", reqUUID];
    NSData *payload = [NSJSONSerialization dataWithJSONObject:args options:0 error:nil];
    if (!payload) {
        return;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        const int fd = connectDaemon(2);
        if (fd < 0) {
            return;
        }
        (void)writeLine(fd, payload);
        (void)readLine(fd);
        close(fd);
    });
}

bool consumeLockscreenTicketViaDaemon(const char *nonce, size_t nonceLen) {
    if (!isTicketNonceValid(nonce, nonceLen)) {
        return false;
    }
    const int fd = connectDaemon(3);
    if (fd < 0) {
        os_log_error(lockFpLog(), "auth-consume connect failed errno=%d", errno);
        return false;
    }
    NSString *req = [[NSUUID UUID] UUIDString];
    NSString *nonceStr = [[NSString alloc] initWithBytes:nonce length:nonceLen encoding:NSUTF8StringEncoding];
    if (!req.length || !nonceStr.length) {
        close(fd);
        return false;
    }
    NSArray *args = @[@"auth-consume", @"--request", req, @"--ticket", nonceStr];
    NSData *payload = [NSJSONSerialization dataWithJSONObject:args options:0 error:nil];
    if (!payload || !writeLine(fd, payload)) {
        os_log_error(lockFpLog(), "auth-consume write failed");
        close(fd);
        return false;
    }
    NSData *reply = readLine(fd);
    close(fd);
    if (!reply) {
        os_log_error(lockFpLog(), "auth-consume empty reply");
        return false;
    }
    id obj = [NSJSONSerialization JSONObjectWithData:reply options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) {
        return false;
    }
    NSDictionary *dict = static_cast<NSDictionary *>(obj);
    if ([dict[@"error"] isKindOfClass:[NSString class]]) {
        os_log_error(lockFpLog(), "auth-consume daemon error: %{public}@", static_cast<NSString *>(dict[@"error"]));
        return false;
    }
    NSString *resultStr = [dict[@"result"] isKindOfClass:[NSString class]] ? dict[@"result"] : nil;
    if (!resultStr.length) {
        return false;
    }
    NSData *innerData = [resultStr dataUsingEncoding:NSUTF8StringEncoding];
    id inner = innerData ? [NSJSONSerialization JSONObjectWithData:innerData options:0 error:nil] : nil;
    if (![inner isKindOfClass:[NSDictionary class]]) {
        return false;
    }
    id consumed = static_cast<NSDictionary *>(inner)[@"consumed"];
    const bool ok = ([consumed isKindOfClass:[NSNumber class]] && [consumed boolValue]);
    os_log(lockFpLog(), "auth-consume result=%{public}s", ok ? "ok" : "rejected");
    return ok;
}

void scheduleSessionAfterSettleLocked(void);

void stopWakeWatchdogLocked(void) {
    if (g_wakeWatchdog != nil) {
        dispatch_source_cancel(g_wakeWatchdog);
        g_wakeWatchdog = nil;
    }
}

void startWakeWatchdogLocked(void) {
    if (g_wakeWatchdog != nil || !g_activeLockUI) {
        return;
    }
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, monitorQueue());
    if (!timer) {
        return;
    }
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC),
                              500 * NSEC_PER_MSEC, 100 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(timer, ^{
        const auto cur = static_cast<SessionState>(g_state.load(std::memory_order_acquire));
        if (!g_activeLockUI || cur != SessionState::LockedDisplayOff) {
            stopWakeWatchdogLocked();
            return;
        }
        if (anyDisplayAwake()) {
            os_log(lockFpLog(), "wake watchdog detected awake display; scheduling session");
            stopWakeWatchdogLocked();
            scheduleSessionAfterSettleLocked();
        }
    });
    g_wakeWatchdog = timer;
    dispatch_resume(timer);
}

void cancelActiveSessionLocked(SessionState nextState) {
    if (nextState != SessionState::LockedDisplayOff) {
        stopWakeWatchdogLocked();
    }
    g_sessionEpoch.fetch_add(1, std::memory_order_acq_rel);
    g_state.store(static_cast<int>(nextState), std::memory_order_release);
    const int fd = g_activeFd.exchange(-1, std::memory_order_acq_rel);
    if (fd >= 0) {
        shutdown(fd, SHUT_RDWR);
        close(fd);
    }
    NSString *req = nil;
    os_unfair_lock_lock(&g_reqLock);
    if (g_activeRequestUUID[0] != '\0') {
        req = [NSString stringWithUTF8String:g_activeRequestUUID];
        g_activeRequestUUID[0] = '\0';
    }
    os_unfair_lock_unlock(&g_reqLock);
    if (req.length) {
        sendCancelAsync(req);
    }
    if (nextState == SessionState::LockedDisplayOff && g_activeLockUI != nil) {
        startWakeWatchdogLocked();
    }
}

void reportMismatchOnMain(int strike) {
    dispatch_async(dispatch_get_main_queue(), ^{
        id ui = g_activeLockUI;
        if (!ui || !isConsoleLocked()) {
            return;
        }
        SEL sel = @selector(authFailWithMessage:numFailedAttempts:);
        if ([ui respondsToSelector:sel]) {
            NSString *msg = (strike >= kMaxLockoutStrikes) ? @"指纹尝试次数过多，请输入密码" : nil;
            ((void (*)(id, SEL, id, int))objc_msgSend)(ui, sel, msg, strike);
        }
    });
}

void triggerUnlockOnMain(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        id ui = g_activeLockUI;
        if (!ui || !isConsoleLocked() || !anyDisplayAwake()) {
            return;
        }
        const uint64_t before = g_handleUnlockCalls.load(std::memory_order_acquire);
        SEL authSuccessSel = @selector(authSuccess);
        SEL handleUnlockSel = @selector(defaultScreenLockHandleUnlockResult:resetAuthWindowLevel:);
        if ([ui respondsToSelector:authSuccessSel]) {
            ((void (*)(id, SEL))objc_msgSend)(ui, authSuccessSel);
        }
        const uint64_t after = g_handleUnlockCalls.load(std::memory_order_acquire);
        if (after == before && [ui respondsToSelector:handleUnlockSel]) {
            __weak id weakUI = ui;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
                id stillUI = weakUI;
                if (stillUI && stillUI == g_activeLockUI && isConsoleLocked() &&
                    g_handleUnlockCalls.load(std::memory_order_acquire) == before) {
                    ((void (*)(id, SEL, BOOL, BOOL))objc_msgSend)(stillUI, handleUnlockSel, YES, YES);
                }
            });
        }
    });
}

void runIdentifyLoop(uint64_t epoch) {
    if (g_sessionEpoch.load(std::memory_order_acquire) != epoch) {
        return;
    }
    if (!g_activeLockUI || !isConsoleLocked()) {
        g_state.store(static_cast<int>(SessionState::IdleUnlocked), std::memory_order_release);
        return;
    }
    if (!anyDisplayAwake()) {
        g_state.store(static_cast<int>(SessionState::LockedDisplayOff), std::memory_order_release);
        return;
    }

    NSString *req = [[NSUUID UUID] UUIDString];
    os_unfair_lock_lock(&g_reqLock);
    strlcpy(g_activeRequestUUID, req.UTF8String, sizeof(g_activeRequestUUID));
    os_unfair_lock_unlock(&g_reqLock);
    g_state.store(static_cast<int>(SessionState::LockedListening), std::memory_order_release);

    NSArray *args = @[@"auth-identify", @"--request", req, @"--mode", @"lockscreen"];
    NSData *payload = [NSJSONSerialization dataWithJSONObject:args options:0 error:nil];
    if (!payload) {
        os_unfair_lock_lock(&g_reqLock);
        g_activeRequestUUID[0] = '\0';
        os_unfair_lock_unlock(&g_reqLock);
        return;
    }

    const int fd = connectDaemon(65);
    if (fd < 0) {
        if (g_sessionEpoch.load(std::memory_order_acquire) == epoch) {
            os_unfair_lock_lock(&g_reqLock);
            g_activeRequestUUID[0] = '\0';
            os_unfair_lock_unlock(&g_reqLock);
            g_state.store(static_cast<int>(SessionState::IdleUnlocked), std::memory_order_release);
        }
        return;
    }
    if (g_sessionEpoch.load(std::memory_order_acquire) != epoch) {
        close(fd);
        return;
    }
    g_activeFd.store(fd, std::memory_order_release);

    if (!writeLine(fd, payload)) {
        const int cur = g_activeFd.exchange(-1, std::memory_order_acq_rel);
        if (cur >= 0) {
            close(cur);
        }
        return;
    }

    NSString *ticket = nil;
    NSString *errorText = nil;
    while (g_sessionEpoch.load(std::memory_order_acquire) == epoch) {
        NSData *line = readLine(fd);
        if (!line) {
            break;
        }
        id obj = [NSJSONSerialization JSONObjectWithData:line options:0 error:nil];
        if (![obj isKindOfClass:[NSDictionary class]]) {
            break;
        }
        NSDictionary *dict = static_cast<NSDictionary *>(obj);
        if ([dict[@"activity"] isKindOfClass:[NSNumber class]] && [dict[@"activity"] boolValue]) {
            if ([dict[@"mismatch"] isKindOfClass:[NSNumber class]]) {
                const int strike = [dict[@"mismatch"] intValue];
                if (strike > 0) {
                    reportMismatchOnMain(strike);
                }
            }
            continue;
        }
        if ([dict[@"error"] isKindOfClass:[NSString class]]) {
            errorText = dict[@"error"];
            break;
        }
        NSString *resultStr = [dict[@"result"] isKindOfClass:[NSString class]] ? dict[@"result"] : nil;
        if (resultStr.length) {
            NSData *innerData = [resultStr dataUsingEncoding:NSUTF8StringEncoding];
            id inner = innerData ? [NSJSONSerialization JSONObjectWithData:innerData options:0 error:nil] : nil;
            if ([inner isKindOfClass:[NSDictionary class]]) {
                NSString *t = static_cast<NSDictionary *>(inner)[@"ticket"];
                if ([t isKindOfClass:[NSString class]] && t.UTF8String != nullptr &&
                    isTicketNonceValid(t.UTF8String, strlen(t.UTF8String))) {
                    ticket = t;
                }
            }
        }
        break;
    }

    const int cur = g_activeFd.exchange(-1, std::memory_order_acq_rel);
    if (cur >= 0) {
        close(cur);
    }
    if (g_sessionEpoch.load(std::memory_order_acquire) != epoch) {
        return;
    }
    os_unfair_lock_lock(&g_reqLock);
    g_activeRequestUUID[0] = '\0';
    os_unfair_lock_unlock(&g_reqLock);

    if (ticket.length) {
        if (!anyDisplayAwake()) {
            os_log(lockFpLog(), "dropping lockscreen fingerprint ticket because display is asleep");
            g_state.store(static_cast<int>(SessionState::LockedDisplayOff), std::memory_order_release);
            return;
        }
        uid_t owner = 0;
        bool consumed = false;
        if (consoleOwnerUid(&owner)) {
            const char *nonce = ticket.UTF8String;
            const size_t nonceLen = strlen(nonce);
            if (geteuid() == g_expectedTicketDirUid.load(std::memory_order_acquire)) {
                int localErr = 0;
                consumed = consumeLockscreenTicket(nonce, nonceLen, owner, &localErr);
                if (!consumed && (localErr == EACCES || localErr == EPERM)) {
                    consumed = consumeLockscreenTicketViaDaemon(nonce, nonceLen);
                }
            } else {
                consumed = consumeLockscreenTicketViaDaemon(nonce, nonceLen);
            }
        }
        if (consumed) {
            os_log(lockFpLog(), "verified lockscreen fingerprint ticket; unlocking");
            g_state.store(static_cast<int>(SessionState::IdleUnlocked), std::memory_order_release);
            triggerUnlockOnMain();
        } else {
            os_log_error(lockFpLog(), "rejected invalid/expired lockscreen fingerprint ticket");
        }
        return;
    }

    if (errorText.length) {
        os_log(lockFpLog(), "auth-identify returned error: %{public}@", errorText);
    }
    if (errorText.length && [errorText.lowercaseString containsString:@"lockout"]) {
        g_state.store(static_cast<int>(SessionState::LockedLockout), std::memory_order_release);
        return;
    }
    if (errorText.length && [errorText.lowercaseString containsString:@"timeout"] && g_activeLockUI &&
        isConsoleLocked() && anyDisplayAwake()) {
        // Re-arm silently while the Lock Screen remains awake.
        dispatch_async(monitorQueue(), ^{
            runIdentifyLoop(epoch);
        });
    }
}

void scheduleSessionAfterSettleLocked(void) {
    if (!g_activeLockUI) {
        cancelActiveSessionLocked(SessionState::IdleUnlocked);
        return;
    }
    if (!anyDisplayAwake()) {
        cancelActiveSessionLocked(SessionState::LockedDisplayOff);
        return;
    }
    const auto curState = static_cast<SessionState>(g_state.load(std::memory_order_acquire));
    if (curState == SessionState::LockedLockout) {
        return;
    }
    cancelActiveSessionLocked(SessionState::LockedSettling);
    const uint64_t epoch = g_sessionEpoch.load(std::memory_order_acquire);
    const uint32_t settle = g_settleMs.load(std::memory_order_acquire);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, static_cast<int64_t>(settle) * NSEC_PER_MSEC),
                   dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                       runIdentifyLoop(epoch);
                   });
}

void scheduleSessionAfterSettle(void) {
    dispatch_async(monitorQueue(), ^{
        scheduleSessionAfterSettleLocked();
    });
}

void cancelSession(SessionState nextState) {
    dispatch_async(monitorQueue(), ^{
        cancelActiveSessionLocked(nextState);
    });
}

void backlightInterestCallback(void *refcon, io_service_t service, natural_t messageType, void *messageArgument);

void ensureBacklightInterestOnMain(void) {
    if (g_backlightNotifier != IO_OBJECT_NULL) {
        return;
    }
    io_service_t backlightSvc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleARMBacklight"));
    if (backlightSvc == IO_OBJECT_NULL) {
        return;
    }
    if (!g_backlightNotifyPort) {
        g_backlightNotifyPort = IONotificationPortCreate(kIOMainPortDefault);
    }
    if (g_backlightNotifyPort) {
        if (IOServiceAddInterestNotification(g_backlightNotifyPort, backlightSvc, kIOGeneralInterest,
                                             backlightInterestCallback, nullptr, &g_backlightNotifier) == KERN_SUCCESS) {
            CFRunLoopAddSource(CFRunLoopGetMain(), IONotificationPortGetRunLoopSource(g_backlightNotifyPort),
                               kCFRunLoopCommonModes);
            os_log(lockFpLog(), "attached AppleARMBacklight interest notification");
        }
    }
    IOObjectRelease(backlightSvc);
}

void ensureBacklightInterest(void) {
    if ([NSThread isMainThread]) {
        ensureBacklightInterestOnMain();
    } else {
        dispatch_async(dispatch_get_main_queue(), ^{
            ensureBacklightInterestOnMain();
        });
    }
}

void swizzled_screenLockDidShow(id self, SEL _cmd) {
    if (g_origScreenLockDidShow) {
        g_origScreenLockDidShow(self, _cmd);
    }
    if (g_monitorStarted.load(std::memory_order_acquire)) {
        ensureBacklightInterest();
    }
    g_activeLockUI = self;
    os_log(lockFpLog(), "_screenLockWindowDidShow ioConsoleLocked=%d awake=%d panel=%d",
           queryIOConsoleLocked(), anyDisplayAwake() ? 1 : 0, queryBacklightPanelAwake());
    g_state.store(static_cast<int>(SessionState::LockedDisplayOff), std::memory_order_release);
    scheduleSessionAfterSettle();
}

void swizzled_raiseLockUI(id self, SEL _cmd) {
    if (g_origRaiseLockUI) {
        g_origRaiseLockUI(self, _cmd);
    }
    if (g_monitorStarted.load(std::memory_order_acquire)) {
        ensureBacklightInterest();
    }
    g_activeLockUI = self;
    os_log(lockFpLog(), "_raiseLockUI ioConsoleLocked=%d awake=%d panel=%d",
           queryIOConsoleLocked(), anyDisplayAwake() ? 1 : 0, queryBacklightPanelAwake());
    g_state.store(static_cast<int>(SessionState::LockedDisplayOff), std::memory_order_release);
    scheduleSessionAfterSettle();
}

void swizzled_closeAuthAndReset(id self, SEL _cmd, id sender) {
    g_activeLockUI = nil;
    cancelSession(SessionState::IdleUnlocked);
    if (g_origCloseAuthAndReset) {
        g_origCloseAuthAndReset(self, _cmd, sender);
    }
}

void swizzled_lowerLockUI(id self, SEL _cmd) {
    g_activeLockUI = nil;
    cancelSession(SessionState::IdleUnlocked);
    if (g_origLowerLockUI) {
        g_origLowerLockUI(self, _cmd);
    }
}

void swizzled_authSuccess(id self, SEL _cmd) {
    if (g_origAuthSuccess) {
        g_origAuthSuccess(self, _cmd);
    }
}

void swizzled_handleUnlockResult(id self, SEL _cmd, BOOL result, BOOL resetLevel) {
    g_handleUnlockCalls.fetch_add(1, std::memory_order_release);
    if (g_origHandleUnlockResult) {
        g_origHandleUnlockResult(self, _cmd, result, resetLevel);
    }
}

template <typename Fn>
bool swizzleMethod(Class cls, SEL sel, Fn replacement, Fn *outOriginal) {
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) {
        return false;
    }
    IMP prev = method_setImplementation(m, reinterpret_cast<IMP>(replacement));
    if (outOriginal) {
        *outOriginal = reinterpret_cast<Fn>(prev);
    }
    return prev != nullptr;
}

void powerCallback(void *refcon, io_service_t service, natural_t messageType, void *messageArgument) {
    (void)refcon;
    (void)service;
    switch (messageType) {
        case kIOMessageCanSystemSleep:
        case kIOMessageSystemWillSleep:
            cancelSession(SessionState::LockedDisplayOff);
            if (g_powerConn != IO_OBJECT_NULL) {
                IOAllowPowerChange(g_powerConn, reinterpret_cast<long>(messageArgument));
            }
            break;
        case kIOMessageSystemHasPoweredOn:
            if (g_activeLockUI && isConsoleLocked()) {
                scheduleSessionAfterSettle();
            }
            break;
        default:
            break;
    }
}

void displayWranglerCallback(void *refcon, io_service_t service, natural_t messageType, void *messageArgument) {
    (void)refcon;
    (void)service;
    (void)messageArgument;
    if (messageType == kIOMessageDeviceWillPowerOff) {
        os_log(lockFpLog(), "IODisplayWrangler will power off");
        cancelSession(SessionState::LockedDisplayOff);
    } else if (messageType == kIOMessageDeviceHasPoweredOn) {
        os_log(lockFpLog(), "IODisplayWrangler powered on activeLockUI=%d", g_activeLockUI != nil ? 1 : 0);
        if (g_activeLockUI != nil) {
            scheduleSessionAfterSettle();
        }
    }
}

void backlightInterestCallback(void *refcon, io_service_t service, natural_t messageType, void *messageArgument) {
    (void)refcon;
    (void)service;
    (void)messageArgument;
    if (messageType != kIOMessageServicePropertyChange &&
        messageType != kIOMessageDeviceWillPowerOff &&
        messageType != kIOMessageDeviceHasPoweredOn) {
        return;
    }
    const int panelAwake = queryBacklightPanelAwake();
    os_log(lockFpLog(), "AppleARMBacklight interest msg=0x%x panelAwake=%d activeLockUI=%d",
           messageType, panelAwake, g_activeLockUI != nil ? 1 : 0);
    if (panelAwake == 0) {
        cancelSession(SessionState::LockedDisplayOff);
    } else if (panelAwake == 1 && g_activeLockUI != nil) {
        const auto cur = static_cast<SessionState>(g_state.load(std::memory_order_acquire));
        if (cur == SessionState::LockedDisplayOff) {
            scheduleSessionAfterSettle();
        }
    }
}

void displayReconfigCallback(CGDirectDisplayID display, CGDisplayChangeSummaryFlags flags, void *userInfo) {
    (void)display;
    (void)userInfo;
    if (!g_activeLockUI || !isConsoleLocked()) {
        return;
    }
    if (flags & (kCGDisplayAddFlag | kCGDisplayEnabledFlag | kCGDisplayDesktopShapeChangedFlag)) {
        scheduleSessionAfterSettle();
    } else if (flags & (kCGDisplayRemoveFlag | kCGDisplayDisabledFlag)) {
        if (!anyDisplayAwake()) {
            cancelSession(SessionState::LockedDisplayOff);
        }
    }
}

bool installHooksAndMonitor(bool registerSystemPower) {
    Class lockCls = objc_getClass("LWDefaultScreenLockUI");
    if (!lockCls) {
        return false;
    }
    bool expected = false;
    if (g_hooksInstalled.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        const bool okShow = swizzleMethod(lockCls, @selector(_screenLockWindowDidShow), swizzled_screenLockDidShow,
                                          &g_origScreenLockDidShow);
        const bool okRaise = swizzleMethod(lockCls, @selector(_raiseLockUI), swizzled_raiseLockUI,
                                           &g_origRaiseLockUI);
        const bool okClose = swizzleMethod(lockCls, @selector(closeAuthAndReset:), swizzled_closeAuthAndReset,
                                           &g_origCloseAuthAndReset);
        const bool okLower = swizzleMethod(lockCls, @selector(_lowerLockUI), swizzled_lowerLockUI,
                                           &g_origLowerLockUI);
        const bool okSuccess = swizzleMethod(lockCls, @selector(authSuccess), swizzled_authSuccess,
                                             &g_origAuthSuccess);
        const bool okHandle = swizzleMethod(lockCls, @selector(defaultScreenLockHandleUnlockResult:resetAuthWindowLevel:),
                                            swizzled_handleUnlockResult, &g_origHandleUnlockResult);
        os_log(lockFpLog(), "swizzled LWDefaultScreenLockUI show=%d raise=%d close=%d lower=%d success=%d handle=%d",
               okShow ? 1 : 0, okRaise ? 1 : 0, okClose ? 1 : 0,
               okLower ? 1 : 0, okSuccess ? 1 : 0, okHandle ? 1 : 0);
    }
    if (registerSystemPower && !g_monitorStarted.exchange(true, std::memory_order_acq_rel)) {
        g_powerConn = IORegisterForSystemPower(nullptr, &g_powerNotifyPort, powerCallback, &g_powerNotifier);
        if (g_powerNotifyPort) {
            CFRunLoopAddSource(CFRunLoopGetMain(), IONotificationPortGetRunLoopSource(g_powerNotifyPort),
                               kCFRunLoopCommonModes);
        }
        io_service_t wrangler = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IODisplayWrangler"));
        if (wrangler != IO_OBJECT_NULL) {
            g_wranglerNotifyPort = IONotificationPortCreate(kIOMainPortDefault);
            if (g_wranglerNotifyPort) {
                if (IOServiceAddInterestNotification(g_wranglerNotifyPort, wrangler, kIOGeneralInterest,
                                                     displayWranglerCallback, nullptr, &g_wranglerNotifier) == KERN_SUCCESS) {
                    CFRunLoopAddSource(CFRunLoopGetMain(), IONotificationPortGetRunLoopSource(g_wranglerNotifyPort),
                                       kCFRunLoopCommonModes);
                }
            }
            IOObjectRelease(wrangler);
        }
        ensureBacklightInterest();
        CGDisplayRegisterReconfigurationCallback(displayReconfigCallback, nullptr);
        NSDistributedNotificationCenter *dnc = [NSDistributedNotificationCenter defaultCenter];
        [dnc addObserverForName:@"com.apple.screenIsLocked" object:nil queue:nil usingBlock:^(NSNotification *) {
            os_log(lockFpLog(), "screenIsLocked activeLockUI=%d awake=%d", g_activeLockUI != nil ? 1 : 0, anyDisplayAwake() ? 1 : 0);
            if (g_activeLockUI != nil) {
                scheduleSessionAfterSettle();
            }
        }];
        [dnc addObserverForName:@"com.apple.screenIsUnlocked" object:nil queue:nil usingBlock:^(NSNotification *) {
            os_log(lockFpLog(), "screenIsUnlocked");
            g_activeLockUI = nil;
            cancelSession(SessionState::IdleUnlocked);
        }];
        os_log(lockFpLog(), "installed LWDefaultScreenLockUI fingerprint bridge (uid=%u wrangler=%d backlight=%d)",
               geteuid(), g_wranglerNotifier != IO_OBJECT_NULL ? 1 : 0,
               g_backlightNotifier != IO_OBJECT_NULL ? 1 : 0);
    }
    return true;
}

bool isLoginWindowExecutable(void) {
    char path[1024];
    uint32_t size = sizeof(path);
    if (_NSGetExecutablePath(path, &size) != 0) {
        return false;
    }
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    return strcmp(base, "loginwindow") == 0;
}

}  // namespace

@interface UniXNULockscreenFpBootstrap : NSObject
@end

@implementation UniXNULockscreenFpBootstrap
+ (void)load {
    const char *keepEnv = getenv("UNIXNU_LOCKSCREEN_FP_KEEP_ENV");
    if (!keepEnv || strcmp(keepEnv, "1") != 0) {
        unsetenv("DYLD_INSERT_LIBRARIES");
    }
    const char *disabled = getenv("UNIXNU_LOCKSCREEN_FP_DISABLE");
    if (disabled && strcmp(disabled, "1") == 0) {
        return;
    }
    if (!isLoginWindowExecutable()) {
        return;
    }
    dispatch_async(monitorQueue(), ^{
        for (int attempt = 0; attempt < 20; ++attempt) {
            if (installHooksAndMonitor(true)) {
                return;
            }
            usleep(100000);
        }
    });
}
@end

extern "C" {

int unixnu_lockscreen_fp_install_for_testing(void) {
    return installHooksAndMonitor(false) ? 1 : 0;
}

void unixnu_lockscreen_fp_set_ipc_for_testing(const char *sockPath,
                                              const char *ticketDir,
                                              uid_t peerUid,
                                              uid_t ticketDirUid,
                                              uid_t consoleOwnerUid) {
    if (sockPath) {
        strlcpy(g_socketPath, sockPath, sizeof(g_socketPath));
    }
    if (ticketDir) {
        strlcpy(g_ticketDir, ticketDir, sizeof(g_ticketDir));
    }
    g_expectedPeerUid.store(peerUid, std::memory_order_release);
    g_expectedTicketDirUid.store(ticketDirUid, std::memory_order_release);
    g_consoleOwnerOverride.store(consoleOwnerUid, std::memory_order_release);
}

void unixnu_lockscreen_fp_set_state_overrides_for_testing(int locked, int displayAwake, uint32_t settleMs) {
    g_lockedOverride.store(locked, std::memory_order_release);
    g_displayAwakeOverride.store(displayAwake, std::memory_order_release);
    g_settleMs.store(settleMs, std::memory_order_release);
}

void unixnu_lockscreen_fp_notify_display_sleep_for_testing(void) {
    cancelSession(SessionState::LockedDisplayOff);
}

int unixnu_lockscreen_fp_state_for_testing(void) {
    return g_state.load(std::memory_order_acquire);
}

uint32_t unixnu_lockscreen_fp_cancel_count_for_testing(void) {
    return g_authCancelCount.load(std::memory_order_relaxed);
}

}  // extern "C"
