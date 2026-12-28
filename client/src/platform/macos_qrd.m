// legacy 1.6.0: native helpers for the macOS privacy screen
// (legacy design notes v1.6, section 6).
//
// * The QRDesk virtual displays (vendor 0x4652, vdisplay.rs) have no panel
//   anyone can look at, so they never count as "physical" here.
// * The notice screen is a shielding-level window on every physical display. It is
//   kept out of the remote picture by adding its window numbers to the
//   ScreenCaptureKit filter (libs/scrap/src/sck/mod.rs), not by sharingType, which
//   ScreenCaptureKit no longer honours.
// * Locking uses the private SACLockScreenImmediate, looked up at run time.

#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <ApplicationServices/ApplicationServices.h>
#import <Security/AuthSession.h>
#include <dlfcn.h>
#include <stdint.h>

#define FR_VD_VENDOR 0x4652

// The notice, main thread only: one window per screen, keyed by display id. `g_notice_text` is
// nil while no notice is up.
//
// 提示窗口，只在主线程使用：每块屏幕一个，以显示器 id 为键。没有显示提示时 `g_notice_text` 为 nil。
static NSMutableDictionary<NSNumber *, NSWindow *> *g_notice_windows;
static NSString *g_notice_text;
static void (*g_notice_changed)(const uint32_t *ids, uint32_t n);

static BOOL fr_is_physical(CGDirectDisplayID d) {
    return CGDisplayVendorNumber(d) != FR_VD_VENDOR;
}

uint32_t fr_privacy_physical_count(void) {
    uint32_t n = 0;
    CGDirectDisplayID ids[32];
    if (CGGetOnlineDisplayList(32, ids, &n) != kCGErrorSuccess) return 0;
    uint32_t c = 0;
    for (uint32_t i = 0; i < n; i++)
        if (fr_is_physical(ids[i])) c++;
    return c;
}

int32_t fr_is_qrd_virtual_display(uint32_t d) { return !fr_is_physical(d); }

static void fr_on_main(dispatch_block_t b) {
    if ([NSThread isMainThread])
        b();
    else
        dispatch_sync(dispatch_get_main_queue(), b);
}

// The displays that need a window: each physical one that shows a picture. In a mirror set that
// is the one being mirrored, even if it is one of ours: the physical panel shows its picture.
//
// 需要窗口的显示器：每个正在显示画面的物理显示器。镜像时取被镜像的那个，哪怕它是我们的虚拟屏，
// 因为物理屏幕显示的就是它的画面。
static NSArray<NSNumber *> *fr_notice_targets(void) {
    uint32_t n = 0;
    CGDirectDisplayID ids[32];
    if (CGGetOnlineDisplayList(32, ids, &n) != kCGErrorSuccess) return nil;
    NSMutableArray *out = [NSMutableArray array];
    for (uint32_t i = 0; i < n; i++) {
        if (!fr_is_physical(ids[i])) continue;
        CGDirectDisplayID source = CGDisplayMirrorsDisplay(ids[i]);
        if (source == kCGNullDirectDisplay) source = ids[i];
        if (!CGDisplayIsActive(source) || CGRectIsEmpty(CGDisplayBounds(source))) continue;
        if (![out containsObject:@(source)]) [out addObject:@(source)];
    }
    return out;
}

// Whether the window server really has this window on screen over the whole display. AppKit's
// own frame is not proof: it lags behind while displays change, and it moves windows by itself.
//
// 窗口服务器上，这个窗口是否真的显示着并盖住整个显示器。不能只看 AppKit 记录的位置：显示器变化时
// 它会滞后，还会自行挪动窗口。
static BOOL fr_notice_covers(NSWindow *w, CGDirectDisplayID d) {
    if (!w || w.windowNumber <= 0) return NO;
    const void *num = (const void *)(uintptr_t)w.windowNumber;
    CFArrayRef ids = CFArrayCreate(NULL, &num, 1, NULL);
    NSArray *info = CFBridgingRelease(CGWindowListCreateDescriptionFromArray(ids));
    CFRelease(ids);
    NSDictionary *one = info.firstObject;
    CGRect r;
    if (![one[(id)kCGWindowIsOnscreen] boolValue] ||
        !CGRectMakeWithDictionaryRepresentation(
            (__bridge CFDictionaryRef)one[(id)kCGWindowBounds], &r))
        return NO;
    return CGRectContainsRect(r, CGDisplayBounds(d));
}

static NSWindow *fr_notice_window(CGDirectDisplayID d) {
    // CoreGraphics measures down from the top of the main display, AppKit up from its bottom.
    CGRect b = CGDisplayBounds(d);
    CGFloat main_h = CGDisplayBounds(CGMainDisplayID()).size.height;
    NSRect frame = NSMakeRect(b.origin.x, main_h - b.origin.y - b.size.height, b.size.width,
                              b.size.height);
    NSWindow *w = [[NSWindow alloc] initWithContentRect:frame
                                              styleMask:NSWindowStyleMaskBorderless
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    w.level = CGShieldingWindowLevel();
    w.opaque = YES;
    w.backgroundColor = NSColor.blackColor;
    w.ignoresMouseEvents = YES;
    w.releasedWhenClosed = NO;
    w.hasShadow = NO;
    w.collectionBehavior = NSWindowCollectionBehaviorCanJoinAllSpaces |
                           NSWindowCollectionBehaviorStationary |
                           NSWindowCollectionBehaviorFullScreenAuxiliary |
                           NSWindowCollectionBehaviorIgnoresCycle;
    NSTextField *label = [NSTextField labelWithString:g_notice_text];
    label.textColor = [NSColor colorWithWhite:0.85 alpha:1];
    label.font = [NSFont systemFontOfSize:MAX(24, frame.size.height / 30)
                                   weight:NSFontWeightMedium];
    label.alignment = NSTextAlignmentCenter;
    label.translatesAutoresizingMaskIntoConstraints = NO;
    [w.contentView addSubview:label];
    [NSLayoutConstraint activateConstraints:@[
        [label.centerXAnchor constraintEqualToAnchor:w.contentView.centerXAnchor],
        [label.centerYAnchor constraintEqualToAnchor:w.contentView.centerYAnchor],
        [label.widthAnchor constraintLessThanOrEqualToAnchor:w.contentView.widthAnchor
                                                  multiplier:0.9],
    ]];
    [w setFrame:frame display:YES];
    [w orderFrontRegardless];
    return w;
}

// Makes the windows match the displays there are now: adds the missing ones, replaces those that
// no longer cover their screen, drops the rest, and reports the new window numbers when any
// changed. 1 = every screen was already covered (or no notice is up), 0 = something had to be
// done or a screen is not covered, so ask again. Main thread only.
//
// 让提示窗口与当前的显示器一致：补上缺的，换掉盖不住屏幕的，撤掉多余的，有变化就报告新的窗口编号。
// 返回 1 表示所有屏幕本来就都盖着（或没有显示提示）；0 表示刚做了修补或有屏幕没盖住，要再问一次。
// 只能在主线程调用。
int32_t fr_notice_refresh(void) {
    if (!g_notice_text) return 1;
    @autoreleasepool {
        NSArray<NSNumber *> *targets = fr_notice_targets();
        if (!targets) return 0;
        BOOL covered = YES, changed = NO;
        for (NSNumber *d in targets) {
            NSWindow *old = g_notice_windows[d];
            if (fr_notice_covers(old, d.unsignedIntValue)) continue;
            covered = NO;
            changed = YES;
            // The old window goes only after the new one is up.
            g_notice_windows[d] = fr_notice_window(d.unsignedIntValue);
            [old orderOut:nil];
        }
        for (NSNumber *d in g_notice_windows.allKeys) {
            if ([targets containsObject:d]) continue;
            [g_notice_windows[d] orderOut:nil];
            [g_notice_windows removeObjectForKey:d];
            changed = YES;
        }
        if (changed && g_notice_changed) {
            uint32_t ids[32];
            uint32_t n = 0;
            for (NSWindow *w in g_notice_windows.allValues)
                if (n < 32) ids[n++] = (uint32_t)w.windowNumber;
            g_notice_changed(ids, n);
        }
        return covered;
    }
}

// Show the notice on every physical screen. Returns how many windows exist. `changed` gets the
// window numbers (CGWindowIDs), now and after every later change (fr_notice_refresh).
//
// 在每个物理屏幕上显示提示窗口，返回窗口数。窗口编号经 `changed` 报告，现在一次，以后每次变化
// （fr_notice_refresh）再报。在主线程执行并等它做完。
int32_t fr_notice_show(const char *text_utf8, void (*changed)(const uint32_t *ids, uint32_t n)) {
    __block int32_t count = 0;
    NSString *text = (text_utf8 ? @(text_utf8) : nil) ?: @"";
    fr_on_main(^{
      @autoreleasepool {
          if (!NSApp) [NSApplication sharedApplication];
          for (NSWindow *w in g_notice_windows.allValues) [w orderOut:nil];
          g_notice_windows = [NSMutableDictionary dictionary];
          g_notice_text = text;
          g_notice_changed = changed;
          fr_notice_refresh();
          count = (int32_t)g_notice_windows.count;
          if (count == 0) g_notice_text = nil;
      }
    });
    return count;
}

void fr_notice_hide(void) {
    fr_on_main(^{
      g_notice_text = nil;
      for (NSWindow *w in g_notice_windows.allValues) [w orderOut:nil];
      [g_notice_windows removeAllObjects];
    });
}

// 1 = locked via SACLockScreenImmediate, 2 = display put to sleep instead (locks
// only if "require password after sleep" is on), 0 = nothing worked.
//
// 锁屏。返回 1 表示已锁；2 表示只让显示器睡眠，要用户开启了“睡眠后需要密码”才算锁住；0 表示
// 都没有成功。
int32_t fr_lock_screen(void) {
    void *h = dlopen("/System/Library/PrivateFrameworks/login.framework/Versions/Current/login",
                     RTLD_LAZY);
    if (h) {
        int (*lock)(void) = (int (*)(void))dlsym(h, "SACLockScreenImmediate");
        if (lock) {
            lock();
            return 1;
        }
    }
    NSTask *t = [[NSTask alloc] init];
    t.launchPath = @"/usr/bin/pmset";
    t.arguments = @[ @"displaysleepnow" ];
    @try {
        [t launch];
        [t waitUntilExit];
        return t.terminationStatus == 0 ? 2 : 0;
    } @catch (NSException *e) {
        return 0;
    }
}

// The UUID of display `d` into `out`, NUL-terminated; it stays the same when the display is
// numbered anew. Both objects come from a Create function, so both are released here.
//
// 把显示器 `d` 的 UUID 写入 `out`（以 NUL 结尾）；显示器重新编号后它不变。两个对象都由 Create 函数
// 得到，因此都在这里释放。
int32_t fr_display_uuid(uint32_t d, char *out, uint32_t cap) {
    CFUUIDRef uuid = CGDisplayCreateUUIDFromDisplayID(d);
    if (!uuid) return 0;
    CFStringRef text = CFUUIDCreateString(kCFAllocatorDefault, uuid);
    CFRelease(uuid);
    if (!text) return 0;
    int32_t ok = CFStringGetCString(text, out, cap, kCFStringEncodingUTF8) ? 1 : 0;
    CFRelease(text);
    return ok;
}

// The login session this process belongs to; another one after logging out and in. 0 = unknown.
uint32_t fr_security_session(void) {
    SecuritySessionId id = 0;
    SessionAttributeBits bits = 0;
    if (SessionGetInfo(callerSecuritySession, &id, &bits) != errSessionSuccess) return 0;
    return id;
}
