import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
    var launched = false;
  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
      dummy_method_to_enforce_bundling()
    // https://github.com/leanflutter/window_manager/issues/214
    return false
  }
    
    override func applicationShouldOpenUntitledFile(_ sender: NSApplication) -> Bool {
        if (launched) {
            handle_applicationShouldOpenUntitledFile();
        }
        return true
    }
    
    override func applicationDidFinishLaunching(_ aNotification: Notification) {
        launched = true;
        NSApplication.shared.activate(ignoringOtherApps: true);
        if CommandLine.arguments.contains("--cm") {
            AppDelegate.qrdRetargetQuit(NSApp.mainMenu, to: self)
        }
    }

    /// The connection window's process ends here, whoever asked for it (Dart, the menu, a
    /// log-out). Going on to `exit` would destroy what Flutter's display link thread still uses,
    /// and the process would abort now and then. Nothing is left to do: the connections are
    /// closed or live in another process, and the log is written line by line.
    ///
    /// 连接窗口的进程在这里结束，无论由谁发起（Dart、菜单、注销）。继续走到 `exit`，会销毁
    /// Flutter 显示链接线程还在用的对象，进程偶尔会崩溃。此时已没有要做的事：连接已关闭或在
    /// 另一个进程里，日志是逐行写入的。
    override func applicationWillTerminate(_ aNotification: Notification) {
        if CommandLine.arguments.contains("--cm") {
            _exit(0)
        }
    }

    /// QRDesk（29 号文档 P0-2 / 29d [01]）：被控端提示窗（--cm）进程里，
    /// 菜单“退出”（Cmd+Q）不再直接 terminate，而是走与关闭按钮相同的路径：
    /// window_manager 拦下关闭，Dart 的 onWindowClose 在有活动连接时收起提示窗，
    /// 没有连接时照常退出。程序自己的 NSApp.terminate（quit_gui、更新）、
    /// 注销和关机不经过菜单，不受影响。
    static func qrdRetargetQuit(_ menu: NSMenu?, to target: AppDelegate) {
        guard let menu = menu else { return }
        for item in menu.items {
            if item.action == #selector(NSApplication.terminate(_:)) {
                item.target = target
                item.action = #selector(AppDelegate.qrdQuitRequested(_:))
            }
            qrdRetargetQuit(item.submenu, to: target)
        }
    }

    @objc func qrdQuitRequested(_ sender: Any?) {
        let windows = NSApp.windows.filter { $0.isVisible || $0.isMiniaturized }
        guard let window = NSApp.keyWindow ?? NSApp.mainWindow ?? windows.first else {
            // 没有窗口：没有可保护的提示窗，照常退出。
            NSApp.terminate(sender)
            return
        }
        // 与点关闭按钮相同：交给窗口代理（window_manager）决定。
        if window.delegate?.windowShouldClose?(window) ?? true {
            window.close()
        }
    }
}
