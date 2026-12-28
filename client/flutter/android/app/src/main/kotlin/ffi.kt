// ffi.kt

package ffi

import android.content.Context
import android.util.Log
import java.nio.ByteBuffer

import com.carriez.flutter_hbb.RdClipboardManager

object FFI {
    /**
     * False when the core library cannot be loaded (the package is damaged, as b86 was). Nothing
     * here may be called then: every such call throws. Whatever the system starts by itself (the
     * application, broadcasts, services) checks this first and does nothing; otherwise the process
     * crashes each time and the system starts it again and again. Kept in memory only, so a
     * repaired package works at its first start.
     *
     * 核心库加载不了时为 false（安装包损坏，如 b86）。此时这里的函数一个都不能调，一调就抛错。凡是系统
     * 会自行启动的（应用、广播、服务）都先查它，为 false 就什么也不做；否则进程每次启动都崩溃，又被系统
     * 反复拉起。只记在内存里，重新装好的包第一次启动就恢复正常。
     */
    val available: Boolean = try {
        System.loadLibrary("rustdesk")
        true
    } catch (e: LinkageError) {
        Log.e("ffi", "the core library cannot be loaded, the app stays idle", e)
        false
    }

    external fun init(ctx: Context)
    external fun onAppStart(ctx: Context)
    external fun setClipboardManager(clipboardManager: RdClipboardManager)
    external fun startServer(app_dir: String, custom_client_config: String)
    external fun startService()
    external fun onVideoFrameUpdate(buf: ByteBuffer)
    external fun onAudioFrameUpdate(buf: ByteBuffer)
    external fun translateLocale(localeName: String, input: String): String
    external fun refreshScreen()
    external fun closeAllSessions()
    external fun onScreenSharingRevoked(): Int
    external fun onUpdateInstallResult(session: Int, status: Int, message: String): Boolean
    external fun setFrameRawEnable(name: String, value: Boolean)
    external fun setCodecInfo(info: String)
    external fun getLocalOption(key: String): String
    external fun getBuildinOption(key: String): String
    external fun onClipboardUpdate(clips: ByteBuffer)
    external fun isServiceClipboardEnabled(): Boolean
}
