package com.carriez.flutter_hbb

// QRD (doc 87): installs an update the Rust side has already checked against the signed release
// manifest (signature, platform, build, channel, size, sha256). Here, before handing it to the
// system's PackageInstaller: the APK is ours (package name), it is the build the manifest names
// (version code), and it is signed by the same certificate as the installed app. The system checks
// the signature again and refuses a different one.
// QRD（文档 87）：安装 Rust 一侧已按签名清单核对过的更新（签名、平台、build、渠道、大小、
// sha256）。交给系统 PackageInstaller 之前，这里再核对：包名是本应用、版本号等于清单里的 build、
// 签名证书与已装版本相同。系统自己还会再核对一次签名，不同就拒装。

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.util.Log
import androidx.annotation.Keep
import ffi.FFI
import java.io.File
import java.security.DigestInputStream
import java.security.MessageDigest

@Keep
object UpdateInstaller {
    private const val TAG = "QrdUpdate"
    const val ACTION_STATUS = "com.quickremotedesk.UPDATE_STATUS"
    private const val CHANNEL = "qrd-update"
    private const val NOTIFY_ID = 4711
    /** Set before an install; the app starts its service again after the update. */
    const val PREF_RESTART = "qrd-update-restart"
    /** The installer session of the latest install; answers for any other are stale. */
    const val PREF_SESSION = "qrd-update-session"
    /** The session id put on our own status intent. */
    const val EXTRA_QRD_SESSION = "qrd_session"
    /** A failure Rust could not take yet ("session|status|message"); given to it later (M1). */
    const val PREF_LATE = "qrd-update-late"

    /** The system's confirmation for the open install, to show again (b84 review M2). */
    @Volatile
    private var lastConfirm: Intent? = null

    /**
     * Called from Rust (qrd_update.rs, through the application context, so it works whether or
     * not the service ever ran): starts the install of [path], which must be build [build] with
     * sha256 [sha256]. Returns "ok:<session id>" once the session is committed (the outcome comes
     * later through [FFI.onUpdateInstallResult], with that id), else why not.
     * 由 Rust 调用（qrd_update.rs，经应用级 Context，服务没启动过也能用）：开始安装 [path]，它必须是
     * build [build]、sha256 为 [sha256]。会话提交后返回 "ok:<会话编号>"（结果稍后经
     * [FFI.onUpdateInstallResult] 带着这个编号送回），否则返回原因。
     */
    @Keep
    @JvmStatic
    fun startFromNative(ctx: Context, path: String, build: Long, sha256: String): String {
        return try {
            startInner(ctx.applicationContext ?: ctx, path, build, sha256)
        } catch (e: Exception) {
            Log.e(TAG, "install failed to start: $e")
            // The message too (review S4): "No space left on device" says what to do.
            // 连同消息（审查 S4）：“No space left on device”说明了该怎么办。
            "install failed to start: ${e.javaClass.simpleName}: ${e.message}"
        }
    }

    /**
     * Called from Rust before the download: may this app install packages? When not and
     * [openSettings] (someone at the device asked for the update), opens the system page.
     * 下载前由 Rust 调用：本应用能否安装？不能且 [openSettings]（设备前的人点了更新）时打开系统设置页。
     */
    @Keep
    @JvmStatic
    fun canInstallFromNative(ctx: Context, openSettings: Boolean): Boolean {
        return try {
            val app = ctx.applicationContext ?: ctx
            val ok = Build.VERSION.SDK_INT < Build.VERSION_CODES.O ||
                app.packageManager.canRequestPackageInstalls()
            if (!ok && openSettings) {
                openInstallPermission(app)
            }
            ok
        } catch (e: Exception) {
            Log.e(TAG, "cannot tell whether installs are allowed: $e")
            false
        }
    }

    /**
     * Called from Rust when "update now" is tapped while the system waits for a confirmation
     * (b84 review M2): shows it again. False when there is none to show.
     * 系统在等确认时又点了“立即更新”，由 Rust 调用（b84 审查 M2）：再弹一次确认。没有可弹的返回 false。
     */
    @Keep
    @JvmStatic
    fun reshowFromNative(ctx: Context): Boolean {
        val confirm = lastConfirm ?: return false
        askConfirmation(ctx.applicationContext ?: ctx, confirm)
        return true
    }

    /**
     * Called from Rust when the device left the channel of the open install (89f review S1): the
     * install is withdrawn like one a new install replaces. False when that failed.
     * 设备离开了当前安装的渠道时由 Rust 调用（89f 审查 S1）：像被新安装取代那样撤掉。失败时返回 false。
     */
    @Keep
    @JvmStatic
    fun withdrawFromNative(ctx: Context): Boolean {
        return try {
            val app = ctx.applicationContext ?: ctx
            dropEarlier(app, app.packageManager.packageInstaller)
            true
        } catch (e: Exception) {
            Log.w(TAG, "cannot withdraw the install: $e")
            false
        }
    }

    /**
     * Called from Rust once its settings are loaded: the failure it could not take when the
     * answer came (b84 review M1), or "".
     * Rust 的设置加载后由它调用：答复到达时它还接不了的失败（b84 审查 M1）；没有则返回 ""。
     */
    @Keep
    @JvmStatic
    fun takeLateFromNative(ctx: Context): String {
        val prefs = (ctx.applicationContext ?: ctx)
            .getSharedPreferences(KEY_SHARED_PREFERENCES, Context.MODE_PRIVATE)
        val late = prefs.getString(PREF_LATE, "") ?: ""
        if (late.isNotEmpty()) {
            prefs.edit().remove(PREF_LATE).apply()
        }
        return late
    }

    private fun startInner(ctx: Context, path: String, build: Long, sha256: String): String {
        val file = File(path)
        if (!file.isFile) {
            return "the downloaded file is gone"
        }
        val pm = ctx.packageManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !pm.canRequestPackageInstalls()) {
            // One-time switch at the device: "install unknown apps" for QRDesk. Only reported
            // here; the page was offered before the download (canInstallFromNative).
            // 设备上一次性的开关：允许 QRDesk“安装未知应用”。这里只报告；下载前已提示过。
            return "install_permission"
        }
        val err = checkApk(ctx, pm, path, build)
        if (err != null) {
            return err
        }
        val installer = pm.packageInstaller
        dropEarlier(ctx, installer)
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setAppPackageName(ctx.packageName)
        params.setSize(file.length())
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            // Without a prompt where the system allows it: we update ourselves and hold
            // UPDATE_PACKAGES_WITHOUT_USER_ACTION (manifest). The system may still ask; then
            // STATUS_PENDING_USER_ACTION comes back and askConfirmation shows it.
            // 系统允许时不弹确认：更新的是本应用自己，且清单里声明了 UPDATE_PACKAGES_WITHOUT_USER_ACTION。
            // 系统仍可能要求确认，那时会收到 STATUS_PENDING_USER_ACTION，由 askConfirmation 弹出。
            params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        }
        val id = installer.createSession(params)
        var committed = false
        try {
            installer.openSession(id).use { session ->
                // The bytes that go into the session are the ones hashed (doc 87 L4): the file
                // may have waited a day since the download was checked.
                // 写进会话的字节就是参与计算的字节（文档 87 L4）：下载核对后文件可能已放了一天。
                val md = MessageDigest.getInstance("SHA-256")
                session.openWrite("base.apk", 0, file.length()).use { out ->
                    DigestInputStream(file.inputStream(), md).use { it.copyTo(out) }
                    session.fsync(out)
                }
                val got = md.digest().joinToString("") { "%02x".format(it) }
                if (!got.equals(sha256, ignoreCase = true)) {
                    return "the package changed after it was checked"
                }
                ctx.getSharedPreferences(KEY_SHARED_PREFERENCES, Context.MODE_PRIVATE).edit()
                    .putBoolean(PREF_RESTART, MainService.isReady)
                    .putInt(PREF_SESSION, id).commit()
                val intent = Intent(ctx, UpdateStatusReceiver::class.java).setAction(ACTION_STATUS)
                    .putExtra(EXTRA_QRD_SESSION, id)
                var flags = PendingIntent.FLAG_UPDATE_CURRENT
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    flags = flags or PendingIntent.FLAG_MUTABLE
                }
                val pi = PendingIntent.getBroadcast(ctx, id, intent, flags)
                session.commit(pi.intentSender)
                committed = true
            }
        } finally {
            if (!committed) {
                // Doc 87 L3: no session left behind. 文档 87 L3：不留下废会话。
                try {
                    installer.abandonSession(id)
                } catch (e: Exception) {
                    Log.w(TAG, "cannot abandon session $id: $e")
                }
            }
        }
        Log.i(TAG, "install of build $build committed (session $id)")
        return "ok:$id"
    }

    /**
     * Doc 87 (b84 review): a new install replaces any earlier one still open, e.g. one waiting
     * for a confirmation nobody gave. Its session is abandoned (its answer then comes back as
     * stale and is dropped) and its confirmation notification is taken away.
     * 文档 87（b84 审查）：新的一次安装取代之前还开着的，例如一直没人确认的那次。旧会话被放弃（它的答复
     * 回来时按过期丢掉），旧的确认通知也撤掉。
     */
    private fun dropEarlier(ctx: Context, installer: PackageInstaller) {
        ctx.getSharedPreferences(KEY_SHARED_PREFERENCES, Context.MODE_PRIVATE).edit()
            .remove(PREF_SESSION).remove(PREF_LATE).commit()
        for (info in installer.mySessions) {
            try {
                installer.abandonSession(info.sessionId)
                Log.i(TAG, "abandoned the earlier install session ${info.sessionId}")
            } catch (e: Exception) {
                Log.w(TAG, "cannot abandon session ${info.sessionId}: $e")
            }
        }
        clearNotification(ctx)
    }

    /** Takes the confirmation and its notification away. 撤掉确认及其通知。 */
    fun clearNotification(ctx: Context) {
        lastConfirm = null
        try {
            (ctx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).cancel(NOTIFY_ID)
        } catch (e: Exception) {
            Log.w(TAG, "cannot clear the notification: $e")
        }
    }

    /** Why [path] must not be installed, or null. 为什么不能装 [path]；可以装时为 null。 */
    private fun checkApk(ctx: Context, pm: PackageManager, path: String, build: Long): String? {
        val sigFlag = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_SIGNATURES
        }
        val apk = pm.getPackageArchiveInfo(path, sigFlag) ?: return "not an installable package"
        if (apk.packageName != ctx.packageName) {
            return "package ${apk.packageName} is not this app"
        }
        val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            apk.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            apk.versionCode.toLong()
        }
        if (code != build) {
            return "package is build $code, the manifest says $build"
        }
        val mine = pm.getPackageInfo(ctx.packageName, sigFlag)
        val theirs = signers(apk)
        if (theirs.isEmpty() || theirs != signers(mine)) {
            return "package is not signed like the installed app"
        }
        return null
    }

    /** SHA-256 of the certificates that sign now. 现在用来签名的证书的 SHA-256。 */
    private fun signers(p: PackageInfo): Set<String> {
        val sigs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = p.signingInfo ?: return emptySet()
            if (info.hasMultipleSigners()) {
                info.apkContentsSigners.toList()
            } else {
                // With key rotation the history lists old and new; the last one signs now.
                // 有证书轮换时历史里有新旧几张，最后一张是现在签名用的。
                listOfNotNull(info.signingCertificateHistory.lastOrNull())
            }
        } else {
            @Suppress("DEPRECATION")
            p.signatures?.toList() ?: emptyList()
        }
        return sigs.map { s ->
            MessageDigest.getInstance("SHA-256").digest(s.toByteArray())
                .joinToString("") { "%02x".format(it) }
        }.toSet()
    }

    fun openInstallPermission(ctx: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return
        }
        try {
            ctx.startActivity(
                Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${ctx.packageName}"))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            )
        } catch (e: Exception) {
            Log.w(TAG, "cannot open the install permission page: $e")
        }
    }

    /** The system wants the person at the device to confirm. 系统要设备前的人确认。 */
    fun askConfirmation(ctx: Context, confirm: Intent) {
        confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        lastConfirm = confirm
        try {
            ctx.startActivity(confirm)
        } catch (e: Exception) {
            Log.w(TAG, "cannot show the confirmation, notifying instead: $e")
        }
        // Also as a notification: an activity started from the background may not show.
        // 同时发一条通知：从后台启动的界面可能显示不出来。
        try {
            val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                nm.createNotificationChannel(
                    NotificationChannel(CHANNEL, "QRDesk update", NotificationManager.IMPORTANCE_HIGH)
                )
            }
            var flags = PendingIntent.FLAG_UPDATE_CURRENT
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                flags = flags or PendingIntent.FLAG_IMMUTABLE
            }
            val pi = PendingIntent.getActivity(ctx, NOTIFY_ID, confirm, flags)
            val b = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                Notification.Builder(ctx, CHANNEL)
            } else {
                @Suppress("DEPRECATION")
                Notification.Builder(ctx)
            }
            nm.notify(
                NOTIFY_ID,
                b.setSmallIcon(R.mipmap.ic_stat_logo)
                    .setContentTitle("QRDesk")
                    .setContentText(translate("qrd_android_update_confirm"))
                    .setContentIntent(pi)
                    .setAutoCancel(true)
                    .build()
            )
        } catch (e: Exception) {
            Log.w(TAG, "cannot notify: $e")
        }
    }

    /**
     * Hands the answer to Rust. A failure Rust cannot take yet (the system started this process
     * only to deliver the answer) is kept for [takeLateFromNative] (b84 review M1).
     * 把答复交给 Rust。Rust 还接不了的失败（系统只为送这个答复才启动了本进程）留给
     * [takeLateFromNative]（b84 审查 M1）。
     */
    fun report(ctx: Context, session: Int, status: Int, message: String) {
        val taken = try {
            FFI.onUpdateInstallResult(session, status, message)
        } catch (e: Throwable) {
            Log.e(TAG, "onUpdateInstallResult: $e")
            false
        }
        if (!taken && status != PackageInstaller.STATUS_SUCCESS &&
            status != PackageInstaller.STATUS_PENDING_USER_ACTION
        ) {
            ctx.getSharedPreferences(KEY_SHARED_PREFERENCES, Context.MODE_PRIVATE).edit()
                .putString(PREF_LATE, "$session|$status|$message").apply()
        }
    }

}

/** PackageInstaller's answers for a session. PackageInstaller 对安装会话的答复。 */
class UpdateStatusReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: ""
        val session = intent.getIntExtra(
            UpdateInstaller.EXTRA_QRD_SESSION,
            intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
        )
        val prefs = context.getSharedPreferences(KEY_SHARED_PREFERENCES, Context.MODE_PRIVATE)
        val current = prefs.getInt(UpdateInstaller.PREF_SESSION, -1)
        Log.i("QrdUpdate", "install status $status $message (session $session, current $current)")
        // Doc 87 (b84 review): an answer for an earlier install is not this one's.
        // 文档 87（b84 审查）：之前那次安装的答复不算到这一次上。
        if (session < 0 || session != current) {
            Log.i("QrdUpdate", "stale answer for session $session dropped")
            return
        }
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            @Suppress("DEPRECATION")
            val confirm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
            } else {
                intent.getParcelableExtra(Intent.EXTRA_INTENT)
            }
            if (confirm != null) {
                UpdateInstaller.askConfirmation(context, confirm)
            }
            // Rust shows "waiting for confirmation" and keeps waiting (doc 87 L1).
            // Rust 显示“等待设备上确认”，继续等（文档 87 L1）。
            UpdateInstaller.report(context, session, status, message)
            return
        }
        // Settled: the confirmation, if one was asked for, is no longer wanted.
        // 已有结果：之前要的确认（如果有）不再需要。
        UpdateInstaller.clearNotification(context)
        val edit = prefs.edit().remove(UpdateInstaller.PREF_SESSION)
        if (status != PackageInstaller.STATUS_SUCCESS) {
            edit.remove(UpdateInstaller.PREF_RESTART)
        }
        edit.apply()
        UpdateInstaller.report(context, session, status, message)
    }
}

/**
 * Our own update has replaced the app (doc 87): start the service again if it ran before. On
 * Android 14+ this shows the screen-recording consent first; until someone at the device agrees,
 * the device has no picture to share.
 * 本应用的更新已替换了旧版（文档 87）：更新前服务在运行，就重新启动。Android 14 起会先弹录屏授权，
 * 设备前的人同意之前没有画面可共享。
 */
class AfterUpdateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val prefs = context.getSharedPreferences(KEY_SHARED_PREFERENCES, Context.MODE_PRIVATE)
        // PREF_RESTART stays, so the service starts again once a working package has replaced this one.
        // 保留 PREF_RESTART：换上能用的包之后，服务会照常重新启动。
        if (!FFI.available) {
            return
        }
        val restart = prefs.getBoolean(UpdateInstaller.PREF_RESTART, false)
        prefs.edit().remove(UpdateInstaller.PREF_RESTART).apply()
        Log.i("QrdUpdate", "updated; service ran before: $restart")
        if (restart) {
            try {
                startServiceFromBackground(context)
            } catch (e: Exception) {
                Log.e("QrdUpdate", "cannot start the service after the update: $e")
            }
        }
    }
}
