package com.carriez.flutter_hbb

import android.Manifest.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS
import android.Manifest.permission.SYSTEM_ALERT_WINDOW
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Log
import android.widget.Toast
import com.hjq.permissions.XXPermissions
import ffi.FFI
import io.flutter.embedding.android.FlutterActivity

const val DEBUG_BOOT_COMPLETED = "com.carriez.flutter_hbb.DEBUG_BOOT_COMPLETED"

class BootReceiver : BroadcastReceiver() {
    private val logTag = "tagBootReceiver"

    override fun onReceive(context: Context, intent: Intent) {
        Log.d(logTag, "onReceive ${intent.action}")
        if (!FFI.available) {
            return
        }

        if (Intent.ACTION_BOOT_COMPLETED == intent.action || DEBUG_BOOT_COMPLETED == intent.action) {
            // check SharedPreferences config
            val prefs = context.getSharedPreferences(KEY_SHARED_PREFERENCES, FlutterActivity.MODE_PRIVATE)
            if (!prefs.getBoolean(KEY_START_ON_BOOT_OPT, false)) {
                Log.d(logTag, "KEY_START_ON_BOOT_OPT is false")
                return
            }
            // check pre-permission
            if (!XXPermissions.isGranted(context, REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, SYSTEM_ALERT_WINDOW)){
                Log.d(logTag, "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS or SYSTEM_ALERT_WINDOW is not granted")
                return
            }

            Toast.makeText(context, "QRDesk is open", Toast.LENGTH_LONG).show()
            startServiceFromBackground(context)
        }
    }
}

/**
 * Starts the service from a broadcast (boot, or after our own update, doc 87). On Android 14+ a
 * screen-recording foreground service may only start after a fresh consent, so the consent page
 * comes first and starts the service.
 * 从广播里启动服务（开机，或文档 87 的更新之后）。Android 14 起，录屏前台服务只能在重新同意录屏
 * 后启动，所以先弹授权页，由它启动服务。
 */
fun startServiceFromBackground(context: Context) {
    val it = Intent(context, MainService::class.java).apply {
        action = ACT_INIT_MEDIA_PROJECTION_AND_SERVICE
        putExtra(EXT_INIT_FROM_BOOT, true)
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
        // QRD: on Android 14+ a screen-recording foreground service may only start after a
        // fresh consent, so ask first; the consent page then starts the service.
        // QRD：Android 14 起，录屏前台服务只能在用户重新同意录屏后启动，
        // 所以先弹授权页，由它再启动服务。
        context.startActivity(Intent(context, PermissionRequestTransparentActivity::class.java).apply {
            action = ACT_REQUEST_MEDIA_PROJECTION
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
            putExtra(EXT_INIT_FROM_BOOT, true)
        })
    } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        context.startForegroundService(it)
    } else {
        context.startService(it)
    }
}
