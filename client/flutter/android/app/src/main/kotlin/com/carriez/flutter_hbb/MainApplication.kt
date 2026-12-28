package com.carriez.flutter_hbb

import android.app.Application
import android.util.Log
import ffi.FFI

class MainApplication : Application() {
    companion object {
        private const val TAG = "MainApplication"
    }

    override fun onCreate() {
        super.onCreate()
        Log.d(TAG, "App start")
        // The process may have been started for a broadcast or a service: no crash (see FFI.available).
        // 进程可能是为广播或服务启动的：不能崩溃（见 FFI.available）。
        if (!FFI.available) {
            return
        }
        FFI.onAppStart(applicationContext)
    }
}
