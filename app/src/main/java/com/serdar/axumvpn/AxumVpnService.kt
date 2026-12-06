package com.serdar.axumvpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import hev.htproxy.TProxyService
import java.io.File

class AxumVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.serdar.axumvpn.START"
        const val ACTION_STOP = "com.serdar.axumvpn.STOP"
        const val EXTRA_URL = "url"
        const val EXTRA_PSK = "psk"
        var isRunning = false
            private set
    }

    private var tunInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }

        val url = intent?.getStringExtra(EXTRA_URL) ?: return START_NOT_STICKY
        val psk = intent.getStringExtra(EXTRA_PSK) ?: return START_NOT_STICKY

        startForegroundNotification()
        startVpn(url, psk)
        return START_STICKY
    }

    private fun startForegroundNotification() {
        val channelId = "axum_vpn_channel"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                channelId,
                "Axum Web-VPN",
                NotificationManager.IMPORTANCE_LOW
            )
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, channelId)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notification = builder
            .setContentTitle("Axum Web-VPN Aktif")
            .setContentText("Şifreli WebSocket tüneli çalışıyor")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .build()
        startForeground(1, notification)
    }

    private fun startVpn(url: String, psk: String) {
        if (isRunning) return
        isRunning = true

        // 1. Rust WSS -> Yerel SOCKS5 (127.0.0.1:1080) istemcisini başlat
        Thread {
            VpnCore.startTunnel(url, psk)
        }.start()

        // 2. Android VpnService arayüzünü aç (uygulamanın kendisini döngüden hariç tut)
        val builder = Builder()
            .setSession("Axum Web-VPN")
            .setMtu(1380)
            .addAddress("10.0.0.2", 24)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("8.8.8.8")
            .addDnsServer("1.1.1.1")
            .addDisallowedApplication(packageName)

        tunInterface = builder.establish() ?: run {
            stopVpn()
            return
        }

        // 3. hev-socks5-tunnel yapılandırmasını yaz ve başlat
        val configFile = File(filesDir, "tunnel.yml")
        configFile.writeText(
            "tunnel:
  mtu: 1380
socks5:
  port: 1080
  address: 127.0.0.1
  udp: 'tcp'
misc:
  task-stack-size: 81920
"
        )

        TProxyService.TProxyStartService(configFile.absolutePath, tunInterface!!.fd)
    }

    private fun stopVpn() {
        isRunning = false
        try {
            TProxyService.TProxyStopService()
        } catch (_: Throwable) {}
        try {
            VpnCore.stopTunnel()
        } catch (_: Throwable) {}
        try {
            tunInterface?.close()
        } catch (_: Throwable) {}
        tunInterface = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }
}
