package com.serdar.axumvpn

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {

    private lateinit var urlInput: EditText
    private lateinit var pskInput: EditText
    private lateinit var statusText: TextView
    private lateinit var toggleBtn: Button

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            launchVpnService()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val pad = (24 * resources.displayMetrics.density).toInt()
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad * 2, pad, pad)
        }

        val title = TextView(this).apply {
            text = "Axum Web-VPN"
            textSize = 24f
            setPadding(0, 0, 0, pad)
        }

        urlInput = EditText(this).apply {
            hint = "WebSocket URL (wss://...)"
            setText("wss://particular-ilise-serdarui-36e3be96.cloud.mistral.run/api/v2/stream")
        }

        pskInput = EditText(this).apply {
            hint = "PSK Şifresi"
            setText("GizliSifre2026")
        }

        statusText = TextView(this).apply {
            text = if (AxumVpnService.isRunning) "Durum: Bağlı" else "Durum: Bağlı Değil"
            textSize = 16f
            setPadding(0, pad / 2, 0, pad / 2)
        }

        toggleBtn = Button(this).apply {
            text = if (AxumVpnService.isRunning) "Bağlantıyı Kes" else "Bağlan"
            setOnClickListener {
                if (AxumVpnService.isRunning) {
                    val stopIntent = Intent(this@MainActivity, AxumVpnService::class.java).apply {
                        action = AxumVpnService.ACTION_STOP
                    }
                    startService(stopIntent)
                    statusText.text = "Durum: Bağlı Değil"
                    text = "Bağlan"
                } else {
                    val prepIntent = VpnService.prepare(this@MainActivity)
                    if (prepIntent != null) {
                        vpnPermissionLauncher.launch(prepIntent)
                    } else {
                        launchVpnService()
                    }
                }
            }
        }

        layout.addView(title)
        layout.addView(urlInput)
        layout.addView(pskInput)
        layout.addView(statusText)
        layout.addView(toggleBtn)
        setContentView(layout)
    }

    private fun launchVpnService() {
        val intent = Intent(this, AxumVpnService::class.java).apply {
            action = AxumVpnService.ACTION_START
            putExtra(AxumVpnService.EXTRA_URL, urlInput.text.toString().trim())
            putExtra(AxumVpnService.EXTRA_PSK, pskInput.text.toString().trim())
        }
        startForegroundService(intent)
        statusText.text = "Durum: Bağlı (127.0.0.1:1080 -> WSS)"
        toggleBtn.text = "Bağlantıyı Kes"
    }
}
