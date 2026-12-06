package com.serdar.axumvpn

object VpnCore {
    init {
        System.loadLibrary("axum_vpn")
    }

    external fun startTunnel(url: String, psk: String): Boolean
    external fun stopTunnel()
}
