package com.networkguard.research.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModelProvider
import com.networkguard.research.NetworkGuardApp
import com.networkguard.research.vpn.GuardVpnService

class MainActivity : ComponentActivity() {

    private lateinit var viewModel: MainViewModel
    private var pendingFullTunnel = false

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnService(pendingFullTunnel)
        }
    }

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* proceed regardless */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        viewModel = ViewModelProvider(
            this,
            MainViewModel.Factory(application)
        )[MainViewModel::class.java]

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        // Handle deep link from notification
        intent?.getStringExtra("nav_target")?.let { target ->
            when (target) {
                "alerts" -> viewModel.navigateTo(MainViewModel.Screen.ALERTS)
            }
        }

        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    AppNavHost(
                        viewModel = viewModel,
                        onToggleVpn = { enabled, fullTunnel ->
                            handleVpnToggle(enabled, fullTunnel)
                        }
                    )
                }
            }
        }
    }

    private fun handleVpnToggle(enable: Boolean, fullTunnel: Boolean) {
        if (enable) {
            pendingFullTunnel = fullTunnel
            val intent = VpnService.prepare(this)
            if (intent != null) {
                vpnConsentLauncher.launch(intent)
            } else {
                startVpnService(fullTunnel)
            }
        } else {
            stopVpnService()
        }
    }

    private fun startVpnService(fullTunnel: Boolean) {
        val app = application as NetworkGuardApp
        val useFullTunnel = fullTunnel || app.vpnUseFullTunnel.value
        val intent = Intent(this, GuardVpnService::class.java).apply {
            action = GuardVpnService.ACTION_START
            putExtra(GuardVpnService.EXTRA_FULL_TUNNEL, useFullTunnel)
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopVpnService() {
        val intent = Intent(this, GuardVpnService::class.java).apply {
            action = GuardVpnService.ACTION_STOP
        }
        startService(intent)
    }
}
