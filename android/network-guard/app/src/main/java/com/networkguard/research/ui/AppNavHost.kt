package com.networkguard.research.ui

import android.widget.Toast
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import com.networkguard.research.ui.screens.AlertsScreen
import com.networkguard.research.ui.screens.AuditScreen
import com.networkguard.research.ui.screens.DashboardScreen
import com.networkguard.research.ui.screens.SettingsScreen

@Composable
fun AppNavHost(
    viewModel: MainViewModel,
    onToggleVpn: (Boolean, Boolean) -> Unit
) {
    val context = LocalContext.current
    val currentScreen by viewModel.currentScreen.collectAsState()
    val toast by viewModel.toastMessage.collectAsState()

    LaunchedEffect(toast) {
        toast?.let {
            Toast.makeText(context, it, Toast.LENGTH_SHORT).show()
            viewModel.clearToast()
        }
    }

    Scaffold(
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = currentScreen == MainViewModel.Screen.DASHBOARD,
                    onClick = { viewModel.navigateTo(MainViewModel.Screen.DASHBOARD) },
                    icon = { Icon(Icons.Default.Home, contentDescription = "Dashboard") },
                    label = { Text("Dashboard") }
                )
                NavigationBarItem(
                    selected = currentScreen == MainViewModel.Screen.ALERTS,
                    onClick = { viewModel.navigateTo(MainViewModel.Screen.ALERTS) },
                    icon = { Icon(Icons.Default.Notifications, contentDescription = "Alerts") },
                    label = { Text("Alerts") }
                )
                NavigationBarItem(
                    selected = currentScreen == MainViewModel.Screen.AUDIT,
                    onClick = { viewModel.navigateTo(MainViewModel.Screen.AUDIT) },
                    icon = { Icon(Icons.Default.Search, contentDescription = "Audit") },
                    label = { Text("Audit") }
                )
                NavigationBarItem(
                    selected = currentScreen == MainViewModel.Screen.SETTINGS,
                    onClick = { viewModel.navigateTo(MainViewModel.Screen.SETTINGS) },
                    icon = { Icon(Icons.Default.Settings, contentDescription = "Settings") },
                    label = { Text("Settings") }
                )
            }
        }
    ) { padding ->
        when (currentScreen) {
            MainViewModel.Screen.DASHBOARD -> DashboardScreen(
                viewModel = viewModel,
                onToggleVpn = onToggleVpn,
                modifier = Modifier.padding(padding)
            )
            MainViewModel.Screen.ALERTS -> AlertsScreen(
                viewModel = viewModel,
                modifier = Modifier.padding(padding)
            )
            MainViewModel.Screen.AUDIT -> AuditScreen(
                viewModel = viewModel,
                modifier = Modifier.padding(padding)
            )
            MainViewModel.Screen.SETTINGS -> SettingsScreen(
                viewModel = viewModel,
                modifier = Modifier.padding(padding)
            )
        }
    }
}
