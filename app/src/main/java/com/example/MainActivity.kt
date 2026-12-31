package com.example

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.Crossfade
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.Dashboard
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.example.ui.components.FeedbackBanner
import com.example.ui.screens.ApkAndLogsSubScreen
import com.example.ui.screens.AssistantScreen
import com.example.ui.screens.AttackerPerspectiveSubScreen
import com.example.ui.screens.AuthSubScreen
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.InvestigatorSubScreen
import com.example.ui.screens.NetworkScreen
import com.example.ui.screens.OpsAndReportsScreen
import com.example.ui.screens.PhishingSubScreen
import com.example.ui.screens.PrivacyVaultSubScreen
import com.example.ui.screens.SelfDefenseSubScreen
import com.example.ui.screens.SettingsSubScreen
import com.example.ui.screens.ThreatScanScreen
import com.example.ui.screens.VulnerabilitiesSubScreen
import com.example.ui.theme.CyberShieldTheme
import com.example.viewmodel.CyberShieldViewModel
import com.example.viewmodel.ShieldTab
import com.example.viewmodel.SubScreen

class MainActivity : ComponentActivity() {
    private var vmRef: CyberShieldViewModel? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val vm: CyberShieldViewModel = viewModel()
            vmRef = vm
            val state by vm.uiState.collectAsStateWithLifecycle()
            androidx.compose.runtime.LaunchedEffect(Unit) {
                dispatchIncomingIntent(intent, vm)
            }
            CyberShieldTheme(oledMode = state.settings.oledMode) {
                CyberShieldRoot(vm = vm)
            }
        }
    }

    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        vmRef?.let { dispatchIncomingIntent(intent, it) }
    }

    override fun onResume() {
        super.onResume()
        vmRef?.refreshLiveSnapshot()
        vmRef?.refreshGuardStatus()
    }

    private fun dispatchIncomingIntent(intent: android.content.Intent?, vm: CyberShieldViewModel) {
        if (intent == null) return
        val apkUri = extractApkUri(intent)
        if (apkUri != null) {
            vm.scanApkUri(apkUri)
            return
        }
        extractSharedText(intent)?.let { vm.handleSharedText(it) }
    }

    private fun extractApkUri(intent: android.content.Intent): android.net.Uri? {
        val action = intent.action ?: return null
        val mime = intent.type?.lowercase().orEmpty()
        val isApkMime = mime == "application/vnd.android.package-archive"
        return when (action) {
            android.content.Intent.ACTION_VIEW -> {
                val data = intent.data ?: return null
                if (isApkMime || data.toString().lowercase().endsWith(".apk")) data else null
            }
            android.content.Intent.ACTION_SEND -> {
                val stream = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(android.content.Intent.EXTRA_STREAM, android.net.Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(android.content.Intent.EXTRA_STREAM)
                }
                if (stream != null && (isApkMime || stream.toString().lowercase().endsWith(".apk"))) stream else null
            }
            else -> null
        }
    }

    private fun extractSharedText(intent: android.content.Intent?): String? {
        if (intent?.action == android.content.Intent.ACTION_SEND && intent.type?.startsWith("text/") == true) {
            return intent.getStringExtra(android.content.Intent.EXTRA_TEXT)
        }
        return null
    }
}

@Composable
private fun CyberShieldRoot(vm: CyberShieldViewModel) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    val tab by vm.selectedTab.collectAsStateWithLifecycle()
    val subScreen by vm.subScreen.collectAsStateWithLifecycle()

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            Row(
                modifier = Modifier
                    .statusBarsPadding()
                    .padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = Icons.Rounded.Shield,
                    contentDescription = "AI CyberShield",
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(26.dp),
                )
                Column(modifier = Modifier.weight(1f).padding(start = 10.dp)) {
                    Text("AI CyberShield", style = MaterialTheme.typography.titleLarge, color = MaterialTheme.colorScheme.onBackground)
                    Text("Bundled Local Security Suite", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                IconButton(
                    onClick = { vm.openSubScreen(SubScreen.SETTINGS) },
                    modifier = Modifier.testTag("topbar_settings_button"),
                ) {
                    Icon(Icons.Rounded.Settings, contentDescription = "Settings", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        },
        bottomBar = {
            if (subScreen == SubScreen.NONE) {
                NavigationBar(
                    containerColor = MaterialTheme.colorScheme.surface,
                    windowInsets = WindowInsets.navigationBars,
                ) {
                    val items = listOf(
                        Triple(ShieldTab.DASHBOARD, Icons.Rounded.Dashboard, "nav_home"),
                        Triple(ShieldTab.SCAN, Icons.Rounded.Radar, "nav_scan"),
                        Triple(ShieldTab.NETWORK, Icons.Rounded.Lan, "nav_network"),
                        Triple(ShieldTab.ASSISTANT, Icons.Rounded.AutoAwesome, "nav_ai"),
                        Triple(ShieldTab.MORE, Icons.Rounded.Tune, "nav_ops"),
                    )
                    items.forEach { (item, icon, tag) ->
                        NavigationBarItem(
                            selected = tab == item,
                            onClick = { vm.selectTab(item) },
                            icon = { Icon(icon, contentDescription = item.label) },
                            label = { Text(item.label, maxLines = 1) },
                            modifier = Modifier.testTag(tag),
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = MaterialTheme.colorScheme.primary,
                                selectedTextColor = MaterialTheme.colorScheme.primary,
                                indicatorColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.16f),
                            ),
                        )
                    }
                }
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            state.statusBanner?.let { msg ->
                Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp)) {
                    FeedbackBanner(message = msg, isError = state.isBannerError, onDismiss = vm::clearBanner)
                }
            }
            Crossfade(targetState = subScreen to tab, label = "screen_transition") { (activeSub, activeTab) ->
                when (activeSub) {
                    SubScreen.AUTH -> AuthSubScreen(state, vm)
                    SubScreen.PHISHING -> PhishingSubScreen(state, vm)
                    SubScreen.VULNERABILITIES -> VulnerabilitiesSubScreen(state, vm)
                    SubScreen.PRIVACY -> PrivacyVaultSubScreen(state, vm)
                    SubScreen.INVESTIGATOR -> InvestigatorSubScreen(state, vm)
                    SubScreen.APK_LOGS -> ApkAndLogsSubScreen(state, vm)
                    SubScreen.ATTACKER -> AttackerPerspectiveSubScreen(state, vm)
                    SubScreen.SELF_DEFENSE -> SelfDefenseSubScreen(state, vm)
                    SubScreen.SETTINGS -> SettingsSubScreen(state, vm)
                    SubScreen.NONE -> when (activeTab) {
                        ShieldTab.DASHBOARD -> DashboardScreen(state, vm)
                        ShieldTab.SCAN -> ThreatScanScreen(state, vm)
                        ShieldTab.NETWORK -> NetworkScreen(state, vm)
                        ShieldTab.ASSISTANT -> AssistantScreen(state, vm)
                        ShieldTab.MORE -> OpsAndReportsScreen(state, vm)
                    }
                }
            }
        }
    }
}
