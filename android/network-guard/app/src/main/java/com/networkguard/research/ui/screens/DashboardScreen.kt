package com.networkguard.research.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.networkguard.research.detection.model.RiskCategory
import com.networkguard.research.response.model.ResponseAction
import com.networkguard.research.response.model.ResponseType
import com.networkguard.research.ui.MainViewModel
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Same [ResponseType] appears this many times or more → one expandable group (alerts use a higher threshold). */
private const val PENDING_ACTION_BATCH_THRESHOLD = 3

@Composable
fun DashboardScreen(
    viewModel: MainViewModel,
    onToggleVpn: (Boolean, Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val vpnRunning by viewModel.vpnRunning.collectAsState()
    val vpnMode by viewModel.vpnMode.collectAsState()
    val risk by viewModel.riskAssessment.collectAsState()
    val ruleCount by viewModel.ruleCount.collectAsState()
    val totalConn by viewModel.totalConnections.collectAsState()
    val blockedConn by viewModel.blockedConnections.collectAsState()
    val signals by viewModel.recentSignals.collectAsState()
    val killSwitch by viewModel.killSwitch.collectAsState()
    val pendingActions by viewModel.pendingActions.collectAsState()
    val auditReport by viewModel.auditReport.collectAsState()
    val profile by viewModel.deviceProfile.collectAsState()

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            "GraphBurn",
            style = MaterialTheme.typography.headlineMedium,
            fontWeight = FontWeight.Bold
        )
        Text(
            "IOC-aware network monitor",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(4.dp))

        // ── Risk gauge ──────────────────────────────────────
        RiskGauge(
            score = risk.overallScore,
            category = risk.category,
            modifier = Modifier.size(180.dp)
        )
        Text(
            risk.category.label,
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.Bold,
            color = riskColor(risk.category)
        )
        Text(
            "Risk Score: ${"%.0f".format(risk.overallScore)}/100",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        Spacer(Modifier.height(16.dp))

        // ── Kill switch banner ──────────────────────────────
        if (killSwitch.active) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.error
                )
            ) {
                Column(Modifier.padding(16.dp)) {
                    Text(
                        "🛑 KILL SWITCH ACTIVE",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onError,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        killSwitch.reason,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onError
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = { viewModel.toggleKillSwitch(false) },
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = MaterialTheme.colorScheme.onError
                        )
                    ) { Text("Deactivate Kill Switch") }
                }
            }
            Spacer(Modifier.height(12.dp))
        }

        // ── Pending actions ─────────────────────────────────
        if (pendingActions.isNotEmpty()) {
            val byType = pendingActions.groupBy { it.type }
            val batchedEntries = byType.filter { it.value.size >= PENDING_ACTION_BATCH_THRESHOLD }
                .map { (type, list) -> type to list.sortedByDescending { it.timestamp } }
                .sortedByDescending { (_, list) -> list.first().timestamp }
            val singleActions = byType.filter { it.value.size < PENDING_ACTION_BATCH_THRESHOLD }
                .values
                .flatten()
                .sortedByDescending { it.timestamp }

            var expandedBatchTypes by remember { mutableStateOf(setOf<ResponseType>()) }

            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer
                )
            ) {
                Column(Modifier.padding(16.dp)) {
                    Text(
                        "⚡ ${pendingActions.size} Pending Action(s)",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    if (batchedEntries.isNotEmpty()) {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "${batchedEntries.size} type(s) batched (tap to expand)",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    for ((type, actions) in batchedEntries) {
                        val expanded = type in expandedBatchTypes
                        Spacer(Modifier.height(8.dp))
                        BatchedPendingTypeHeader(
                            type = type,
                            actions = actions,
                            expanded = expanded,
                            onToggle = {
                                expandedBatchTypes =
                                    if (expanded) expandedBatchTypes - type
                                    else expandedBatchTypes + type
                            }
                        )
                        if (expanded) {
                            for (action in actions) {
                                Spacer(Modifier.height(6.dp))
                                PendingActionRow(
                                    action = action,
                                    onConfirm = { viewModel.confirmResponseAction(action.id) },
                                    onDismiss = { viewModel.dismissResponseAction(action.id) }
                                )
                            }
                        }
                    }
                    for (action in singleActions) {
                        Spacer(Modifier.height(8.dp))
                        PendingActionRow(
                            action = action,
                            onConfirm = { viewModel.confirmResponseAction(action.id) },
                            onDismiss = { viewModel.dismissResponseAction(action.id) }
                        )
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
        }

        // ── VPN toggle ──────────────────────────────────────
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(
                containerColor = if (vpnRunning) {
                    MaterialTheme.colorScheme.primaryContainer
                } else {
                    MaterialTheme.colorScheme.surfaceVariant
                }
            )
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(
                        if (vpnRunning) "Protection Active" else "Protection Off",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        if (vpnRunning) {
                            "$ruleCount IPs blocked • ${vpnMode.name} mode"
                        } else {
                            "Tap to enable network filtering"
                        },
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Switch(
                    checked = vpnRunning,
                    onCheckedChange = { onToggleVpn(it, false) }
                )
            }
        }

        Spacer(Modifier.height(12.dp))

        // ── Stats row ───────────────────────────────────────
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            StatCard("Connections", "$totalConn", Modifier.weight(1f))
            StatCard("Blocked", "$blockedConn", Modifier.weight(1f))
            StatCard("Signals", "${signals.size}", Modifier.weight(1f))
        }

        Spacer(Modifier.height(12.dp))

        // ── Audit summary ───────────────────────────────────
        Card(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(
                        "Device Audit",
                        style = MaterialTheme.typography.titleSmall
                    )
                    Text(
                        "Score: ${auditReport.overallScore}/100 • " +
                            "✓${auditReport.passCount} ⚠${auditReport.warnCount} " +
                            "✗${auditReport.failCount}",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                TextButton(onClick = {
                    viewModel.navigateTo(MainViewModel.Screen.AUDIT)
                }) { Text("Details →") }
            }
        }

        Spacer(Modifier.height(12.dp))

        // ── Baseline maturity ───────────────────────────────
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text(
                    "Behavioral Baseline",
                    style = MaterialTheme.typography.titleSmall
                )
                val maturity = viewModel.baselineMaturityPercent()
                Text(
                    if (profile.isMature) {
                        "Mature — actively detecting drift"
                    } else {
                        "Learning: $maturity% (need ~200 observations)"
                    },
                    style = MaterialTheme.typography.bodySmall
                )
                if (profile.totalObservations > 0) {
                    Text(
                        "${profile.totalObservations} observations over ${profile.ageDays} days",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        Spacer(Modifier.height(12.dp))

        // ── Quick actions ───────────────────────────────────
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = { viewModel.captureForensicSnapshot() },
                modifier = Modifier.weight(1f)
            ) { Text("📸 Snapshot", fontSize = 12.sp) }

            OutlinedButton(
                onClick = { viewModel.runAudit() },
                modifier = Modifier.weight(1f)
            ) { Text("🔍 Re-Audit", fontSize = 12.sp) }
        }

        Spacer(Modifier.height(16.dp))

        // ── Disclaimer ──────────────────────────────────────
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.errorContainer
                    .copy(alpha = 0.3f)
            )
        ) {
            Column(Modifier.padding(12.dp)) {
                Text(
                    "⚠ Limitations",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    "Does NOT prevent zero-click exploits. " +
                        "Supplementary detection layer. No warranty.",
                    style = MaterialTheme.typography.bodySmall
                )
                TextButton(onClick = {
                    context.startActivity(
                        Intent(
                            Intent.ACTION_VIEW,
                            Uri.parse("https://citizenlab.ca")
                        )
                    )
                }) { Text("Citizen Lab ↗", fontSize = 12.sp) }
            }
        }

        Spacer(Modifier.height(16.dp))
    }
}

// ── Risk Gauge Composable ───────────────────────────────────────

@Composable
fun RiskGauge(score: Float, category: RiskCategory, modifier: Modifier) {
    val color = riskColor(category)
    val sweepAngle = (score / 100f) * 240f  // 240° arc

    Box(modifier = modifier, contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val stroke = Stroke(width = 16.dp.toPx(), cap = StrokeCap.Round)
            val padding = 16.dp.toPx()
            val arcSize = Size(
                size.width - padding * 2,
                size.height - padding * 2
            )
            val topLeft = Offset(padding, padding)

            // Background arc
            drawArc(
                color = Color.LightGray.copy(alpha = 0.3f),
                startAngle = 150f,
                sweepAngle = 240f,
                useCenter = false,
                topLeft = topLeft,
                size = arcSize,
                style = stroke
            )
            // Score arc
            drawArc(
                color = color,
                startAngle = 150f,
                sweepAngle = sweepAngle,
                useCenter = false,
                topLeft = topLeft,
                size = arcSize,
                style = stroke
            )
        }
        Text(
            "${"%.0f".format(score)}",
            fontSize = 36.sp,
            fontWeight = FontWeight.Bold,
            color = color,
            textAlign = TextAlign.Center
        )
    }
}

@Composable
fun StatCard(label: String, value: String, modifier: Modifier) {
    Card(modifier = modifier) {
        Column(
            modifier = Modifier
                .padding(12.dp)
                .fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                value,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold
            )
            Text(label, style = MaterialTheme.typography.bodySmall)
        }
    }
}

fun riskColor(category: RiskCategory): Color = when (category) {
    RiskCategory.LOW -> Color(0xFF4CAF50)
    RiskCategory.MODERATE -> Color(0xFF8BC34A)
    RiskCategory.ELEVATED -> Color(0xFFFFC107)
    RiskCategory.HIGH -> Color(0xFFFF9800)
    RiskCategory.CRITICAL -> Color(0xFFF44336)
}

private fun formatResponseTypeLabel(type: ResponseType): String =
    type.name.replace("_", " ").uppercase(Locale.US)

@Composable
private fun BatchedPendingTypeHeader(
    type: ResponseType,
    actions: List<ResponseAction>,
    expanded: Boolean,
    onToggle: () -> Unit
) {
    val label = formatResponseTypeLabel(type)
    val latest = actions.first().timestamp
    val timeFormat = remember { SimpleDateFormat("MMM d HH:mm", Locale.US) }
    val surfaceTint = MaterialTheme.colorScheme.surface.copy(alpha = 0.45f)

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onToggle),
        colors = CardDefaults.cardColors(containerColor = surfaceTint)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    "$label · ${actions.size} actions",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    "Latest: ${timeFormat.format(Date(latest))} · tap to ${if (expanded) "collapse" else "show all"}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Icon(
                imageVector = if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                contentDescription = if (expanded) "Collapse" else "Expand",
                tint = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun PendingActionRow(
    action: ResponseAction,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    Text(
        action.description,
        style = MaterialTheme.typography.bodySmall
    )
    Row {
        TextButton(onClick = onConfirm) { Text("Confirm") }
        Spacer(Modifier.width(4.dp))
        TextButton(onClick = onDismiss) { Text("Dismiss") }
    }
}
