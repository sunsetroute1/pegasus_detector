package com.networkguard.research.ui.screens

import androidx.compose.foundation.background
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.networkguard.research.detection.model.DetectionSignal
import com.networkguard.research.detection.model.SignalSeverity
import com.networkguard.research.detection.model.SignalSource
import com.networkguard.research.ui.MainViewModel
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** More than this many signals of the same [DetectionSignal.type] are collapsed into one expandable group. */
private const val ALERT_BATCH_THRESHOLD = 5

@Composable
fun AlertsScreen(
    viewModel: MainViewModel,
    modifier: Modifier = Modifier
) {
    val signals by viewModel.recentSignals.collectAsState()
    val risk by viewModel.riskAssessment.collectAsState()

    var filterSeverity by remember { mutableStateOf<SignalSeverity?>(null) }
    var filterSource by remember { mutableStateOf<SignalSource?>(null) }

    val filtered = signals.filter { signal ->
        (filterSeverity == null || signal.severity == filterSeverity) &&
            (filterSource == null || signal.source == filterSource)
    }.sortedByDescending { it.timestamp }

    val byType = filtered.groupBy { it.type }
    val batchedEntries = byType.filter { it.value.size > ALERT_BATCH_THRESHOLD }
        .map { (type, list) -> type to list.sortedByDescending { it.timestamp } }
        .sortedByDescending { (_, list) -> list.first().timestamp }
    val singleSignals = byType.filter { it.value.size <= ALERT_BATCH_THRESHOLD }
        .values
        .flatten()
        .sortedByDescending { it.timestamp }

    var expandedBatchTypes by remember { mutableStateOf(setOf<String>()) }
    LaunchedEffect(filterSeverity, filterSource) {
        expandedBatchTypes = emptySet()
    }

    Column(modifier = modifier.fillMaxSize()) {
        // ── Header ──────────────────────────────────────────
        Column(Modifier.padding(16.dp)) {
            Text(
                "Alerts & Signals",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold
            )
            Text(
                "${filtered.size} shown (${signals.size} total) • Risk: ${risk.category.label} " +
                    "(${risk.overallScore.toInt()})",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (batchedEntries.isNotEmpty()) {
                Spacer(Modifier.height(4.dp))
                Text(
                    "${batchedEntries.size} type(s) batched (tap to expand)",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }

            Spacer(Modifier.height(8.dp))

            // ── Severity filter chips ────────────────────────
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                FilterChip(
                    selected = filterSeverity == null,
                    onClick = { filterSeverity = null },
                    label = { Text("All", fontSize = 11.sp) }
                )
                for (sev in listOf(
                    SignalSeverity.CRITICAL,
                    SignalSeverity.HIGH,
                    SignalSeverity.MEDIUM
                )) {
                    val count = signals.count { it.severity == sev }
                    FilterChip(
                        selected = filterSeverity == sev,
                        onClick = {
                            filterSeverity = if (filterSeverity == sev) null else sev
                        },
                        label = {
                            Text("${severityIcon(sev)} $count", fontSize = 11.sp)
                        }
                    )
                }
            }

            // ── Source filter chips ──────────────────────────
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                val sources = signals.map { it.source }.distinct()
                for (src in sources.take(5)) {
                    val count = signals.count { it.source == src }
                    FilterChip(
                        selected = filterSource == src,
                        onClick = {
                            filterSource = if (filterSource == src) null else src
                        },
                        label = {
                            Text("${src.name.take(4)} $count", fontSize = 10.sp)
                        }
                    )
                }
            }
        }

        // ── Signal list ─────────────────────────────────────
        if (filtered.isEmpty()) {
            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.Center
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text("🛡", fontSize = 48.sp)
                    Spacer(Modifier.height(8.dp))
                    Text(
                        if (signals.isEmpty()) "No signals yet"
                        else "No signals match filter",
                        style = MaterialTheme.typography.bodyLarge
                    )
                    if (signals.isEmpty()) {
                        Text(
                            "Enable protection to start monitoring",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.padding(horizontal = 16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                for ((type, batchSignals) in batchedEntries) {
                    val expanded = type in expandedBatchTypes
                    item(key = "batch_header_$type") {
                        BatchedTypeHeader(
                            type = type,
                            signals = batchSignals,
                            expanded = expanded,
                            onToggle = {
                                expandedBatchTypes =
                                    if (expanded) expandedBatchTypes - type
                                    else expandedBatchTypes + type
                            }
                        )
                    }
                    if (expanded) {
                        items(
                            items = batchSignals,
                            key = { "${type}_${it.id}" }
                        ) { signal ->
                            SignalCard(signal)
                        }
                    }
                }
                items(
                    items = singleSignals,
                    key = { it.id }
                ) { signal ->
                    SignalCard(signal)
                }
                item { Spacer(Modifier.height(16.dp)) }
            }
        }
    }
}

@Composable
private fun BatchedTypeHeader(
    type: String,
    signals: List<DetectionSignal>,
    expanded: Boolean,
    onToggle: () -> Unit
) {
    val label = formatSignalTypeLabel(type)
    val worst = signals.maxByOrNull { it.severity.weight }?.severity ?: SignalSeverity.INFO
    val containerColor = when (worst) {
        SignalSeverity.CRITICAL -> MaterialTheme.colorScheme.errorContainer
        SignalSeverity.HIGH -> MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.65f)
        SignalSeverity.MEDIUM -> MaterialTheme.colorScheme.tertiaryContainer
        else -> MaterialTheme.colorScheme.surfaceVariant
    }
    val latest = signals.first().timestamp
    val timeFormat = remember { SimpleDateFormat("MMM d HH:mm", Locale.US) }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onToggle),
        colors = CardDefaults.cardColors(containerColor = containerColor)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.weight(1f)
            ) {
                SeverityDot(worst)
                Spacer(Modifier.width(8.dp))
                Column {
                    Text(
                        "$label · ${signals.size} detections",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        "Latest: ${timeFormat.format(Date(latest))} · tap to ${if (expanded) "collapse" else "show all"}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            Icon(
                imageVector = if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                contentDescription = if (expanded) "Collapse" else "Expand",
                tint = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

private fun formatSignalTypeLabel(type: String): String =
    type.replace("_", " ").uppercase(Locale.US)

@Composable
fun SignalCard(signal: DetectionSignal) {
    val timeFormat = remember {
        SimpleDateFormat("HH:mm:ss", Locale.US)
    }
    val containerColor = when (signal.severity) {
        SignalSeverity.CRITICAL -> MaterialTheme.colorScheme.errorContainer
        SignalSeverity.HIGH -> MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.6f)
        SignalSeverity.MEDIUM -> MaterialTheme.colorScheme.tertiaryContainer
        else -> MaterialTheme.colorScheme.surfaceVariant
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = containerColor)
    ) {
        Column(Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    SeverityDot(signal.severity)
                    Spacer(Modifier.width(8.dp))
                    Text(
                        signal.type.replace("_", " ").uppercase(),
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold
                    )
                }
                Text(
                    timeFormat.format(Date(signal.timestamp)),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Spacer(Modifier.height(4.dp))

            Text(
                signal.description,
                style = MaterialTheme.typography.bodySmall
            )

            Spacer(Modifier.height(4.dp))

            // Metadata tags
            Row(
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                MetadataTag(signal.source.name)
                MetadataTag("conf: ${"%.0f".format(signal.confidence * 100)}%")
                signal.metadata["destIp"]?.let { MetadataTag(it) }
                signal.metadata["sensorType"]?.let { MetadataTag(it) }
                signal.metadata["packageName"]?.let {
                    MetadataTag(it.substringAfterLast('.'))
                }
            }
        }
    }
}

@Composable
fun SeverityDot(severity: SignalSeverity) {
    val color = when (severity) {
        SignalSeverity.CRITICAL -> Color(0xFFF44336)
        SignalSeverity.HIGH -> Color(0xFFFF9800)
        SignalSeverity.MEDIUM -> Color(0xFFFFC107)
        SignalSeverity.LOW -> Color(0xFF2196F3)
        SignalSeverity.INFO -> Color(0xFF9E9E9E)
    }
    Box(
        modifier = Modifier
            .size(10.dp)
            .clip(CircleShape)
            .background(color)
    )
}

@Composable
fun MetadataTag(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.labelSmall,
        fontFamily = FontFamily.Monospace,
        fontSize = 9.sp,
        modifier = Modifier
            .background(
                MaterialTheme.colorScheme.surface.copy(alpha = 0.6f),
                MaterialTheme.shapes.extraSmall
            )
            .padding(horizontal = 4.dp, vertical = 2.dp)
    )
}

fun severityIcon(severity: SignalSeverity): String = when (severity) {
    SignalSeverity.CRITICAL -> "🔴"
    SignalSeverity.HIGH -> "🟠"
    SignalSeverity.MEDIUM -> "🟡"
    SignalSeverity.LOW -> "🔵"
    SignalSeverity.INFO -> "⚪"
}
